//! The settlement record (P0 §5): one settlement, or one return of unused lease money, in a fixed
//! layout. The same record travels from a router's spool to the ledger's `settle_batch`, and the
//! validator reads its fields back from the ledger.
//!
//! Fixed size (256 bytes) and not length-prefixed, on purpose: a reader always knows where the
//! next record starts, so one damaged record never hides the ones after it, and a record's
//! sequence number is fixed by its position in the file, so a stale or misplaced record cannot be
//! mistaken for a real one.
//!
//! ```text
//!   0  magic "S46R"        4     88  part 0: lease token  8     192  miner hotkey     32
//!   4  version             1     96  part 0: units        8     224  slot number       2
//!   5  kind                1    104  part 1: lease token  8     226  provider code     1
//!   6  outcome, speed      1    112  part 1: units        8     227  model code        1
//!   7  flags               1    120  time, unix millis    8     228  rate version      4
//!   8  sequence number     8    128  billed tokens       32     232  attempt           1
//!  16  request id         16    160  our token count     32     233  router instance   2
//!  32  customer            8                                    235  group             2
//!  40  api key id          8                                    237  payee uid         2
//!                                                               239  ttft, ms          4
//!                                                               243  tokens per second 4
//!                                                               247  funding code      1
//!                                                               248  xxh3-64 of 0..248 8
//!  48  held                8
//!  56  priced              8
//!  64  charged             8
//!  72  shortfall           8
//!  80  owed to the miner   8
//! ```
//! Byte 6 holds the outcome code in its low four bits and the speed step the miner's bonus was
//! priced at in its high four (0 none, 1 to 5 the steps from 0.5 to 1.5; ADR 0003 addendum).
//! Records written before cost-plus have 0 there, and read as "no speed factor".
//! A house payee (our own keys) has a zero hotkey, slot and uid. A return uses the settlement's
//! offsets for customer, lease, amount, time and router instance; the rest is zero.
//! All integers little-endian. One spelling per record: decoding re-encodes and compares, so a
//! record with a stray bit in an unused field is refused, not silently accepted.

use xxhash_rust::xxh3::xxh3_64;

use crate::ids::{
    AttemptNo, CustomerId, Hotkey, KeyId, Model, Payee, Provider, RateVersion, RequestId,
    RouterInstance, SlotId, SlotNo, Uid, UnixMillis,
};
use crate::money::{Funding, Settled};
use crate::outcome::{FaultSide, Served};
use crate::request::Caller;
use crate::routing::SpeedStep;
use crate::units::{Amount, Charge, Owed, TokenCounts, Tokens, Units};

/// The units of a charge, for arithmetic.
const fn units_of(charge: Charge) -> u64 {
    charge.units().get()
}

/// A charge of this many units.
const fn charge_of(units: u64) -> Charge {
    Charge::new(Units::new(units))
}

/// Every record is exactly this long.
pub const RECORD_BYTES: usize = 256;
/// Where the checksum starts: it covers everything before it.
const CHECKSUM_AT: usize = 248;
/// Marks the start of a record. A zero-filled tail can never look like one.
pub const RECORD_MAGIC: [u8; 4] = *b"S46R";
/// The newest layout version this code writes and reads. Version 2 is a settlement whose outcome
/// byte carries a speed step; version 3 one that also carries the router's expected cached tokens
/// (ADR 0027) in the last eight bytes of our token count, which then hold our reasoning count and
/// the expected cached count as two 32-bit numbers. Everything else is written as version 1, byte
/// for byte as before cost-plus. So a reader built before (a router rolled back) refuses a newer
/// record as "written by newer code", never as damage, and keeps its spool.
pub const RECORD_VERSION: u8 = 3;
/// The layout of a settlement whose outcome byte carries a speed step and nothing else new.
const RECORD_VERSION_SPEED: u8 = 2;
/// The oldest layout version this code reads: records without a speed step.
pub const RECORD_VERSION_FIRST: u8 = 1;
/// How many leases one hold may draw from: the two a customer can have active during a renewal.
pub const PARTS_MAX: usize = 2;

const KIND_SETTLE: u8 = 1;
const KIND_RETURN: u8 = 2;
const FLAG_HAS_OURS: u8 = 0b00_0001;
const FLAG_RECOVERED: u8 = 0b00_0010;
const FLAG_LAST: u8 = 0b00_0100;
const FLAG_HOUSE: u8 = 0b00_1000;
/// Two bits: 0 no hedge, 1 the winner, 2 the loser; 3 is refused.
const HEDGE_SHIFT: u8 = 4;
const HEDGE_MASK: u8 = 0b11_0000;
const FLAGS_KNOWN: u8 = FLAG_HAS_OURS | FLAG_RECOVERED | FLAG_LAST | FLAG_HOUSE | HEDGE_MASK;

crate::static_check!(CHECKSUM_AT + 8 == RECORD_BYTES, "the checksum is the last 8 bytes");
crate::static_check!(RECORD_BYTES.is_multiple_of(8), "records stay aligned to 8 bytes");

/// A position in one router's spool. Starts at 1 and goes up by one per record; 0 means "nothing
/// yet" in a watermark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seq(u64);

impl Seq {
    /// The watermark value before anything was acknowledged. Never the number of a record.
    pub const NONE: Self = Self(0);
    pub const FIRST: Self = Self(1);
    pub const fn new(seq: u64) -> Self {
        Self(seq)
    }
    pub const fn get(self) -> u64 {
        self.0
    }
    /// The next number, or `None` when the counter is spent (never, at any real rate).
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

/// How much of a charge came out of one lease. Token 0 means "no lease" and carries no money.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeasePart {
    pub token: u64,
    pub amount: Charge,
}

impl LeasePart {
    pub const NONE: Self = Self { token: 0, amount: Charge::ZERO };
}

/// An attempt's part in a hedge (ADR 0014).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HedgeRole {
    None,
    Winner,
    Loser,
}

impl HedgeRole {
    const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Winner => 1,
            Self::Loser => 2,
        }
    }
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Winner),
            2 => Some(Self::Loser),
            _ => None,
        }
    }
}

/// Everything the ledger writes for one served request: the charge, the usage row and the miner's
/// claim (experiment D: one transaction, keyed by the request id).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementFields {
    pub request: RequestId,
    pub caller: Caller,
    pub held: Charge,
    pub priced: Charge,
    pub charged: Charge,
    pub shortfall: Charge,
    pub owed: Owed,
    /// Which leases the charge came out of, oldest first. Their sum is `charged`, or zero when no
    /// lease on this router covered it: the ledger then collects from the free balance.
    pub parts: [LeasePart; PARTS_MAX],
    pub served: Served,
    pub funding: Funding,
    pub attempt: AttemptNo,
    /// The router that settled it: with the spool sequence number, the record's identity.
    pub router: RouterInstance,
    pub payee: Payee,
    /// The miner's slot; `None` exactly when the payee is the house.
    pub slot: Option<SlotId>,
    /// The proxy's group the attempt ran in (valid for that proxy's boot only).
    pub group: u16,
    pub provider: Provider,
    pub model: Model,
    pub rate_version: RateVersion,
    /// Provider time to first token and output speed, from the proxy's report; 0 when unknown.
    /// The control plane's speed factors are computed from them.
    pub ttft_ms: u32,
    pub tokens_per_sec: u32,
    /// Whether this attempt raced a hedge, and how it came out (ADR 0014): a winner carries the
    /// customer charge, a loser carries only what we pay the miner for its prompt.
    pub hedge: HedgeRole,
    /// The speed step the miner's bonus was priced at; `None` when control had no factor for it.
    /// With the provider and the rate version, what the auditor recomputes `owed` from.
    pub speed: Option<SpeedStep>,
    /// The router's count of the prompt a warm cache holds (ADR 0027); what a reference card pays
    /// the cached rate on. At most `u32::MAX`; 0 when there was none, and in every record written
    /// before version 3.
    pub expected_cached: u64,
    /// Rebuilt after a router crash from a proxy's completion memory, billed as our side (C8).
    pub recovered: bool,
    pub at: UnixMillis,
}

/// A settlement that passed [`SettlementFields::check`]. The only way to get one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementRecord(SettlementFields);

/// Unused lease money going back to the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseReturnFields {
    pub customer: CustomerId,
    /// With the record's sequence number, the return's identity: a replayed return is applied
    /// once (C6).
    pub router: RouterInstance,
    /// The lease it comes from. Never 0.
    pub token: u64,
    pub amount: Charge,
    /// The router is done with this lease: no hold against it remains. The ledger may close the
    /// lease and free whatever is left of it (rule R7).
    pub last: bool,
    pub at: UnixMillis,
}

/// A return that passed [`LeaseReturnFields::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseReturn(LeaseReturnFields);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "records are copied whole on the settle path; boxing would allocate per settlement"
)]
pub enum Body {
    Settle(SettlementRecord),
    Return(LeaseReturn),
}

/// One record as it sits in the spool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpoolRecord {
    pub seq: Seq,
    pub body: Body,
}

/// Why bytes are not a record. Only `Version` and `Kind` can mean "written by newer code"; the
/// rest mean damage or a bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("not {RECORD_BYTES} bytes")]
    Length,
    #[error("no record marker")]
    Magic,
    #[error("checksum mismatch")]
    Checksum,
    #[error("record version {found} is newer than this code")]
    Version { found: u8 },
    #[error("record kind {found} is unknown to this code")]
    Kind { found: u8 },
    #[error("unknown outcome, provider or model code")]
    Code,
    #[error("a bit is set where this version writes zero")]
    Reserved,
    #[error("impossible token counts")]
    Tokens,
    #[error("the amounts break the settlement rules")]
    Money,
    #[error("the lease parts are not in canonical form")]
    Parts,
    #[error("sequence number 0 is not a record")]
    Sequence,
    #[error("the payee and the slot disagree, or the house is owed money")]
    Payee,
    #[error("the rate card is not the version the attempt was billed at")]
    Rate,
}

impl SettlementFields {
    /// The rules every settlement record obeys, whoever built it. Split so each failure names
    /// one rule.
    pub fn check(&self) -> Result<(), RecordError> {
        let (held, priced) = (units_of(self.held), units_of(self.priced));
        let (charged, shortfall) = (units_of(self.charged), units_of(self.shortfall));
        if charged != priced.min(held) {
            return Err(RecordError::Money);
        }
        if charged.checked_add(shortfall) != Some(priced) {
            return Err(RecordError::Money);
        }
        if !self.served.charges_customer() && priced != 0 {
            return Err(RecordError::Money);
        }
        if !self.served.pays_miner() && self.owed.units().get() != 0 {
            return Err(RecordError::Money);
        }
        // A rebuilt record and a lost hedge are on us: the customer is never charged for them
        // (C8, ADR 0014).
        if (self.recovered || self.hedge == HedgeRole::Loser) && priced != 0 {
            return Err(RecordError::Money);
        }
        if self.expected_cached > u64::from(u32::MAX) {
            return Err(RecordError::Tokens);
        }
        // Version 3 keeps our reasoning count in 32 bits beside the expected cached count.
        let (_, _, ours) = served_parts(&self.served);
        let reasoning = ours.map_or(0, |t| t.reasoning());
        if self.expected_cached > 0 && reasoning > u64::from(u32::MAX) {
            return Err(RecordError::Tokens);
        }
        match (self.payee, self.slot) {
            (Payee::House, None) if self.owed.units().get() == 0 => {}
            (Payee::Uid(_), Some(_)) => {}
            _ => return Err(RecordError::Payee),
        }
        self.check_parts()
    }

    fn check_parts(&self) -> Result<(), RecordError> {
        let [first, second] = self.parts;
        for part in [first, second] {
            if (part.token == 0) != (units_of(part.amount) == 0) {
                return Err(RecordError::Parts);
            }
        }
        if second.token != 0 && first.token >= second.token {
            return Err(RecordError::Parts);
        }
        let Some(sum) = units_of(first.amount).checked_add(units_of(second.amount)) else {
            return Err(RecordError::Parts);
        };
        let charged = units_of(self.charged);
        if sum != charged && sum != 0 {
            return Err(RecordError::Parts);
        }
        debug_assert!(sum <= charged, "a lease is never charged more than the customer");
        Ok(())
    }
}

impl SettlementRecord {
    pub fn new(fields: SettlementFields) -> Result<Self, RecordError> {
        fields.check()?;
        let record = Self(fields);
        record.settled().debug_check(fields.held);
        Ok(record)
    }
    pub const fn fields(&self) -> &SettlementFields {
        &self.0
    }
    pub const fn request(&self) -> RequestId {
        self.0.request
    }
    /// The settlement as `sn46-types` states it.
    pub const fn settled(&self) -> Settled {
        Settled {
            priced: self.0.priced,
            charged: self.0.charged,
            shortfall: self.0.shortfall,
            owed: self.0.owed,
            fresh: true,
        }
    }
    /// What the leases on this router covered. Zero for an unleased record.
    pub fn leased(&self) -> Charge {
        let [first, second] = self.0.parts;
        let sum = units_of(first.amount).saturating_add(units_of(second.amount));
        debug_assert!(sum == 0 || sum == units_of(self.0.charged));
        charge_of(sum)
    }
}

impl LeaseReturnFields {
    pub fn check(&self) -> Result<(), RecordError> {
        if self.token == 0 {
            return Err(RecordError::Parts);
        }
        Ok(())
    }
}

impl LeaseReturn {
    pub fn new(fields: LeaseReturnFields) -> Result<Self, RecordError> {
        fields.check()?;
        Ok(Self(fields))
    }
    pub const fn fields(&self) -> &LeaseReturnFields {
        &self.0
    }
}

/// Where the speed code sits in the outcome byte.
const SPEED_SHIFT: u8 = 4;
const OUTCOME_MASK: u8 = 0b0000_1111;

const fn speed_code(speed: Option<SpeedStep>) -> u8 {
    match speed {
        None => 0,
        Some(SpeedStep::Half) => 1,
        Some(SpeedStep::ThreeQuarters) => 2,
        Some(SpeedStep::One) => 3,
        Some(SpeedStep::OneAndAQuarter) => 4,
        Some(SpeedStep::OneAndAHalf) => 5,
    }
}

const fn speed_from(code: u8) -> Result<Option<SpeedStep>, RecordError> {
    match code {
        0 => Ok(None),
        1 => Ok(Some(SpeedStep::Half)),
        2 => Ok(Some(SpeedStep::ThreeQuarters)),
        3 => Ok(Some(SpeedStep::One)),
        4 => Ok(Some(SpeedStep::OneAndAQuarter)),
        5 => Ok(Some(SpeedStep::OneAndAHalf)),
        _ => Err(RecordError::Code),
    }
}

/// The outcome as (code, billed tokens, our own count when a second one exists).
const fn served_parts(served: &Served) -> (u8, Tokens, Option<Tokens>) {
    match *served {
        Served::Completed { provider, ours } => (0, provider, ours),
        Served::CompletedUncounted { ours } => (1, ours, None),
        Served::Cancelled { delivered } => (2, delivered, None),
        Served::Interrupted { side: FaultSide::Miner, delivered } => (3, delivered, None),
        Served::Interrupted { side: FaultSide::Router, delivered } => (4, delivered, None),
    }
}

fn served_from(code: u8, billed: Tokens, ours: Option<Tokens>) -> Result<Served, RecordError> {
    if ours.is_some() && code != 0 {
        return Err(RecordError::Reserved);
    }
    match code {
        0 => Ok(Served::Completed { provider: billed, ours }),
        1 => Ok(Served::CompletedUncounted { ours: billed }),
        2 => Ok(Served::Cancelled { delivered: billed }),
        3 => Ok(Served::Interrupted { side: FaultSide::Miner, delivered: billed }),
        4 => Ok(Served::Interrupted { side: FaultSide::Router, delivered: billed }),
        _ => Err(RecordError::Code),
    }
}

// ------------------------------------------------------------------ bytes

/// Writes fields one after another into a record-sized buffer.
struct Put {
    buf: [u8; RECORD_BYTES],
    at: usize,
}

impl Put {
    fn bytes(&mut self, src: &[u8]) {
        let end = self.at.saturating_add(src.len());
        debug_assert!(end <= CHECKSUM_AT, "a field ran into the checksum");
        if let Some(dst) = self.buf.get_mut(self.at..end) {
            dst.copy_from_slice(src);
        }
        self.at = end;
    }
    fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }
    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
    fn tokens(&mut self, tokens: Tokens) {
        let counts = TokenCounts::from(tokens);
        for count in [counts.prompt, counts.cached, counts.completion, counts.reasoning] {
            self.u64(count);
        }
    }
    /// Skips to a fixed offset; the bytes in between stay zero.
    fn seek(&mut self, at: usize) {
        debug_assert!(self.at <= at, "fields are written in layout order");
        self.at = at;
    }
}

/// Reads fields one after another from a record-sized buffer.
struct Take<'a> {
    buf: &'a [u8; RECORD_BYTES],
    at: usize,
}

impl Take<'_> {
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let end = self.at.saturating_add(N);
        debug_assert!(end <= RECORD_BYTES, "a field ran off the record");
        let mut out = [0u8; N];
        if let Some(src) = self.buf.get(self.at..end) {
            out.copy_from_slice(src);
        }
        self.at = end;
        out
    }
    fn u8(&mut self) -> u8 {
        u8::from_le_bytes(self.array())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.array())
    }
    fn charge(&mut self) -> Charge {
        charge_of(self.u64())
    }
    fn tokens(&mut self) -> Result<Tokens, RecordError> {
        let (prompt, cached) = (self.u64(), self.u64());
        let (completion, reasoning) = (self.u64(), self.u64());
        Tokens::new(TokenCounts { prompt, cached, completion, reasoning })
            .map_err(|_| RecordError::Tokens)
    }
    fn part(&mut self) -> LeasePart {
        LeasePart { token: self.u64(), amount: self.charge() }
    }
}

impl SpoolRecord {
    /// The record as it is appended to the spool.
    pub fn to_bytes(&self) -> [u8; RECORD_BYTES] {
        debug_assert!(self.seq != Seq::NONE, "sequence number 0 is not a record");
        let mut put = Put { buf: [0u8; RECORD_BYTES], at: 0 };
        put.bytes(&RECORD_MAGIC);
        put.u8(self.version());
        match &self.body {
            Body::Settle(settle) => put_settle(&mut put, self.seq, settle.fields()),
            Body::Return(ret) => put_return(&mut put, self.seq, ret.fields()),
        }
        let sum = xxh3_64(put.buf.get(..CHECKSUM_AT).unwrap_or(&[]));
        put.seek(CHECKSUM_AT);
        if let Some(dst) = put.buf.get_mut(CHECKSUM_AT..) {
            dst.copy_from_slice(&sum.to_le_bytes());
        }
        debug_assert_eq!(Self::decode(&put.buf), Ok(*self), "what is written reads back");
        put.buf
    }

    /// The layout version this record is written in: 3 for a settlement with expected cached
    /// tokens, 2 for one with only a speed step, else 1.
    pub const fn version(&self) -> u8 {
        match &self.body {
            Body::Settle(settle) if settle.0.expected_cached > 0 => RECORD_VERSION,
            Body::Settle(settle) if settle.0.speed.is_some() => RECORD_VERSION_SPEED,
            Body::Settle(_) | Body::Return(_) => RECORD_VERSION_FIRST,
        }
    }

    /// A record from exactly [`RECORD_BYTES`] bytes. Never panics on any input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let buf: &[u8; RECORD_BYTES] = bytes.try_into().map_err(|_| RecordError::Length)?;
        let record = Self::decode(buf)?;
        // One spelling per record: a stray bit in a field this version leaves zero is refused.
        if record.to_bytes() != *buf {
            return Err(RecordError::Reserved);
        }
        Ok(record)
    }

    fn decode(buf: &[u8; RECORD_BYTES]) -> Result<Self, RecordError> {
        let mut take = Take { buf, at: 0 };
        if take.array::<4>() != RECORD_MAGIC {
            return Err(RecordError::Magic);
        }
        let sum = xxh3_64(buf.get(..CHECKSUM_AT).unwrap_or(&[]));
        let stored = u64::from_le_bytes(Take { buf, at: CHECKSUM_AT }.array());
        if sum != stored {
            return Err(RecordError::Checksum);
        }
        // Which version a record must have is checked by the re-encode in `from_bytes`.
        let version = take.u8();
        if !(RECORD_VERSION_FIRST..=RECORD_VERSION).contains(&version) {
            return Err(RecordError::Version { found: version });
        }
        let kind = take.u8();
        let (code, flags) = (take.u8(), take.u8());
        if flags & !FLAGS_KNOWN != 0 {
            return Err(RecordError::Reserved);
        }
        let seq = Seq::new(take.u64());
        if seq == Seq::NONE {
            return Err(RecordError::Sequence);
        }
        debug_assert_eq!(take.at, 16, "the common prefix is 16 bytes");
        let body = match kind {
            KIND_SETTLE => Body::Settle(take_settle(&mut take, version, code, flags)?),
            KIND_RETURN => Body::Return(take_return(&mut take, code, flags)?),
            found => return Err(RecordError::Kind { found }),
        };
        Ok(Self { seq, body })
    }
}

fn put_settle(put: &mut Put, seq: Seq, f: &SettlementFields) {
    debug_assert_eq!(f.check(), Ok(()), "only a checked settlement is written");
    let (code, billed, ours) = served_parts(&f.served);
    let mut flags = 0u8;
    if ours.is_some() {
        flags |= FLAG_HAS_OURS;
    }
    if f.payee == Payee::House {
        flags |= FLAG_HOUSE;
    }
    if f.recovered {
        flags |= FLAG_RECOVERED;
    }
    flags |= f.hedge.code() << HEDGE_SHIFT;
    debug_assert!(code <= OUTCOME_MASK, "outcome codes fit the low four bits");
    put.u8(KIND_SETTLE);
    put.u8(code | (speed_code(f.speed) << SPEED_SHIFT));
    put.u8(flags);
    put.u64(seq.get());
    put.bytes(&f.request.to_bytes());
    put.u64(f.caller.customer.get());
    put.u64(f.caller.key.get());
    for amount in [f.held, f.priced, f.charged, f.shortfall] {
        put.u64(units_of(amount));
    }
    put.u64(f.owed.units().get());
    for part in f.parts {
        put.u64(part.token);
        put.u64(units_of(part.amount));
    }
    put.u64(f.at.get());
    put.tokens(billed);
    let ours = TokenCounts::from(ours.unwrap_or(Tokens::ZERO));
    for count in [ours.prompt, ours.cached, ours.completion] {
        put.u64(count);
    }
    if f.expected_cached > 0 {
        // Version 3: our reasoning count never nears 2^32 (it is counted from a stream of at
        // most 15 minutes), so it shares its word with the expected cached count.
        debug_assert!(ours.reasoning <= u64::from(u32::MAX), "refused by SettlementFields::check");
        let narrow = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        put.bytes(&narrow(ours.reasoning).to_le_bytes());
        put.bytes(&narrow(f.expected_cached).to_le_bytes());
    } else {
        put.u64(ours.reasoning);
    }
    let (hotkey, no) = f.slot.map_or(([0u8; 32], 0), |s| (*s.hotkey.public_key(), s.no.get()));
    put.bytes(&hotkey);
    put.bytes(&no.to_le_bytes());
    put.u8(f.provider.code());
    put.u8(f.model.code());
    put.bytes(&f.rate_version.get().to_le_bytes());
    put.u8(f.attempt.get());
    put.bytes(&f.router.get().to_le_bytes());
    put.bytes(&f.group.to_le_bytes());
    let uid = match f.payee {
        Payee::Uid(uid) => uid.get(),
        Payee::House => 0,
    };
    put.bytes(&uid.to_le_bytes());
    put.bytes(&f.ttft_ms.to_le_bytes());
    put.bytes(&f.tokens_per_sec.to_le_bytes());
    put.u8(f.funding.code());
    debug_assert_eq!(put.at, CHECKSUM_AT, "the fields fill the record exactly");
}

fn take_settle(
    take: &mut Take<'_>,
    version: u8,
    byte: u8,
    flags: u8,
) -> Result<SettlementRecord, RecordError> {
    if flags & FLAG_LAST != 0 {
        return Err(RecordError::Reserved);
    }
    let (code, speed) = (byte & OUTCOME_MASK, speed_from(byte >> SPEED_SHIFT)?);
    let request = RequestId::from_bytes(take.array());
    let caller = Caller { customer: CustomerId::new(take.u64()), key: KeyId::new(take.u64()) };
    let (held, priced) = (take.charge(), take.charge());
    let (charged, shortfall) = (take.charge(), take.charge());
    let owed: Owed = Amount::new(Units::new(take.u64()));
    let parts = [take.part(), take.part()];
    let at = UnixMillis::new(take.u64());
    let billed = take.tokens()?;
    let (ours_counts, expected_cached) = take_ours(take, version)?;
    let ours = if flags & FLAG_HAS_OURS != 0 { Some(ours_counts) } else { None };
    let served = served_from(code, billed, ours)?;
    let hotkey: [u8; 32] = take.array();
    let no = u16::from_le_bytes(take.array());
    let provider = Provider::from_code(take.u8()).ok_or(RecordError::Code)?;
    let model = Model::from_code(take.u8()).ok_or(RecordError::Code)?;
    let rate_version = RateVersion::new(u32::from_le_bytes(take.array()));
    let attempt = AttemptNo::from_wire(take.u8()).ok_or(RecordError::Code)?;
    let router = RouterInstance::new(u16::from_le_bytes(take.array()));
    let group = u16::from_le_bytes(take.array());
    let uid = Uid::new(u16::from_le_bytes(take.array()));
    let ttft_ms = u32::from_le_bytes(take.array());
    let tokens_per_sec = u32::from_le_bytes(take.array());
    let funding = Funding::from_code(take.u8()).ok_or(RecordError::Code)?;
    debug_assert_eq!(take.at, CHECKSUM_AT, "the fields fill the record exactly");
    let (payee, slot) = if flags & FLAG_HOUSE != 0 {
        // The zero hotkey, slot and uid of a house record are checked by the re-encode.
        (Payee::House, None)
    } else {
        let no = SlotNo::new(no).ok_or(RecordError::Code)?;
        (Payee::Uid(uid), Some(SlotId { hotkey: Hotkey::from_public_key(hotkey), no }))
    };
    SettlementRecord::new(SettlementFields {
        request,
        caller,
        held,
        priced,
        charged,
        shortfall,
        owed,
        parts,
        served,
        funding,
        attempt,
        router,
        payee,
        slot,
        group,
        provider,
        model,
        rate_version,
        ttft_ms,
        tokens_per_sec,
        hedge: HedgeRole::from_code((flags & HEDGE_MASK) >> HEDGE_SHIFT)
            .ok_or(RecordError::Code)?,
        speed,
        expected_cached,
        recovered: flags & FLAG_RECOVERED != 0,
        at,
    })
}

/// Our token count, and the expected cached count a version 3 record keeps in its last word.
fn take_ours(take: &mut Take<'_>, version: u8) -> Result<(Tokens, u64), RecordError> {
    let (prompt, cached, completion) = (take.u64(), take.u64(), take.u64());
    let (reasoning, expected_cached) = if version == RECORD_VERSION {
        let reasoning = u32::from_le_bytes(take.array());
        (u64::from(reasoning), u64::from(u32::from_le_bytes(take.array())))
    } else {
        (take.u64(), 0)
    };
    let ours = Tokens::new(TokenCounts { prompt, cached, completion, reasoning })
        .map_err(|_| RecordError::Tokens)?;
    // A version 3 record with no expected cached count is refused by the re-encode.
    Ok((ours, expected_cached))
}

fn put_return(put: &mut Put, seq: Seq, f: &LeaseReturnFields) {
    debug_assert_eq!(f.check(), Ok(()), "only a checked return is written");
    put.u8(KIND_RETURN);
    put.u8(0);
    put.u8(if f.last { FLAG_LAST } else { 0 });
    put.u64(seq.get());
    put.seek(32);
    put.u64(f.customer.get());
    put.seek(88);
    put.u64(f.token);
    put.u64(units_of(f.amount));
    put.seek(120);
    put.u64(f.at.get());
    put.seek(233);
    put.bytes(&f.router.get().to_le_bytes());
    debug_assert_eq!(put.at, 235, "a return uses the settlement's offsets");
}

fn take_return(take: &mut Take<'_>, code: u8, flags: u8) -> Result<LeaseReturn, RecordError> {
    if code != 0 || flags & !FLAG_LAST != 0 {
        return Err(RecordError::Reserved);
    }
    take.at = 32;
    let customer = CustomerId::new(take.u64());
    take.at = 88;
    let part = take.part();
    take.at = 120;
    let at = UnixMillis::new(take.u64());
    take.at = 233;
    let router = RouterInstance::new(u16::from_le_bytes(take.array()));
    debug_assert_eq!(take.at, 235, "a return uses the settlement's offsets");
    // Bytes this kind leaves zero are checked by the re-encode in `from_bytes`.
    LeaseReturn::new(LeaseReturnFields {
        customer,
        router,
        token: part.token,
        amount: part.amount,
        last: flags & FLAG_LAST != 0,
        at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::units::{PerToken, Rate, RateCard};

    fn tokens() -> Tokens {
        Tokens::new(TokenCounts { prompt: 100, cached: 10, completion: 50, reasoning: 0 }).unwrap()
    }

    fn fields(payee: Payee) -> SettlementFields {
        let card = RateCard::new(
            RateVersion::new(1),
            Model::DeepSeekV41Flash,
            Rate::new(PerToken { prompt: 3, cached: 1, completion: 12 }).unwrap(),
            Rate::new(PerToken { prompt: 2, cached: 1, completion: 10 }).unwrap(),
        )
        .unwrap();
        let priced = card.price().priced(tokens());
        let owed = if payee == Payee::House {
            Amount::ZERO
        } else {
            card.owed(Provider::Surplus, None, tokens(), 0)
        };
        let slot = match payee {
            Payee::House => None,
            Payee::Uid(_) => Some(SlotId {
                hotkey: Hotkey::from_public_key([5; 32]),
                no: SlotNo::new(2).unwrap(),
            }),
        };
        SettlementFields {
            expected_cached: 0,
            request: RequestId::from_random(42),
            caller: Caller { customer: CustomerId::new(7), key: KeyId::new(8) },
            held: priced,
            priced,
            charged: priced,
            shortfall: Charge::ZERO,
            owed,
            parts: [LeasePart { token: 3, amount: priced }, LeasePart::NONE],
            served: Served::Completed { provider: tokens(), ours: Some(tokens()) },
            funding: Funding::Canary,
            attempt: AttemptNo::FIRST,
            router: RouterInstance::new(4),
            payee,
            slot,
            group: 9,
            provider: Provider::Surplus,
            model: Model::DeepSeekV41Flash,
            rate_version: RateVersion::new(1),
            ttft_ms: 812,
            tokens_per_sec: 95,
            hedge: HedgeRole::Winner,
            speed: Some(SpeedStep::OneAndAQuarter),
            recovered: false,
            at: UnixMillis::new(1_764_000_000_000),
        }
    }

    #[test]
    fn a_settlement_round_trips_in_256_bytes() {
        for payee in [Payee::Uid(Uid::new(12)), Payee::House] {
            let record = SettlementRecord::new(fields(payee)).unwrap();
            let spooled = SpoolRecord { seq: Seq::new(5), body: Body::Settle(record) };
            let bytes = spooled.to_bytes();
            assert_eq!(bytes.len(), 256);
            assert_eq!(SpoolRecord::from_bytes(&bytes), Ok(spooled));
        }
    }

    /// What a recovered record or a lost hedge looks like: our side, nothing charged.
    fn on_us(mut f: SettlementFields) -> SettlementFields {
        f.served = Served::Interrupted { side: FaultSide::Router, delivered: tokens() };
        f.priced = Charge::ZERO;
        f.charged = Charge::ZERO;
        f.parts = [LeasePart::NONE, LeasePart::NONE];
        f
    }

    #[test]
    fn a_recovered_record_or_a_lost_hedge_never_charges_the_customer() {
        let charged = fields(Payee::Uid(Uid::new(12)));
        for (recovered, hedge) in [(true, HedgeRole::None), (false, HedgeRole::Loser)] {
            let bad = SettlementFields { recovered, hedge, ..charged };
            assert_eq!(
                SettlementRecord::new(bad),
                Err(RecordError::Money),
                "{recovered} {hedge:?}"
            );
            let good = on_us(SettlementFields { recovered, hedge, ..charged });
            let record = SettlementRecord::new(good).unwrap();
            let spooled = SpoolRecord { seq: Seq::new(9), body: Body::Settle(record) };
            assert_eq!(SpoolRecord::from_bytes(&spooled.to_bytes()), Ok(spooled));
        }
    }

    #[test]
    fn a_return_round_trips_and_names_its_router() {
        let ret = LeaseReturn::new(LeaseReturnFields {
            customer: CustomerId::new(7),
            router: RouterInstance::new(4),
            token: 3,
            amount: Charge::new(Units::new(100)),
            last: true,
            at: UnixMillis::new(9),
        })
        .unwrap();
        let spooled = SpoolRecord { seq: Seq::new(6), body: Body::Return(ret) };
        assert_eq!(SpoolRecord::from_bytes(&spooled.to_bytes()), Ok(spooled));
    }

    #[test]
    fn the_house_is_owed_nothing_and_has_no_slot() {
        let mut owed_house = fields(Payee::House);
        owed_house.owed = Amount::new(Units::new(1));
        assert_eq!(SettlementRecord::new(owed_house), Err(RecordError::Payee));
        let mut slotless_miner = fields(Payee::Uid(Uid::new(1)));
        slotless_miner.slot = None;
        assert_eq!(SettlementRecord::new(slotless_miner), Err(RecordError::Payee));
    }

    #[test]
    fn every_speed_step_round_trips_and_none_keeps_the_old_spelling() {
        let steps = [
            None,
            Some(SpeedStep::Half),
            Some(SpeedStep::ThreeQuarters),
            Some(SpeedStep::One),
            Some(SpeedStep::OneAndAQuarter),
            Some(SpeedStep::OneAndAHalf),
        ];
        for speed in steps {
            let f = SettlementFields { speed, ..fields(Payee::Uid(Uid::new(12))) };
            let spooled = SpoolRecord {
                seq: Seq::new(5),
                body: Body::Settle(SettlementRecord::new(f).unwrap()),
            };
            let bytes = spooled.to_bytes();
            assert_eq!(SpoolRecord::from_bytes(&bytes), Ok(spooled), "{speed:?}");
            if speed.is_none() {
                assert_eq!(bytes[6], 0, "a record without a factor is spelled as before cost-plus");
                assert_eq!(bytes[4], 1, "and keeps version 1");
            } else {
                assert_eq!(bytes[4], 2, "a speed step makes it version 2");
            }
        }
    }

    /// Re-spells a record's byte `at` as `value` with a fresh checksum.
    fn respelled(mut bytes: [u8; RECORD_BYTES], at: usize, value: u8) -> [u8; RECORD_BYTES] {
        bytes[at] = value;
        let sum = xxh3_64(&bytes[..CHECKSUM_AT]);
        bytes[CHECKSUM_AT..].copy_from_slice(&sum.to_le_bytes());
        bytes
    }

    #[test]
    fn a_speed_step_only_in_version_2_and_version_4_is_newer_code() {
        let record = SettlementRecord::new(fields(Payee::Uid(Uid::new(12)))).unwrap();
        let good = SpoolRecord { seq: Seq::new(5), body: Body::Settle(record) }.to_bytes();
        assert_eq!(good[4], 2);
        // A speed step under version 1 (or none under version 2) is not this record's spelling.
        assert_eq!(SpoolRecord::from_bytes(&respelled(good, 4, 1)), Err(RecordError::Reserved));
        let plain = SettlementRecord::new(SettlementFields { speed: None, ..fields(Payee::House) });
        let plain = SpoolRecord { seq: Seq::new(5), body: Body::Settle(plain.unwrap()) }.to_bytes();
        assert_eq!(SpoolRecord::from_bytes(&respelled(plain, 4, 2)), Err(RecordError::Reserved));
        // Version 3 reads our reasoning and expected cached counts from one word: none here.
        assert_eq!(SpoolRecord::from_bytes(&respelled(good, 4, 3)), Err(RecordError::Reserved));
        assert_eq!(
            SpoolRecord::from_bytes(&respelled(good, 4, 4)),
            Err(RecordError::Version { found: 4 })
        );
    }

    #[test]
    fn expected_cached_tokens_round_trip_in_version_3_and_zero_keeps_the_old_spelling() {
        let base = fields(Payee::Uid(Uid::new(12)));
        let with = SettlementFields { expected_cached: 70, ..base };
        let record = SettlementRecord::new(with).unwrap();
        let spooled = SpoolRecord { seq: Seq::new(9), body: Body::Settle(record) };
        let bytes = spooled.to_bytes();
        assert_eq!(bytes[4], 3);
        assert_eq!(&bytes[188..192], &70u32.to_le_bytes(), "the second half of our reasoning word");
        assert_eq!(SpoolRecord::from_bytes(&bytes), Ok(spooled));
        let without = SettlementRecord::new(base).unwrap();
        let old = SpoolRecord { seq: Seq::new(9), body: Body::Settle(without) }.to_bytes();
        assert_eq!(old[4], 2, "no expected cache: written as before");
        // A reader of version 3 reads 0 from a version 2 record's reasoning word.
        assert_eq!(
            SpoolRecord::from_bytes(&old).map(|r| match r.body {
                Body::Settle(s) => s.fields().expected_cached,
                Body::Return(_) => 1,
            }),
            Ok(0)
        );
        let huge = SettlementFields { expected_cached: u64::from(u32::MAX) + 1, ..base };
        assert_eq!(SettlementRecord::new(huge).map(|_| ()), Err(RecordError::Tokens));
        // Our reasoning count shares the word: past 32 bits it is refused, not clamped.
        let wide = u64::from(u32::MAX) + 1;
        let ours = TokenCounts { prompt: 100, cached: 10, completion: wide, reasoning: wide };
        let served =
            Served::Completed { provider: tokens(), ours: Some(Tokens::new(ours).unwrap()) };
        let long = SettlementFields { served, ..with };
        assert_eq!(SettlementRecord::new(long).map(|_| ()), Err(RecordError::Tokens));
        let old_spelling = SettlementFields { expected_cached: 0, ..long };
        assert!(SettlementRecord::new(old_spelling).is_ok(), "version 2 keeps 64 bits");
    }

    #[test]
    fn an_unknown_speed_code_is_refused() {
        let record = SettlementRecord::new(fields(Payee::Uid(Uid::new(12)))).unwrap();
        let good = SpoolRecord { seq: Seq::new(5), body: Body::Settle(record) }.to_bytes();
        let mut bad = good;
        bad[6] = 6 << 4;
        let sum = xxh3_64(&bad[..CHECKSUM_AT]);
        bad[CHECKSUM_AT..].copy_from_slice(&sum.to_le_bytes());
        assert_eq!(SpoolRecord::from_bytes(&bad), Err(RecordError::Code));
    }

    #[test]
    fn a_miner_may_be_owed_more_than_the_customer_was_priced() {
        // Cost-plus on a dear provider (ADR 0003 addendum): emission pays first.
        let mut f = fields(Payee::Uid(Uid::new(12)));
        f.owed = Amount::new(Units::new(units_of(f.priced).saturating_mul(2)));
        assert!(SettlementRecord::new(f).is_ok());
    }

    #[test]
    fn every_flipped_byte_is_refused() {
        let record = SettlementRecord::new(fields(Payee::Uid(Uid::new(12)))).unwrap();
        let good = SpoolRecord { seq: Seq::new(5), body: Body::Settle(record) }.to_bytes();
        for at in 0..RECORD_BYTES {
            let mut bad = good;
            bad[at] ^= 0x40;
            assert!(SpoolRecord::from_bytes(&bad).is_err(), "byte {at}");
        }
    }
}
