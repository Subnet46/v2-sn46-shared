//! The hop's own formats (P0 §2, §3): the two comment lines a proxy adds to the event stream, the
//! refusal bodies it answers with before calling a provider, the `/v1/state` body, and the
//! completion query and its pages. Everything parses strictly: an unknown or missing field, an
//! unknown version, a value out of range or a list over its limit is an error, never a default.

use serde::{Deserialize, Serialize};
use sn46_log::trace::ProxyTimings;
use sn46_types::attest::EnvelopeError;
use sn46_types::ids::{
    AttemptNo, Hotkey, KeyId, Model, Payee, Provider, ProxyIdentity, RequestId, RouterInstance,
    SlotId, SlotNo, UnixMillis, UnixSecs,
};
use sn46_types::outcome::{FaultSide, Served};
use sn46_types::record::{HedgeRole, LeasePart, RecordError, SettlementFields, SettlementRecord};
use sn46_types::request::{Caller, OutputLimit};
use sn46_types::routing::SpeedStep;
use sn46_types::units::{Charge, Owed, RateCard};
use sn46_types::units::{TokenCounts, Tokens};
use sn46_types::upstream::{Billing, RAW_MODEL_BYTES_MAX};

/// The comment block a proxy sends when the provider's first token arrives.
pub const FIRST: &[u8] = b": sn46-first\n\n";
const META_PREFIX: &[u8] = b": sn46-meta v1 ";
/// Longest `sn46-meta` line, prefix and JSON together.
pub const META_BYTES_MAX: usize = 2_048;
/// Longest finish reason kept.
pub const FINISH_BYTES_MAX: usize = 32;
/// Most keys a proxy holds per provider (`SN46_KEYS_<PROVIDER>`, P4).
pub const KEYS_PER_PROVIDER_MAX: usize = 8;
/// Most groups one proxy reports: every real provider with its most keys, one group each.
pub const GROUPS_MAX: usize = sn46_types::ids::PROVIDERS_REAL * KEYS_PER_PROVIDER_MAX;
/// Most entries in one page of completions.
pub const COMPLETIONS_PAGE_MAX: usize = 1_000;
/// Longest JSON body of any kind here.
pub const BODY_BYTES_MAX: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("too long")]
    TooLong,
    #[error("not this format, or another version")]
    Malformed,
    #[error("a value is out of range")]
    Range,
}

/// Token counts as the hop carries them; only possible counts parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HopUsage {
    pub prompt: u64,
    pub cached: u64,
    /// All output tokens, reasoning included.
    pub output: u64,
    /// The part of `output` that was reasoning (ADR 0028); written only when non-zero, so a
    /// router built before it reads a thinking-off answer.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reasoning: u64,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde's skip_serializing_if signature")]
fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl HopUsage {
    pub fn tokens(&self) -> Result<Tokens, FormatError> {
        Tokens::new(TokenCounts {
            prompt: self.prompt,
            cached: self.cached,
            completion: self.output,
            reasoning: self.reasoning,
        })
        .map_err(|_| FormatError::Range)
        .inspect(|t| debug_assert!(t.cached() <= t.prompt(), "only possible counts"))
    }
}

/// A group as a proxy reports it in every `sn46-meta` line (Q4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupNow {
    pub id: u16,
    pub capacity: u32,
    pub in_flight: u32,
}

/// The proxy's last word on an attempt: `: sn46-meta v1 {json}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    #[serde(deserialize_with = "Option::deserialize")]
    pub usage: Option<HopUsage>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub raw_model: Option<String>,
    pub complete: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub finish: Option<String>,
    pub timings: ProxyTimings,
    pub group: GroupNow,
}

impl Meta {
    fn check(&self) -> Result<(), FormatError> {
        if let Some(usage) = self.usage {
            usage.tokens()?;
        }
        let model_ok = self.raw_model.as_deref().is_none_or(model_id_ok);
        let finish_ok = self.finish.as_ref().is_none_or(|f| {
            f.len() <= FINISH_BYTES_MAX && f.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        });
        if !model_ok || !finish_ok {
            return Err(FormatError::Range);
        }
        Ok(())
    }

    /// The whole comment block, blank line included.
    pub fn to_line(&self) -> Result<Vec<u8>, FormatError> {
        self.check()?;
        let json = serde_json::to_vec(self).map_err(|_| FormatError::Malformed)?;
        let mut out =
            Vec::with_capacity(META_PREFIX.len().saturating_add(json.len()).saturating_add(2));
        out.extend_from_slice(META_PREFIX);
        out.extend_from_slice(&json);
        out.extend_from_slice(b"\n\n");
        if out.len() > META_BYTES_MAX {
            return Err(FormatError::TooLong);
        }
        // Pair: what is written reads back as the same meta.
        debug_assert_eq!(Self::from_block(&out).as_ref(), Ok(self));
        Ok(out)
    }

    /// From the raw bytes of one event block (as the splitter hands it over).
    pub fn from_block(block: &[u8]) -> Result<Self, FormatError> {
        if block.len() > META_BYTES_MAX {
            return Err(FormatError::TooLong);
        }
        let body = block.strip_prefix(META_PREFIX).ok_or(FormatError::Malformed)?;
        let json = body.strip_suffix(b"\n\n").or_else(|| body.strip_suffix(b"\n")).unwrap_or(body);
        // Objects only: serde's derived readers would also take a struct's fields, the meta's or
        // those of its usage, timings or group, as a positional array.
        if json.contains(&b'\n') || !crate::head::only_objects(json) {
            return Err(FormatError::Malformed);
        }
        let meta: Self = serde_json::from_slice(json).map_err(|_| FormatError::Malformed)?;
        meta.check()?;
        debug_assert!(meta.raw_model.as_ref().is_none_or(|m| m.len() <= RAW_MODEL_BYTES_MAX));
        Ok(meta)
    }
}

/// What a hop block that is not an event is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HopComment {
    First,
    Meta(Meta),
}

/// Reads a block that carries no `data:`: one of ours, or `None` for any other comment (which the
/// router drops). A block that starts like `sn46-meta` but does not parse is an error.
pub fn hop_comment(block: &[u8]) -> Result<Option<HopComment>, FormatError> {
    if block == FIRST || FIRST.strip_suffix(b"\n") == Some(block) {
        return Ok(Some(HopComment::First));
    }
    if block.starts_with(b": sn46-meta") {
        return Meta::from_block(block).map(|m| Some(HopComment::Meta(m)));
    }
    Ok(None)
}

/// Why an envelope was refused, as the refusal body names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeWord {
    Malformed,
    Signature,
    Delegation,
    Destination,
    Payee,
    Expired,
    Replay,
    Body,
    CacheFull,
    LifetimeTooLong,
}

impl From<EnvelopeError> for EnvelopeWord {
    fn from(e: EnvelopeError) -> Self {
        match e {
            EnvelopeError::Malformed => Self::Malformed,
            EnvelopeError::Signature => Self::Signature,
            EnvelopeError::Delegation => Self::Delegation,
            EnvelopeError::Destination => Self::Destination,
            EnvelopeError::Payee => Self::Payee,
            EnvelopeError::Expired => Self::Expired,
            EnvelopeError::Replay => Self::Replay,
            EnvelopeError::Body => Self::Body,
            EnvelopeError::CacheFull => Self::CacheFull,
            EnvelopeError::LifetimeTooLong => Self::LifetimeTooLong,
        }
    }
}

/// A proxy's answer before any provider call (P0 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "refusal", rename_all = "snake_case", deny_unknown_fields)]
pub enum Refused {
    /// The group is full. A spare for the router, not a used attempt (R11).
    Busy {
        group: GroupNow,
    },
    Envelope {
        error: EnvelopeWord,
    },
    /// The body is over this provider's limit (O13).
    TooLarge {
        limit_bytes: u64,
    },
    /// The provider has no live key on this proxy. (A struct variant: serde ignores unknown
    /// fields beside a unit variant's tag.)
    NoKey {
        provider: Provider,
    },
}

impl Refused {
    /// The HTTP status it travels with.
    pub const fn status(&self) -> u16 {
        match self {
            Self::Busy { .. } => 429,
            Self::Envelope { .. } => 403,
            Self::TooLarge { .. } => 413,
            Self::NoKey { .. } => 503,
        }
    }
    pub fn to_body(&self) -> Vec<u8> {
        let body = serde_json::to_vec(self).unwrap_or_default();
        debug_assert_eq!(Self::from_body(&body), Ok(*self), "a refusal reads back");
        body
    }
    pub fn from_body(body: &[u8]) -> Result<Self, FormatError> {
        if body.len() > BODY_BYTES_MAX {
            return Err(FormatError::TooLong);
        }
        serde_json::from_slice(body).map_err(|_| FormatError::Malformed)
    }
}

/// One model a group serves, with its own capacity (a provider's limits are per model: DeepInfra's
/// 200 concurrent are per model per account) (ADR 0028).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRow {
    pub model: Model,
    pub capacity: u32,
    pub in_flight: u32,
    /// 0 when open.
    pub closed_until_ms: u64,
}

/// One group in `/v1/state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRow {
    pub id: u16,
    pub provider: Provider,
    pub keys: u8,
    pub keys_dead: u8,
    pub capacity: u32,
    pub in_flight: u32,
    /// 0 when open.
    pub closed_until_ms: u64,
    /// Seconds of credit left on the group's funded accounts at their recent spend, when the
    /// provider has a balance endpoint the proxy could read (ADR 0027); absent otherwise.
    /// Written only when known, so routers built before it read a proxy that has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runway_secs: Option<u32>,
    /// When that runway was read, unix millis. A runway older than `RUNWAY_FRESH_MS` is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runway_at_ms: Option<u64>,
    /// The models the group serves, each with its own capacity (ADR 0028); the group's own
    /// capacity and in-flight are then their totals. Absent (a proxy built before it): the group
    /// serves the launch model only, at the group's capacity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<ModelRow>,
}

/// How long a reported runway stays true: the proxy reads balances every two minutes, so three
/// missed reads make it unknown.
pub const RUNWAY_FRESH_MS: u64 = 6 * 60 * 1_000;

/// Below this many seconds of runway a group takes no work: the proxy skips its keys and routers
/// leave it out (ADR 0008 amendment, Niki 3 Dec).
pub const RUNWAY_CLOSE_SECS: u32 = 10 * 60;

/// Below this many seconds the proxy logs `RunwayLow` and the miner page warns.
pub const RUNWAY_WARN_SECS: u32 = 30 * 60;

impl GroupRow {
    /// Each model the group serves with its capacity, in-flight and closed-until: the listed rows,
    /// or the launch model at the group's own figures for a proxy that lists none.
    pub fn served(&self) -> Vec<ModelRow> {
        if !self.models.is_empty() {
            return self.models.clone();
        }
        vec![ModelRow {
            model: Model::DeepSeekV41Flash,
            capacity: self.capacity,
            in_flight: self.in_flight,
            closed_until_ms: self.closed_until_ms,
        }]
    }

    /// The runway, if one was read within `RUNWAY_FRESH_MS` of `now_ms`.
    pub fn fresh_runway(&self, now_ms: u64) -> Option<u32> {
        let at = self.runway_at_ms?;
        let fresh = now_ms.saturating_sub(at) <= RUNWAY_FRESH_MS;
        fresh.then_some(self.runway_secs?)
    }
}

/// `GET /v1/state`: the proxy's groups and who it is. Also its heartbeat (L2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub boot_id: u64,
    pub image_version: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub hotkey: Option<Hotkey>,
    pub revocation_version: u64,
    pub groups: Vec<GroupRow>,
    /// The proxy reads snapshots whose rate cards say `basis: "reference"` (ADR 0027). One that
    /// does not refuses such a snapshot and routers detach it, so control loads a reference card
    /// only once every live proxy says it reads one.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reads_reference: bool,
    /// The proxy reads snapshots in the four-model form (ADR 0028: per-model exclusions and speed
    /// factors, whitelist rows with context and capability fields). Control publishes that form
    /// only once every live proxy says so.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reads_multimodel: bool,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde's skip_serializing_if signature")]
fn is_false(value: &bool) -> bool {
    !*value
}

impl State {
    pub fn to_body(&self) -> Result<Vec<u8>, FormatError> {
        self.check()?;
        let body = serde_json::to_vec(self).map_err(|_| FormatError::Malformed)?;
        debug_assert_eq!(Self::from_body(&body).as_ref(), Ok(self), "a state reads back");
        Ok(body)
    }
    pub fn from_body(body: &[u8]) -> Result<Self, FormatError> {
        if body.len() > BODY_BYTES_MAX {
            return Err(FormatError::TooLong);
        }
        let state: Self = serde_json::from_slice(body).map_err(|_| FormatError::Malformed)?;
        state.check()?;
        debug_assert!(state.groups.len() <= GROUPS_MAX);
        Ok(state)
    }
    fn check(&self) -> Result<(), FormatError> {
        // The count first: the duplicate scan below is quadratic (Codex pass 4).
        if self.groups.len() > GROUPS_MAX {
            return Err(FormatError::Range);
        }
        let keys_ok =
            self.groups.iter().all(|g| g.keys >= 1 && g.keys_dead <= g.keys && g.keys <= 8);
        let models_ok = self.groups.iter().all(|g| {
            g.models.len() <= Model::ALL.len()
                && g.models.iter().enumerate().all(|(i, m)| {
                    g.models.iter().skip(i.saturating_add(1)).all(|o| o.model != m.model)
                })
        });
        let ids_unique = self
            .groups
            .iter()
            .enumerate()
            .all(|(i, g)| self.groups.iter().skip(i.saturating_add(1)).all(|o| o.id != g.id));
        let version_ok = self.image_version.len() <= 64 && !self.image_version.is_empty();
        if !keys_ok || !models_ok || !ids_unique || !version_ok {
            return Err(FormatError::Range);
        }
        debug_assert!(self.groups.iter().all(|g| g.keys_dead <= g.keys));
        Ok(())
    }
}

/// How an attempt the proxy remembers ended (P0 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletionStatus {
    Complete,
    Failed,
    /// The hop was lost mid-answer: the provider call was cancelled, usage is what came so far.
    RouterGone,
}

/// One remembered attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Completion {
    pub request: RequestId,
    pub attempt: AttemptNo,
    pub billing: Billing,
    pub payee: Payee,
    /// The slot the envelope named.
    pub slot: SlotNo,
    /// The output limit the envelope named: with the prompt bound, the most a lost attempt is
    /// paid for.
    pub limit_tokens: u32,
    /// What the proxy used to serve it: the provider and its group.
    pub provider: Provider,
    pub group: u16,
    #[serde(deserialize_with = "Option::deserialize")]
    pub usage: Option<HopUsage>,
    /// The proxy's own count of output tokens it streamed.
    pub own_output: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    pub raw_model: Option<String>,
    pub status: CompletionStatus,
    pub timings: ProxyTimings,
    pub finished_at_ms: u64,
}

impl Completion {
    /// The settlement a router writes for an attempt it lost in a crash (P0 §3, C8): always our
    /// side. The customer is not charged; the miner is paid on the provider's usage, or, without
    /// it, on the envelope's prompt bound and the proxy's own output count. `hotkey` is the
    /// payee's, from the snapshot (`None` for the house); the caller's key id is not in the
    /// envelope, so a recovered record names key 0, which no real key has. `speed` is the speed
    /// factor the router's snapshot holds for the payee and provider now: it sets the bonus.
    pub fn recovered(
        &self,
        hotkey: Option<Hotkey>,
        rate: &RateCard,
        speed: Option<SpeedStep>,
        at: UnixMillis,
    ) -> Result<SettlementRecord, RecordError> {
        // A card of another version would reprice the miner silently and record the wrong version.
        if rate.version() != self.billing.rate {
            return Err(RecordError::Rate);
        }
        let tokens = match self.usage.map(|u| u.tokens()) {
            Some(Ok(tokens)) => tokens,
            Some(Err(_)) | None => {
                Tokens::uncached(u64::from(self.billing.prompt_bound), self.own_output)
            }
        };
        let tokens = self.within_envelope(tokens);
        let slot = match (self.payee, hotkey) {
            (Payee::House, None) => None,
            (Payee::Uid(_), Some(hotkey)) => Some(SlotId { hotkey, no: self.slot }),
            _ => return Err(RecordError::Payee),
        };
        let paid = slot.is_some();
        let owed = if paid { rate.owed(self.provider, speed, tokens, 0) } else { Owed::ZERO };
        debug_assert!(tokens.completion() <= u64::from(self.limit_tokens));
        SettlementRecord::new(SettlementFields {
            expected_cached: 0,
            request: self.request,
            caller: Caller { customer: self.billing.customer, key: KeyId::new(0) },
            held: Charge::ZERO,
            priced: Charge::ZERO,
            charged: Charge::ZERO,
            shortfall: Charge::ZERO,
            owed,
            parts: [LeasePart::NONE, LeasePart::NONE],
            served: Served::Interrupted { side: FaultSide::Router, delivered: tokens },
            funding: self.billing.funding,
            attempt: self.attempt,
            router: self.billing.router,
            payee: self.payee,
            slot,
            group: self.group,
            provider: self.provider,
            model: rate.model(),
            rate_version: rate.version(),
            ttft_ms: self.timings.ttft_ms,
            tokens_per_sec: self.timings.tokens_per_sec,
            hedge: HedgeRole::None,
            speed,
            recovered: true,
            at,
        })
    }
}

impl Completion {
    /// The counts cut to what the envelope allowed: the prompt to its bound, the output to its
    /// limit. Only the proxy reports a lost attempt's usage, and nothing else bounds what it
    /// claims, so without this a proxy could report any count and be owed it.
    fn within_envelope(&self, tokens: Tokens) -> Tokens {
        let prompt = tokens.prompt().min(u64::from(self.billing.prompt_bound));
        let completion = tokens.completion().min(u64::from(self.limit_tokens));
        let counts = TokenCounts {
            prompt,
            cached: tokens.cached().min(prompt),
            completion,
            reasoning: tokens.reasoning().min(completion),
        };
        // Possible by construction: cached and reasoning were cut to their totals.
        let cut = Tokens::new(counts).unwrap_or(Tokens::uncached(prompt, completion));
        debug_assert!(cut.prompt() <= tokens.prompt() && cut.completion() <= tokens.completion());
        cut
    }
}

/// Whether a provider's model id, as the proxy passes it on, is safe to keep and log: bounded,
/// and only the characters model ids use.
pub fn model_id_ok(model: &str) -> bool {
    model.len() <= RAW_MODEL_BYTES_MAX
        && model.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/@+-".contains(&b))
}

/// `POST /v1/completions`: what a router asks for. Fixed bytes, so the router's signature is over
/// exactly what the proxy reads. It names the proxy it is for and expires like an envelope, so a
/// query seen once cannot be replayed to another proxy, or to this one for long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionsQuery {
    pub router: RouterInstance,
    pub since_ms: u64,
    /// Where the previous page stopped; `None` for the first page.
    pub after: Option<u64>,
    /// The proxy asked: its identity for this boot.
    pub destination: ProxyIdentity,
    /// Refused at and after this second, and when further ahead than an envelope may be.
    pub expires_at: UnixSecs,
}

const QUERY_MAGIC: [u8; 4] = *b"CQ02";
/// The query's length on the wire: magic(4) router(2) since(8) has-after(1) after(8)
/// destination(32) expiry(4). Big-endian.
pub const QUERY_LEN: usize = 4 + 2 + 8 + 1 + 8 + 32 + 4;

sn46_types::static_check!(QUERY_LEN == 59, "the layout adds up");

impl CompletionsQuery {
    pub fn to_bytes(&self) -> [u8; QUERY_LEN] {
        let mut b = [0u8; QUERY_LEN];
        b[0..4].copy_from_slice(&QUERY_MAGIC);
        b[4..6].copy_from_slice(&self.router.get().to_be_bytes());
        b[6..14].copy_from_slice(&self.since_ms.to_be_bytes());
        b[14] = u8::from(self.after.is_some());
        b[15..23].copy_from_slice(&self.after.unwrap_or(0).to_be_bytes());
        b[23..55].copy_from_slice(&self.destination.0);
        b[55..59].copy_from_slice(&self.expires_at.get().to_be_bytes());
        // Pair: one query, one spelling.
        debug_assert_eq!(Self::from_bytes(&b), Ok(*self));
        b
    }
    pub fn from_bytes(b: &[u8; QUERY_LEN]) -> Result<Self, FormatError> {
        if b[0..4] != QUERY_MAGIC || b[14] > 1 {
            return Err(FormatError::Malformed);
        }
        let mut since = [0u8; 8];
        since.copy_from_slice(&b[6..14]);
        let mut after = [0u8; 8];
        after.copy_from_slice(&b[15..23]);
        let after = u64::from_be_bytes(after);
        if b[14] == 0 && after != 0 {
            return Err(FormatError::Malformed);
        }
        let mut destination = [0u8; 32];
        destination.copy_from_slice(&b[23..55]);
        let query = Self {
            router: RouterInstance::new(u16::from_be_bytes([b[4], b[5]])),
            since_ms: u64::from_be_bytes(since),
            after: (b[14] == 1).then_some(after),
            destination: ProxyIdentity(destination),
            expires_at: UnixSecs::new(u32::from_be_bytes([b[55], b[56], b[57], b[58]])),
        };
        debug_assert_eq!(query.after.is_some(), b[14] == 1);
        Ok(query)
    }
}

/// One page of the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionsPage {
    pub entries: Vec<Completion>,
    /// Pass it as `after` for the next page; `None` when this was the last.
    #[serde(deserialize_with = "Option::deserialize")]
    pub next: Option<u64>,
}

impl CompletionsPage {
    pub fn to_body(&self) -> Result<Vec<u8>, FormatError> {
        self.check()?;
        serde_json::to_vec(self).map_err(|_| FormatError::Malformed)
    }
    pub fn from_body(body: &[u8]) -> Result<Self, FormatError> {
        if body.len() > BODY_BYTES_MAX.saturating_mul(4) {
            return Err(FormatError::TooLong);
        }
        let page: Self = serde_json::from_slice(body).map_err(|_| FormatError::Malformed)?;
        page.check()?;
        debug_assert!(page.entries.len() <= COMPLETIONS_PAGE_MAX);
        Ok(page)
    }
    fn check(&self) -> Result<(), FormatError> {
        // The count first: everything below is a pass over the entries.
        if self.entries.len() > COMPLETIONS_PAGE_MAX {
            return Err(FormatError::Range);
        }
        let usage_ok = self.entries.iter().all(|e| e.usage.is_none_or(|u| u.tokens().is_ok()));
        let model_ok = self.entries.iter().all(|e| e.raw_model.as_deref().is_none_or(model_id_ok));
        let bound_ok = self.entries.iter().all(|e| {
            e.billing.prompt_bound >= 1 && (1..=OutputLimit::MAX).contains(&e.limit_tokens)
        });
        if !usage_ok || !model_ok || !bound_ok {
            return Err(FormatError::Range);
        }
        debug_assert!(self.entries.iter().all(|e| e.billing.prompt_bound >= 1));
        Ok(())
    }
}
