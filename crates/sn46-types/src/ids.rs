//! Identifiers: small, `Copy`, and impossible to confuse with one another.

use std::fmt;
use std::marker::PhantomData;
use std::num::{NonZeroU8, NonZeroU16};
use std::str::FromStr;

use blake2::{Blake2b512, Digest};
use serde::{Deserialize, Serialize};

// ------------------------------------------------------------------ chain accounts

mod role {
    pub trait Sealed {}
    /// What an account is used for. Sealed: there are exactly two.
    pub trait Role: Sealed + Copy + Eq + std::hash::Hash + Ord + 'static {
        const NAME: &'static str;
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum Hot {}
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum Cold {}
    impl Sealed for Hot {}
    impl Sealed for Cold {}
    impl Role for Hot {
        const NAME: &'static str = "hotkey";
    }
    impl Role for Cold {
        const NAME: &'static str = "coldkey";
    }
}
pub use role::{Cold, Hot, Role};

/// A 32-byte sr25519 public key with its role in the type. Parsed once from SS58 (prefix 42,
/// checksum verified); after that it is 32 bytes on the stack, compared and hashed without touching
/// the heap.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Account<R: Role>([u8; 32], PhantomData<R>);

/// The identity emission is paid to, and the key a miner signs registration with.
pub type Hotkey = Account<Hot>;
/// The key that owns a hotkey. Read from the chain, never accepted from a miner. A payee's coldkey
/// must not be the subnet owner's: the chain burns incentive paid to any hotkey of the owner
/// coldkey (experiment B).
pub type Coldkey = Account<Cold>;

/// The SS58 prefix Bittensor uses.
pub const SS58_PREFIX: u8 = 42;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccountError {
    #[error("not base58")]
    Base58,
    #[error("not a 32-byte account with prefix 42")]
    Shape,
    #[error("bad checksum")]
    Checksum,
}

fn ss58_checksum(body: &[u8]) -> [u8; 2] {
    debug_assert_eq!(body.len(), 33, "prefix byte plus a 32-byte key");
    let hash = Blake2b512::new().chain_update(b"SS58PRE").chain_update(body).finalize();
    let mut checksum = [0u8; 2];
    for (target, source) in checksum.iter_mut().zip(hash.iter()) {
        *target = *source;
    }
    checksum
}

/// Bytes in an SS58 address of a 32-byte key with a one-byte prefix: prefix, key, two checksum
/// bytes.
const SS58_LEN: usize = 35;
crate::static_check!(SS58_LEN == 1 + 32 + 2, "prefix, key, checksum");
crate::static_check!(SS58_PREFIX < 64, "a one-byte prefix is below 64");
crate::static_check!(size_of::<Hotkey>() == 32, "an account is its key and nothing else");
crate::static_check!(size_of::<SlotId>() == 34, "a slot id is copied freely on the hot path");

impl<R: Role> Account<R> {
    pub const fn from_public_key(key: [u8; 32]) -> Self {
        Self(key, PhantomData)
    }
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.0
    }
}

impl<R: Role> FromStr for Account<R> {
    type Err = AccountError;
    fn from_str(s: &str) -> Result<Self, AccountError> {
        let mut buf = [0u8; SS58_LEN];
        let n = bs58::decode(s).onto(&mut buf).map_err(|_| AccountError::Base58)?;
        if n != SS58_LEN {
            return Err(AccountError::Shape);
        }
        if buf[0] != SS58_PREFIX {
            return Err(AccountError::Shape);
        }
        if ss58_checksum(&buf[..33]) != buf[33..] {
            return Err(AccountError::Checksum);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&buf[1..33]);
        let account = Self(key, PhantomData);
        // Pair: what we just parsed prints back as the same address (one spelling per key).
        debug_assert_eq!(account.to_string(), s);
        Ok(account)
    }
}

impl<R: Role> fmt::Display for Account<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut body = [0u8; SS58_LEN];
        body[0] = SS58_PREFIX;
        body[1..33].copy_from_slice(&self.0);
        let sum = ss58_checksum(&body[..33]);
        body[33..].copy_from_slice(&sum);
        f.write_str(&bs58::encode(body).into_string())
    }
}

impl<R: Role> fmt::Debug for Account<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({self})", R::NAME)
    }
}

impl<R: Role> Serialize for Account<R> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de, R: Role> Deserialize<'de> for Account<R> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

// ------------------------------------------------------------------ closed sets

/// The providers a proxy may call. A closed list: the egress table is compiled into the attested
/// image, so adding a provider is a code change and a new approved image, never configuration
/// (experiment A). Which of them carry traffic is the snapshot's whitelist, not this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    DeepInfra,
    CheaperInference,
    Surplus,
    OpenScale,
    LibertAi,
    Fireworks,
    Engy,
    InferenceNet,
    Telnyx,
    NearAi,
    PrimeIntellect,
    RedPill,
    OpenCode,
    NanoGpt,
    /// SayGM (Bittensor SN28), a gateway over unnamed upstreams that include other providers in
    /// this list. Not whitelisted in release one (ADR 0022); routing never counts it as a
    /// different provider from any other.
    Gm,
    /// A fake provider for load tests and rehearsals. Only in dev builds: the release image and the
    /// release router cannot name it.
    #[cfg(feature = "dev")]
    Fake,
}

/// The number of real providers.
pub const PROVIDERS_REAL: usize = 15;
/// The most providers whitelisted at once for one model (release one: 6). Sizes the tables that
/// hold one entry per proxy, provider and model.
pub const PROVIDERS_SERVED_MAX: usize = 8;

impl Provider {
    /// Every real provider. `Fake` is never in it, so nothing that walks the list reaches the fake.
    pub const ALL: [Self; PROVIDERS_REAL] = [
        Self::DeepInfra,
        Self::CheaperInference,
        Self::Surplus,
        Self::OpenScale,
        Self::LibertAi,
        Self::Fireworks,
        Self::Engy,
        Self::InferenceNet,
        Self::Telnyx,
        Self::NearAi,
        Self::PrimeIntellect,
        Self::RedPill,
        Self::OpenCode,
        Self::NanoGpt,
        Self::Gm,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeepInfra => "deepinfra",
            Self::CheaperInference => "cheaperinference",
            Self::Surplus => "surplus",
            Self::OpenScale => "openscale",
            Self::LibertAi => "libertai",
            Self::Fireworks => "fireworks",
            Self::Engy => "engy",
            Self::InferenceNet => "inferencenet",
            Self::Telnyx => "telnyx",
            Self::NearAi => "nearai",
            Self::PrimeIntellect => "primeintellect",
            Self::RedPill => "redpill",
            Self::OpenCode => "opencode",
            Self::NanoGpt => "nanogpt",
            Self::Gm => "gm",
            #[cfg(feature = "dev")]
            Self::Fake => "fake",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::every().find(|p| p.as_str() == s)
    }

    /// A stable number for binary records. Never reused, never renumbered.
    pub const fn code(self) -> u8 {
        match self {
            Self::DeepInfra => 1,
            Self::CheaperInference => 2,
            Self::Surplus => 3,
            Self::OpenScale => 4,
            Self::LibertAi => 5,
            Self::Fireworks => 6,
            Self::Engy => 7,
            Self::InferenceNet => 8,
            Self::Telnyx => 9,
            Self::NearAi => 10,
            Self::PrimeIntellect => 11,
            Self::RedPill => 12,
            Self::OpenCode => 13,
            Self::NanoGpt => 14,
            Self::Gm => 15,
            #[cfg(feature = "dev")]
            Self::Fake => FAKE_PROVIDER_CODE,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Self::every().find(|provider| provider.code() == code)
    }

    /// Every spelling of the provider's name a customer must never read (lower case). The
    /// `Scrubbed` hidden list contains all of them (a test checks it).
    pub const fn scrub_names(self) -> &'static [&'static str] {
        match self {
            Self::DeepInfra => &["deepinfra", "deep infra"],
            Self::CheaperInference => &["cheaperinference", "cheaper inference"],
            Self::Surplus => &["surplusintelligence", "surplus intelligence", "surplus"],
            Self::OpenScale => &["openscale", "open scale"],
            Self::LibertAi => &["libertai", "libert.ai", "libert ai"],
            Self::Fireworks => &["fireworks"],
            Self::Engy => &["engy"],
            Self::InferenceNet => &["inference.net", "inferencenet", "kuzco"],
            Self::Telnyx => &["telnyx"],
            Self::NearAi => &["nearai", "near.ai", "near ai", "near-ai"],
            Self::PrimeIntellect => &["primeintellect", "prime intellect", "prime-intellect"],
            Self::RedPill => &["redpill", "red pill", "phala"],
            Self::OpenCode => &["opencode", "open code"],
            Self::NanoGpt => &["nanogpt", "nano-gpt", "nano gpt"],
            // Not bare "gm": the hidden list matches substrings, and "gm" is inside "gmail".
            Self::Gm => &["saygm", "say gm", "gm_live_"],
            #[cfg(feature = "dev")]
            Self::Fake => &[],
        }
    }

    /// Every provider this build knows: the real ones, and `Fake` in a dev build.
    fn every() -> impl Iterator<Item = Self> {
        let all = Self::ALL.into_iter();
        #[cfg(feature = "dev")]
        let all = all.chain([Self::Fake]);
        all
    }
}

/// Reserved for the dev-only fake provider; no real provider ever takes it.
pub const FAKE_PROVIDER_CODE: u8 = 255;

/// The models we serve (ADR 0028): the launch model and the three added on 4 Dec 2026. Declared in
/// code order: the epoch summary sorts by `Ord`, the snapshot by `code()`, and both must agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Model {
    #[serde(rename = "deepseek-ai/DeepSeek-V4.1-Flash-1017")]
    DeepSeekV41Flash,
    #[serde(rename = "zai-org/GLM-5.3-Flash")]
    Glm53Flash,
    #[serde(rename = "moonshotai/Kimi-K3.1-Pro")]
    KimiK31Pro,
    #[serde(rename = "Qwen/Qwen3.8-27B")]
    Qwen38_27b,
}

impl Model {
    pub const ALL: [Self; 4] =
        [Self::DeepSeekV41Flash, Self::Glm53Flash, Self::KimiK31Pro, Self::Qwen38_27b];
    /// The id customers see in every response.
    pub const fn public_id(self) -> &'static str {
        match self {
            Self::DeepSeekV41Flash => "deepseek-ai/DeepSeek-V4.1-Flash-1017",
            Self::Glm53Flash => "zai-org/GLM-5.3-Flash",
            Self::KimiK31Pro => "moonshotai/Kimi-K3.1-Pro",
            Self::Qwen38_27b => "Qwen/Qwen3.8-27B",
        }
    }
    /// Other names a customer may use: the v1 relay's for DeepSeek, the providers' spellings for
    /// the others (their `/models` lists, 4 Dec).
    const fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::DeepSeekV41Flash => {
                &["deepseek/deepseek-v4.1-flash-1017", "deepseek-v4.1-flash-1017"]
            }
            // The id the v1 platform served GLM under; its customers' clients still send it.
            Self::Glm53Flash => {
                &["z-ai/glm-5.3-flash", "glm-5.3-flash", "orcarouter/GLM-5.3-Flash-Uncensored-FP8"]
            }
            Self::KimiK31Pro => &["moonshotai/kimi-k3.1-pro", "kimi-k3.1-pro"],
            Self::Qwen38_27b => &["qwen/qwen3.8-27b", "qwen3.8-27b"],
        }
    }
    /// The model a customer named, by its public id or an accepted alias.
    pub fn from_request(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.public_id() == name || m.aliases().contains(&name))
    }
    /// Whether a provider's raw model names this model, whatever its spelling: the last path
    /// segment, case and `_` folded (as `scripts/provider-check.py`). OpenScale answers GLM with
    /// a date suffix (`glm-5.3-flash-0828`); DeepSeek's checkpoint may carry `-fp8`.
    pub fn named_by(self, raw: &str) -> bool {
        debug_assert!(raw.len() <= 4_096, "raw models are bounded by the hop format");
        let last = raw.rsplit('/').next().unwrap_or(raw).to_ascii_lowercase().replace('_', "-");
        let dated = |base: &str| {
            last.strip_prefix(base)
                .and_then(|r| r.strip_prefix('-'))
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        };
        match self {
            Self::DeepSeekV41Flash => {
                last == "deepseek-v4.1-flash-1017" || last == "deepseek-v4.1-flash-1017-fp8"
            }
            Self::Glm53Flash => last == "glm-5.3-flash" || dated("glm-5.3-flash"),
            Self::KimiK31Pro => last == "kimi-k3.1-pro",
            Self::Qwen38_27b => last == "qwen3.8-27b",
        }
    }
    /// How the model is served (ADR 0028): thinking off for DeepSeek, on for the others (GLM
    /// always reasons on four of the six providers, probe of 4 Dec). A property of the model,
    /// never a customer's choice.
    pub const fn mode(self) -> crate::request::ServingMode {
        match self {
            Self::DeepSeekV41Flash => crate::request::ServingMode::ThinkingOff,
            Self::Glm53Flash | Self::KimiK31Pro | Self::Qwen38_27b => {
                crate::request::ServingMode::ThinkingOn
            }
        }
    }
    /// The output limit of a request that names none (reasoning and answer together).
    pub const fn output_default(self) -> u32 {
        match self.mode() {
            crate::request::ServingMode::ThinkingOff => 32_768,
            crate::request::ServingMode::ThinkingOn => 65_536,
        }
    }
    /// The largest output limit a customer may ask for; above it the request is refused.
    pub const fn output_max(self) -> u32 {
        match self.mode() {
            crate::request::ServingMode::ThinkingOff => 65_536,
            crate::request::ServingMode::ThinkingOn => 131_072,
        }
    }
    /// The model's own context window in tokens; a provider row may offer less.
    pub const fn context_tokens(self) -> u32 {
        match self {
            Self::DeepSeekV41Flash | Self::Glm53Flash | Self::KimiK31Pro => 1_048_576,
            Self::Qwen38_27b => 262_144,
        }
    }

    /// Prompt tokens per millisecond the model's slowest provider reads before its first token,
    /// with nothing cached: DeepSeek the slowest cold prefill of the production load test of 6 Dec
    /// (220,000-token prompts started in 15 to 23 s, 10 to 14 tokens per ms); the thinking models
    /// the slowest prefill of the probe of 4 Dec (Surplus GLM 3.5, RedPill Kimi 3.1, Cheaper
    /// Inference Qwen 4.2 tokens per ms at 48,000 to 93,000 tokens) with margin.
    pub const fn prefill_tokens_per_ms(self) -> u64 {
        match self {
            Self::DeepSeekV41Flash => 10,
            Self::Glm53Flash | Self::KimiK31Pro | Self::Qwen38_27b => 2,
        }
    }

    /// The time a prompt of `prompt_tokens` may take before its first token, added to every
    /// first-token wait (the router's hedge and timers, the proxy's read) so a long prompt is not
    /// cut for being long (ADR 0028).
    pub const fn prefill_ms(self, prompt_tokens: u64) -> u64 {
        debug_assert!(self.prefill_tokens_per_ms() > 0);
        match prompt_tokens.checked_div(self.prefill_tokens_per_ms()) {
            Some(ms) => ms,
            None => 0,
        }
    }
}

/// The first-token wait a provider with room needs beyond reading the prompt: a first token later
/// than this plus [`Model::prefill_ms`] of the uncached prompt means the provider queued the call.
pub const SLOW_FIRST_TOKEN_BASE_MS: u64 = 3_000;

impl Model {
    /// The latest first token of a provider with room, for `uncached_tokens` prompt tokens to read:
    /// [`SLOW_FIRST_TOKEN_BASE_MS`] plus their prefill.
    pub const fn slow_first_token_ms(self, uncached_tokens: u64) -> u64 {
        SLOW_FIRST_TOKEN_BASE_MS.saturating_add(self.prefill_ms(uncached_tokens))
    }
}

/// The first-token wait past which a customer's client gives up (production, 8 Dec: hang-ups at
/// 6 to 8 s): a first token later than this plus [`Model::prefill_ms`] of the uncached prompt is
/// late, and the router counts it against the slot.
pub const LATE_FIRST_TOKEN_BASE_MS: u64 = 6_000;

impl Model {
    /// The latest first token the router does not count against a slot, for `uncached_tokens`
    /// prompt tokens to read: [`LATE_FIRST_TOKEN_BASE_MS`] plus their prefill.
    pub const fn late_first_token_ms(self, uncached_tokens: u64) -> u64 {
        LATE_FIRST_TOKEN_BASE_MS.saturating_add(self.prefill_ms(uncached_tokens))
    }
}

crate::static_check!(
    Model::DeepSeekV41Flash.prefill_tokens_per_ms() > 0
        && Model::Glm53Flash.prefill_tokens_per_ms() > 0
        && Model::KimiK31Pro.prefill_tokens_per_ms() > 0
        && Model::Qwen38_27b.prefill_tokens_per_ms() > 0,
    "every model reads some prompt per millisecond"
);

/// The default fits under the maximum, the maximum under the global bound and below the context.
const fn limits_fit(m: Model) -> bool {
    m.output_max() <= crate::request::OutputLimit::MAX
        && m.output_default() <= m.output_max()
        && m.output_max() < m.context_tokens()
}
crate::static_check!(limits_fit(Model::DeepSeekV41Flash), "DeepSeek's limits are ordered");
crate::static_check!(limits_fit(Model::Glm53Flash), "GLM's limits are ordered");
crate::static_check!(limits_fit(Model::KimiK31Pro), "Kimi's limits are ordered");
crate::static_check!(limits_fit(Model::Qwen38_27b), "Qwen's limits are ordered");
crate::static_check!(Model::ALL.len() <= PROVIDERS_SERVED_MAX, "tables count models and providers");

impl Model {
    /// A stable number for binary records. Never reused, never renumbered.
    pub const fn code(self) -> u8 {
        match self {
            Self::DeepSeekV41Flash => 1,
            Self::Glm53Flash => 2,
            Self::KimiK31Pro => 3,
            Self::Qwen38_27b => 4,
        }
    }
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|model| model.code() == code)
    }
}

/// The chain a subnet lives on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Finney,
    Test,
    Local,
}

// ------------------------------------------------------------------ numeric ids

macro_rules! numeric_id {
    ($(#[$m:meta])* $name:ident($inner:ty)) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name($inner);
        impl $name {
            pub const fn new(v: $inner) -> Self {
                Self(v)
            }
            pub const fn get(self) -> $inner {
                self.0
            }
        }
    };
}

numeric_id!(
    /// A paying account.
    CustomerId(u64)
);
numeric_id!(
    /// One API key of a customer. The secret is never stored, only its SHA-256.
    KeyId(u64)
);
numeric_id!(
    /// An immutable version of the rate card. Versions only go up.
    RateVersion(u32)
);
numeric_id!(
    /// A subnet.
    Netuid(u16)
);
numeric_id!(
    /// One router process, as named in its delegation.
    RouterInstance(u16)
);
numeric_id!(
    /// A registered neuron on a subnet.
    Uid(u16)
);
/// Who is paid for an attempt: a miner's UID, or our own `house` proxy, which is paid nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Payee {
    Uid(Uid),
    House,
}

numeric_id!(
    /// A block height.
    Block(u64)
);
numeric_id!(
    /// Milliseconds since the Unix epoch.
    UnixMillis(u64)
);
numeric_id!(
    /// Whole seconds since the Unix epoch. Fits until 2106.
    UnixSecs(u32)
);

impl UnixMillis {
    /// This time plus `millis`, stopping at the end of the clock.
    #[must_use]
    pub const fn saturating_add_millis(self, millis: u64) -> Self {
        Self(self.0.saturating_add(millis))
    }
    /// Milliseconds from `earlier` to this time; zero if `earlier` is not earlier (a clock stepped
    /// back).
    pub const fn saturating_since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
    /// Whole seconds, stopping at the end of a 32-bit clock (year 2106).
    pub fn to_secs(self) -> UnixSecs {
        UnixSecs(u32::try_from(self.0 / 1_000).unwrap_or(u32::MAX))
    }
}

/// One customer request: the idempotency key for the hold, the settlement and the usage row. 128
/// random bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(u128);

impl RequestId {
    /// From 128 bits of randomness the caller generated.
    pub const fn from_random(bits: u128) -> Self {
        Self(bits)
    }
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
    pub const fn from_bytes(b: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(b))
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "req_{:032x}", self.0)
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// One try of a request against one slot, counted from 1. A retry is a new attempt, so an envelope
/// replayed from an earlier attempt is refused (experiment A). `next` stops at the limit, so a
/// retry loop cannot run away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AttemptNo(NonZeroU8);

impl AttemptNo {
    pub const FIRST: Self = Self(NonZeroU8::MIN);
    pub const fn get(self) -> u8 {
        self.0.get()
    }
    /// The next attempt, or `None` once `max` attempts have been made.
    pub fn next(self, max: u8) -> Option<Self> {
        debug_assert!(max >= 1, "at least one attempt is always allowed");
        debug_assert!(self.0.get() <= max, "an attempt beyond the limit was made");
        let next = self.0.get().checked_add(1)?;
        if next <= max { NonZeroU8::new(next).map(Self) } else { None }
    }
    /// From its number on the wire. Zero is not an attempt.
    pub fn from_wire(number: u8) -> Option<Self> {
        NonZeroU8::new(number).map(Self)
    }
}

/// A key slot inside one miner's proxy, counted from 1. The router names a slot, never a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SlotNo(NonZeroU16);

impl SlotNo {
    pub fn new(n: u16) -> Option<Self> {
        NonZeroU16::new(n).map(Self)
    }
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// One slot of one miner. 34 bytes, `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SlotId {
    pub hotkey: Hotkey,
    pub no: SlotNo,
}

/// SHA-256 of a proxy's TLS public key (SPKI). The key is generated in the enclave at every boot
/// and never stored, so this changes on restart and envelopes signed for the old one name a dead
/// proxy (experiment A).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxyIdentity(pub [u8; 32]);

impl fmt::Debug for ProxyIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proxy:")?;
        self.0[..6].iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// One chain epoch of one subnet. `end >= start` always.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "EpochIdWire", into = "EpochIdWire")]
pub struct EpochId {
    network: Network,
    netuid: Netuid,
    start: Block,
    end: Block,
}

#[derive(Serialize, Deserialize)]
struct EpochIdWire {
    network: Network,
    netuid: Netuid,
    start: Block,
    end: Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an epoch that ends before it starts")]
pub struct EpochBackwards;

impl TryFrom<EpochIdWire> for EpochId {
    type Error = EpochBackwards;
    fn try_from(wire: EpochIdWire) -> Result<Self, EpochBackwards> {
        Self::new(wire.network, wire.netuid, wire.start, wire.end).ok_or(EpochBackwards)
    }
}

impl From<EpochId> for EpochIdWire {
    fn from(id: EpochId) -> Self {
        Self { network: id.network, netuid: id.netuid, start: id.start, end: id.end }
    }
}

impl EpochId {
    pub fn new(network: Network, netuid: Netuid, start: Block, end: Block) -> Option<Self> {
        if start <= end { Some(Self { network, netuid, start, end }) } else { None }
    }
    pub const fn network(&self) -> Network {
        self.network
    }
    pub const fn netuid(&self) -> Netuid {
        self.netuid
    }
    pub const fn start(&self) -> Block {
        self.start
    }
    pub const fn end(&self) -> Block {
        self.end
    }
    /// True when `self` comes strictly after `earlier` on the same subnet, with no overlap.
    pub fn follows(&self, earlier: &Self) -> bool {
        debug_assert!(self.start <= self.end);
        debug_assert!(earlier.start <= earlier.end);
        if self.network != earlier.network {
            return false;
        }
        if self.netuid != earlier.netuid {
            return false;
        }
        earlier.end < self.start
    }
    /// True when `self` starts the block after `earlier` ends, on the same subnet: the next
    /// epoch, with none skipped (work of epoch N is paid in N+1, ADR 0009).
    pub fn immediately_follows(&self, earlier: &Self) -> bool {
        self.network == earlier.network
            && self.netuid == earlier.netuid
            && earlier.end.get().checked_add(1) == Some(self.start.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

    #[test]
    fn a_cold_long_prompt_is_not_slow_but_a_cached_one_queued_is() {
        let m = Model::DeepSeekV41Flash;
        // 220,000 uncached tokens measured at 15 to 23 s: inside the bound.
        assert!(m.slow_first_token_ms(220_000) >= 23_000);
        // The same prompt almost all cached leaves only the base: 15 s means it queued.
        assert!(m.slow_first_token_ms(4_000) < 15_000);
        assert_eq!(m.slow_first_token_ms(0), SLOW_FIRST_TOKEN_BASE_MS);
    }

    #[test]
    fn a_first_token_is_late_past_the_base_and_the_prefill_of_what_is_not_cached() {
        let m = Model::DeepSeekV41Flash;
        // A cached 131,000-token prompt answered in 4.3 s (a healthy slot's p90) is in time.
        assert!(m.late_first_token_ms(0) > 4_300);
        assert_eq!(m.late_first_token_ms(0), LATE_FIRST_TOKEN_BASE_MS);
        // The same prompt with nothing cached may take its prefill on top: 13.1 s more.
        assert_eq!(m.late_first_token_ms(131_000), 19_100);
        assert!(m.late_first_token_ms(u64::MAX) >= LATE_FIRST_TOKEN_BASE_MS);
    }

    #[test]
    fn accounts_parse_once_and_round_trip() {
        let hk: Hotkey = ALICE.parse().unwrap();
        assert_eq!(hk.to_string(), ALICE);
        assert_eq!(std::mem::size_of::<Hotkey>(), 32);
        assert_eq!(serde_json::to_string(&hk).unwrap(), format!("\"{ALICE}\""));
        assert_eq!(serde_json::from_str::<Hotkey>(&format!("\"{ALICE}\"")).unwrap(), hk);
    }

    #[test]
    fn bad_addresses_never_become_accounts() {
        assert_eq!("5Nope".parse::<Hotkey>(), Err(AccountError::Shape));
        assert_eq!("0OIl".parse::<Hotkey>(), Err(AccountError::Base58));
        let mut flipped = ALICE.to_owned();
        flipped.replace_range(10..11, "A");
        assert!(flipped.parse::<Hotkey>().is_err());
        // a Polkadot-prefixed address for the same key is refused: wrong network prefix
        assert_eq!(
            "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5".parse::<Coldkey>(),
            Err(AccountError::Shape)
        );
    }

    #[test]
    fn models_and_providers_are_closed_sets() {
        assert_eq!(Model::from_request("deepseek-v4.1-flash-1017"), Some(Model::DeepSeekV41Flash));
        assert_eq!(Model::from_request("gpt-9"), None);
        assert_eq!(
            Model::from_request("orcarouter/GLM-5.3-Flash-Uncensored-FP8"),
            Some(Model::Glm53Flash)
        );
        assert_eq!(Provider::parse("surplus"), Some(Provider::Surplus));
        assert_eq!(Provider::parse("http://evil"), None);
        assert_eq!(
            serde_json::to_string(&Model::DeepSeekV41Flash).unwrap(),
            "\"deepseek-ai/DeepSeek-V4.1-Flash-1017\""
        );
    }

    #[test]
    fn attempts_stop_at_the_limit_and_epochs_cannot_run_backwards() {
        let a = AttemptNo::FIRST;
        assert_eq!(a.next(3).unwrap().get(), 2);
        assert_eq!(a.next(3).unwrap().next(3).unwrap().next(3), None);
        assert!(SlotNo::new(0).is_none());
        let e = |s, t| EpochId::new(Network::Local, Netuid::new(2), Block::new(s), Block::new(t));
        assert!(e(200, 100).is_none());
        assert!(e(201, 300).unwrap().follows(&e(101, 200).unwrap()));
        assert!(!e(150, 300).unwrap().follows(&e(101, 200).unwrap()));
        assert!(e(201, 300).unwrap().immediately_follows(&e(101, 200).unwrap()));
        assert!(
            !e(202, 300).unwrap().immediately_follows(&e(101, 200).unwrap()),
            "one block skipped"
        );
    }

    #[test]
    fn hot_path_ids_are_copy_and_small() {
        fn copy<T: Copy>() {}
        copy::<SlotId>();
        copy::<RequestId>();
        copy::<EpochId>();
        assert_eq!(std::mem::size_of::<SlotId>(), 34);
        assert_eq!(
            RequestId::from_random(0xabc).to_string(),
            "req_00000000000000000000000000000abc"
        );
    }

    #[test]
    fn each_model_is_named_in_every_providers_spelling_and_no_other() {
        let named = [
            (Model::DeepSeekV41Flash, "deepseek-ai/DeepSeek-V4.1-Flash-1017"),
            (Model::DeepSeekV41Flash, "deepseek/deepseek-v4.1-flash-1017"),
            (Model::DeepSeekV41Flash, "DeepSeek_V4.1_Flash_1017_FP8"),
            (Model::Glm53Flash, "zai-org/GLM-5.3-Flash"),
            (Model::Glm53Flash, "z-ai/glm-5.3-flash-0828"),
            (Model::KimiK31Pro, "moonshotai/Kimi-K3.1-Pro"),
            (Model::Qwen38_27b, "Qwen/Qwen3.8-27B"),
        ];
        for (model, raw) in named {
            assert!(model.named_by(raw), "{model:?} {raw}");
            for other in Model::ALL.into_iter().filter(|m| *m != model) {
                assert!(!other.named_by(raw), "{other:?} took {raw}");
            }
        }
        for raw in
            ["DeepSeek-V4.1-Flash", "glm-5.3-flash-air", "glm-5.3-flash-", "kimi-k2", "qwen3-8b"]
        {
            assert!(Model::ALL.iter().all(|m| !m.named_by(raw)), "{raw}");
        }
    }
}
