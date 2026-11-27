//! What the router knows about a customer request before it is dispatched.
//!
//! The router never rewrites the body. It reads the few fields it needs through [`ChatView`], which
//! borrows from the bytes, and forwards those same bytes. Everything that must change in the body
//! (model id, serving mode, output limit, forced usage) is changed once, by the proxy, which has to
//! rewrite the body anyway.

use std::borrow::Cow;
use std::num::NonZeroU32;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::ids::{CustomerId, KeyId, Model, RequestId};
use crate::units::{Charge, RateCard, Tokens};

/// The authenticated caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Caller {
    pub customer: CustomerId,
    pub key: KeyId,
}

/// How the model must be served. Decision: thinking off for the launch model. A second mode would
/// be a new variant with its own whitelist entries, never a flag a customer can flip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServingMode {
    /// The proxy forces `reasoning: {"enabled": false}` and removes every reasoning field the
    /// customer sent. Verified on DeepInfra, Cheaper Inference and Surplus, where a customer
    /// could otherwise switch it on (experiment J).
    ThinkingOff,
}

/// The fields the router reads, borrowed from the body. Unknown fields are skipped without being
/// parsed into anything; strings borrow unless they contain escapes.
///
/// Parse it with [`ChatView::parse`], not `serde_json` directly: on its own the derive accepts
/// things a provider may read differently (experiment M): a JSON array in place of the object,
/// invalid UTF-8, broken escapes and unbounded nesting inside fields it skips.
///
/// One difference is known and left alone (found by fuzzing): a number too large for a float inside
/// a field the router does not read is accepted here and by Python, and refused by some strict
/// parsers. The router does not act on such a field; it forwards the body and the provider decides.
#[derive(Debug, Deserialize)]
pub struct ChatView<'a> {
    #[serde(borrow)]
    pub model: Cow<'a, str>,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub max_tokens: Option<u64>,
    #[serde(default)]
    pub max_completion_tokens: Option<u64>,
    #[serde(default)]
    pub n: Option<u64>,
    /// Raw JSON, so it borrows (an `Option<Cow<str>>` always allocates). Must be a JSON string.
    #[serde(borrow, default)]
    pub prompt_cache_key: Option<&'a RawValue>,
    #[serde(borrow)]
    pub messages: Vec<MessageView<'a>>,
}

#[derive(Debug, Deserialize)]
pub struct MessageView<'a> {
    #[serde(borrow)]
    pub role: Cow<'a, str>,
    /// The raw JSON of the content (a string or a parts array), not parsed.
    #[serde(borrow, default)]
    pub content: Option<&'a RawValue>,
}

/// Deepest nesting accepted anywhere in a body. Real chat requests stay under 10.
pub const MAX_DEPTH: u32 = 64;
/// Largest body accepted: the v1 relay's 17 MiB.
pub const BODY_BYTES_MAX: usize = 17 * 1024 * 1024;
/// Most messages in one request. The published chat template is superlinear in message count
/// (experiment I).
pub const MESSAGES_MAX: usize = 4_096;

crate::static_check!(
    MAX_DEPTH < 128,
    "below serde_json's own recursion limit, so ours is the one that fires"
);
crate::static_check!(
    OutputLimit::MAX <= u32::MAX / 2,
    "limit plus overrun allowance cannot overflow u32"
);

impl<'a> ChatView<'a> {
    /// The strict way in: the body must be valid UTF-8 (checked with SIMD, which also lets the JSON
    /// parser skip its own check: 4.9 ms down to 0.56 ms on a 2 MB non-ASCII body), a single
    /// JSON object, and nested no deeper than [`MAX_DEPTH`].
    pub fn parse(body: &'a [u8]) -> Result<Self, RequestError> {
        if body.len() > BODY_BYTES_MAX {
            return Err(RequestError::TooLarge);
        }
        let text = simdutf8::basic::from_utf8(body).map_err(|_| RequestError::Malformed)?;
        if !text.trim_ascii_start().starts_with('{') {
            return Err(RequestError::Malformed);
        }
        if !structure_ok(body, MAX_DEPTH) {
            return Err(RequestError::Malformed);
        }
        let view: Self = serde_json::from_str(text).map_err(|_| RequestError::Malformed)?;
        if view.prompt_cache_key.is_some_and(|key| !key.get().starts_with('"')) {
            return Err(RequestError::Malformed);
        }
        if view.messages.len() > MESSAGES_MAX {
            return Err(RequestError::TooLarge);
        }
        debug_assert!(text.len() == body.len());
        debug_assert!(view.messages.len() <= MESSAGES_MAX);
        Ok(view)
    }
}

/// One pass over the bytes: nesting depth outside strings, and escape sequences inside them.
///
/// The JSON parser does not look inside the strings of fields it skips, so a broken `\u` escape or
/// an unpaired surrogate there would be accepted here and read differently, or refused, by a
/// provider (found by fuzzing).
fn structure_ok(body: &[u8], depth_max: u32) -> bool {
    debug_assert!(depth_max > 0);
    debug_assert!(body.len() <= BODY_BYTES_MAX, "the loop below is bounded by the body size limit");
    let mut depth: u32 = 0;
    let mut in_string = false;
    let mut at: usize = 0;
    while let Some(&byte) = body.get(at) {
        let mut step: usize = 1;
        if in_string {
            if byte == b'\\' {
                match escape_len(body.get(at..).unwrap_or(&[])) {
                    Some(len) => step = len,
                    None => return false,
                }
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b'{' || byte == b'[' {
            depth = depth.saturating_add(1);
            if depth > depth_max {
                return false;
            }
        } else if byte == b'}' || byte == b']' {
            depth = depth.saturating_sub(1);
        }
        debug_assert!(step >= 1, "the scan always advances");
        debug_assert!(depth <= depth_max);
        at = at.saturating_add(step);
    }
    debug_assert!(at >= body.len());
    true
}

/// The length of the escape sequence that `text` starts with, or `None` if it is not a valid one. A
/// high surrogate must be followed at once by a low one; a low surrogate on its own is refused.
fn escape_len(text: &[u8]) -> Option<usize> {
    debug_assert_eq!(text.first(), Some(&b'\\'));
    let kind = *text.get(1)?;
    if matches!(kind, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
        return Some(2);
    }
    if kind != b'u' {
        return None;
    }
    let first = hex4(text.get(2..6)?)?;
    if (0xDC00..=0xDFFF).contains(&first) {
        return None;
    }
    if !(0xD800..=0xDBFF).contains(&first) {
        return Some(6);
    }
    if text.get(6..8)? != b"\\u" {
        return None;
    }
    let second = hex4(text.get(8..12)?)?;
    if (0xDC00..=0xDFFF).contains(&second) { Some(12) } else { None }
}

fn hex4(digits: &[u8]) -> Option<u32> {
    debug_assert_eq!(digits.len(), 4);
    let mut value: u32 = 0;
    for &digit in digits {
        let nibble = char::from(digit).to_digit(16)?;
        value = value.checked_mul(16)?.checked_add(nibble)?;
    }
    debug_assert!(value <= 0xFFFF);
    Some(value)
}

/// Why a request is refused before any money is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("the body is not a chat request")]
    Malformed,
    #[error("unknown model")]
    UnknownModel,
    #[error("n > 1 is not supported")]
    MultipleChoices,
    #[error("max_tokens and max_completion_tokens disagree")]
    ConflictingLimits,
    #[error("output limit out of range")]
    LimitOutOfRange,
    #[error("no messages")]
    NoMessages,
    #[error("body or message count above the limit")]
    TooLarge,
}

/// The output limit in force for a request: the customer's, or ours when they gave none. The proxy
/// writes it into the body so the provider enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OutputLimitWire", into = "OutputLimitWire")]
pub struct OutputLimit {
    tokens: NonZeroU32,
    /// True when the customer gave no limit and this is our default.
    defaulted: bool,
}

/// How a limit travels. Read back through `OutputLimit::new`, so a stored or forwarded limit obeys
/// the same range as a parsed one (found by the wire hunt: the derive accepted 4,000,000,000).
#[derive(Serialize, Deserialize)]
struct OutputLimitWire {
    tokens: u32,
    defaulted: bool,
}

impl TryFrom<OutputLimitWire> for OutputLimit {
    type Error = RequestError;
    fn try_from(wire: OutputLimitWire) -> Result<Self, RequestError> {
        Self::new(wire.tokens, wire.defaulted)
    }
}

impl From<OutputLimit> for OutputLimitWire {
    fn from(limit: OutputLimit) -> Self {
        Self { tokens: limit.tokens(), defaulted: limit.defaulted() }
    }
}

impl OutputLimit {
    pub const MAX: u32 = 65_536;
    /// A limit of 1 to `MAX` tokens. `defaulted` says it is ours, not the customer's.
    pub fn new(tokens: u32, defaulted: bool) -> Result<Self, RequestError> {
        if tokens > Self::MAX {
            return Err(RequestError::LimitOutOfRange);
        }
        let tokens = NonZeroU32::new(tokens).ok_or(RequestError::LimitOutOfRange)?;
        debug_assert!(tokens.get() <= Self::MAX);
        Ok(Self { tokens, defaulted })
    }
    pub const fn tokens(&self) -> u32 {
        self.tokens.get()
    }
    pub const fn defaulted(&self) -> bool {
        self.defaulted
    }
}

/// What keeps landing on the same slot so the provider's prompt cache is hit (decision; experiments
/// J, K). `prompt_cache_key` when the customer sends one, else customer + model + the first system
/// message + the first other message, which are the same for every turn of a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AffinityKey(u64);

impl AffinityKey {
    /// From a hash computed elsewhere. For selectors' tests, benchmarks and fuzz targets; the
    /// request path gets its key from `Admitted::parse`.
    pub const fn from_hash(hash: u64) -> Self {
        Self(hash)
    }
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A request that passed every check that needs no I/O. The only way to get one is
/// [`Admitted::parse`], so code that holds an `Admitted` never re-validates. Cloning shares the
/// body.
#[derive(Debug, Clone)]
pub struct Admitted {
    id: RequestId,
    caller: Caller,
    model: Model,
    stream: bool,
    limit: OutputLimit,
    affinity: AffinityKey,
    body: Bytes,
}

impl Admitted {
    /// Validates and extracts in one pass over the body. Allocates only the small message index.
    pub fn parse(
        id: RequestId,
        caller: Caller,
        body: Bytes,
        default_limit: NonZeroU32,
    ) -> Result<Self, RequestError> {
        let view = ChatView::parse(&body)?;
        let model = Model::from_request(&view.model).ok_or(RequestError::UnknownModel)?;
        if view.n.unwrap_or(1) != 1 {
            return Err(RequestError::MultipleChoices);
        }
        if view.messages.is_empty() {
            return Err(RequestError::NoMessages);
        }
        // n > 1 and conflicting limits are refused because the worst-case bound would be wrong
        // (experiment D).
        let limit = match (view.max_tokens, view.max_completion_tokens) {
            (Some(a), Some(b)) if a != b => return Err(RequestError::ConflictingLimits),
            (Some(x), _) | (_, Some(x)) => {
                let x = u32::try_from(x)
                    .ok()
                    .filter(|x| *x <= OutputLimit::MAX)
                    .and_then(NonZeroU32::new)
                    .ok_or(RequestError::LimitOutOfRange)?;
                OutputLimit { tokens: x, defaulted: false }
            }
            (None, None) => OutputLimit { tokens: default_limit, defaulted: true },
        };
        debug_assert!(limit.tokens() >= 1);
        debug_assert!(limit.tokens() <= OutputLimit::MAX);
        debug_assert!(!view.messages.is_empty());
        let affinity = affinity_of(caller.customer, model, &view);
        Ok(Self { id, caller, model, stream: view.stream, limit, affinity, body })
    }

    pub const fn id(&self) -> RequestId {
        self.id
    }
    pub const fn caller(&self) -> Caller {
        self.caller
    }
    pub const fn model(&self) -> Model {
        self.model
    }
    pub const fn stream(&self) -> bool {
        self.stream
    }
    pub const fn limit(&self) -> OutputLimit {
        self.limit
    }
    pub const fn affinity(&self) -> AffinityKey {
        self.affinity
    }
    /// The body exactly as the customer sent it. A clone is a reference-count bump.
    pub fn body(&self) -> &Bytes {
        &self.body
    }

    /// The most this request can cost. `counted_prompt_tokens` is our own exact count of the
    /// prompt, rendered in thinking mode (the larger of the two renderings, in case a provider
    /// runs it against instructions).
    ///
    /// There is no safe shortcut from body size. The prototype assumed "a token is at least one
    /// byte, so prompt tokens cannot exceed body bytes"; experiment I disproved it: the chat
    /// template expands tool definitions and tool calls, so a 111-byte request with one tool is
    /// 249 tokens and 4,699 bytes of tool-call arguments are 8,092 tokens. Counting costs about
    /// 3.5 ms for a 13 KB request on one core (10 us when the prefix is cached), so it runs on
    /// a blocking pool before the hold.
    pub fn bound(&self, counted_prompt_tokens: u64, overrun_allowance_tokens: u32) -> HoldBound {
        debug_assert!(self.limit.tokens() <= OutputLimit::MAX);
        debug_assert!(
            overrun_allowance_tokens <= OutputLimit::MAX,
            "an allowance larger than any answer"
        );
        let completion_tokens =
            u64::from(self.limit.tokens()).saturating_add(u64::from(overrun_allowance_tokens));
        let bound = HoldBound { prompt_tokens: counted_prompt_tokens, completion_tokens };
        debug_assert!(bound.completion_tokens >= u64::from(self.limit.tokens()));
        bound
    }
}

fn affinity_of<'a>(customer: CustomerId, model: Model, v: &ChatView<'a>) -> AffinityKey {
    // XXH3: stable across builds, processes and machines (every router must send a conversation to
    // the same slot), and 20x faster than FNV on a 100 KB system prompt (experiment M: 5 us
    // against 100 us). Parts are length-prefixed so two different splits of the same bytes
    // cannot collide.
    let mut h = xxhash_rust::xxh3::Xxh3::new();
    let mut eat = |b: &[u8]| {
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    };
    eat(&customer.get().to_le_bytes());
    eat(model.public_id().as_bytes());
    if let Some(k) = v.prompt_cache_key {
        eat(k.get().as_bytes());
        return AffinityKey(h.digest());
    }
    let raw = |m: &MessageView<'a>| m.content.map(|c| c.get().as_bytes()).unwrap_or_default();
    if let Some(sys) = v.messages.iter().find(|m| m.role == "system") {
        eat(raw(sys));
    }
    if let Some(first) = v.messages.iter().find(|m| m.role != "system") {
        eat(raw(first));
    }
    AffinityKey(h.digest())
}

/// The worst case of a request in tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldBound {
    pub prompt_tokens: u64,
    /// The output limit plus the provider's overrun allowance: some providers bill past
    /// `max_tokens` (experiment E: 16 tokens billed for a limit of 1 with thinking on).
    pub completion_tokens: u64,
}

impl HoldBound {
    pub fn worst_case(&self, rate: &RateCard) -> Charge {
        let tokens = Tokens::uncached(self.prompt_tokens, self.completion_tokens);
        let worst = rate.price().priced(tokens);
        // Nothing is cached in the worst case, so no real usage within the bound can cost more.
        debug_assert_eq!(tokens.fresh(), self.prompt_tokens);
        debug_assert!(rate.payout().priced(tokens).units() <= worst.units());
        worst
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::RateVersion;
    use crate::units::Rate;
    use crate::units::{PerToken, TokenCounts};

    const M: &str = "deepseek-ai/DeepSeek-V4.1-Flash-1017";
    fn caller() -> Caller {
        Caller { customer: CustomerId::new(7), key: KeyId::new(1) }
    }
    fn parse(body: String) -> Result<Admitted, RequestError> {
        Admitted::parse(
            RequestId::from_random(1),
            caller(),
            Bytes::from(body),
            NonZeroU32::new(4096).unwrap(),
        )
    }
    fn chat(extra: &str, first: &str) -> String {
        format!(
            r#"{{"model":"{M}",{extra}"messages":[{{"role":"system","content":"be brief"}},{{"role":"user","content":"{first}"}},{{"role":"assistant","content":"ok"}}],"unknown":{{"deep":[1,2,3]}}}}"#
        )
    }

    #[test]
    fn the_view_borrows_from_the_body_and_the_body_is_shared_not_copied() {
        let body = Bytes::from(chat(r#""stream":true,"#, "hi"));
        let v = ChatView::parse(&body).unwrap();
        assert!(matches!(v.model, Cow::Borrowed(_)), "no allocation for the model id");
        assert!(matches!(v.messages[0].role, Cow::Borrowed(_)));
        let a = Admitted::parse(
            RequestId::from_random(1),
            caller(),
            body.clone(),
            NonZeroU32::new(4096).unwrap(),
        )
        .unwrap();
        assert_eq!(a.body().as_ptr(), body.as_ptr(), "same allocation");
        assert!(a.stream() && a.limit().defaulted() && a.limit().tokens() == 4096);
    }

    #[test]
    fn bodies_a_provider_might_read_differently_are_refused() {
        // a JSON array that serde's derive would happily read as the struct, field by position
        let array =
            format!(r#"["{M}",false,null,null,null,null,[{{"role":"user","content":"hi"}}]]"#);
        assert!(
            serde_json::from_str::<ChatView<'_>>(&array).is_ok(),
            "the derive alone accepts it"
        );
        assert_eq!(parse(array).unwrap_err(), RequestError::Malformed);
        // invalid UTF-8 inside a field the router skips
        let mut bad = chat("", "hi").into_bytes();
        let at = bad.windows(4).position(|w| w == b"deep").unwrap();
        bad[at] = 0xff;
        assert_eq!(
            Admitted::parse(
                RequestId::from_random(1),
                caller(),
                Bytes::from(bad),
                NonZeroU32::new(4096).unwrap()
            )
            .unwrap_err(),
            RequestError::Malformed
        );
        // nesting far beyond any real request, hidden in an unknown field
        let deep = chat("", "hi").replace(
            r#""unknown":{"deep":[1,2,3]}"#,
            &format!(r#""unknown":{}1{}"#, "[".repeat(100), "]".repeat(100)),
        );
        assert_eq!(parse(deep).unwrap_err(), RequestError::Malformed);
        // a broken escape or an unpaired surrogate inside a field the router skips
        for bad in [r#"\ud800"#, r#"\udc00"#, r#"\ud800\u0041"#, r#"\u12"#, r#"\x41"#] {
            let body = chat("", "hi").replace(r#""deep":[1,2,3]"#, &format!(r#""deep":"{bad}""#));
            assert_eq!(parse(body).unwrap_err(), RequestError::Malformed, "{bad}");
        }
        let fine =
            chat("", "hi").replace(r#""deep":[1,2,3]"#, r#""deep":"\ud83d\ude00 \u00e9 \n \" \\""#);
        assert!(parse(fine).is_ok(), "a paired surrogate and ordinary escapes pass");
        // brackets inside strings do not count as nesting
        assert!(parse(chat("", &"[{".repeat(500))).is_ok());
        // a cache key that is not a string
        assert_eq!(
            parse(chat(r#""prompt_cache_key":{"a":1},"#, "hi")).unwrap_err(),
            RequestError::Malformed
        );
        assert_eq!(
            parse(format!("{} trailing", chat("", "hi"))).unwrap_err(),
            RequestError::Malformed
        );
    }

    #[test]
    fn every_bad_request_is_refused_before_admission() {
        assert_eq!(parse("[]".into()).unwrap_err(), RequestError::Malformed);
        assert_eq!(
            parse(chat("", "hi").replace(M, "gpt-9")).unwrap_err(),
            RequestError::UnknownModel
        );
        assert_eq!(parse(chat(r#""n":2,"#, "hi")).unwrap_err(), RequestError::MultipleChoices);
        assert_eq!(
            parse(chat(r#""max_tokens":5,"max_completion_tokens":9,"#, "hi")).unwrap_err(),
            RequestError::ConflictingLimits
        );
        assert_eq!(
            parse(chat(r#""max_tokens":0,"#, "hi")).unwrap_err(),
            RequestError::LimitOutOfRange
        );
        assert_eq!(
            parse(chat(r#""max_tokens":70000,"#, "hi")).unwrap_err(),
            RequestError::LimitOutOfRange
        );
        assert_eq!(
            parse(format!(r#"{{"model":"{M}","messages":[]}}"#)).unwrap_err(),
            RequestError::NoMessages
        );
        assert_eq!(
            parse(chat(r#""max_tokens":64,"max_completion_tokens":64,"#, "hi"))
                .unwrap()
                .limit()
                .tokens(),
            64
        );
    }

    #[test]
    fn a_conversation_keeps_its_affinity_as_it_grows_and_differs_from_other_conversations() {
        let turn1 = parse(chat("", "what is rust")).unwrap();
        let later = parse(chat("", "what is rust").replace(
            r#"{"role":"assistant","content":"ok"}"#,
            r#"{"role":"assistant","content":"a language"},{"role":"user","content":"more"}"#,
        ))
        .unwrap();
        assert_eq!(turn1.affinity(), later.affinity());
        assert_ne!(turn1.affinity(), parse(chat("", "what is go")).unwrap().affinity());
        let keyed =
            |first| parse(chat(r#""prompt_cache_key":"session-9","#, first)).unwrap().affinity();
        assert_eq!(keyed("a"), keyed("b"), "an explicit key wins over the messages");
    }

    #[test]
    fn the_bound_is_our_count_plus_the_output_limit() {
        let a = parse(chat(r#""max_tokens":64,"#, "hi")).unwrap();
        let b = a.bound(249, 16);
        assert_eq!((b.prompt_tokens, b.completion_tokens), (249, 80));
        let card = RateCard::new(
            RateVersion::new(1),
            Model::DeepSeekV41Flash,
            Rate::new(PerToken { prompt: 3_300, cached: 66, completion: 13_200 }).unwrap(),
            Rate::new(PerToken { prompt: 3_000, cached: 60, completion: 12_000 }).unwrap(),
        )
        .unwrap();
        assert_eq!(b.worst_case(&card).units().get(), b.prompt_tokens * 3_300 + 80 * 13_200);
    }
}
