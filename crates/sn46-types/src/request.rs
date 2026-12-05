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

/// How a model must be served (ADR 0028: `Model::mode`). Each mode has its own whitelist rows; it
/// is never a flag a customer can flip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServingMode {
    /// The proxy forces `reasoning: {"enabled": false}` and removes every reasoning field the
    /// customer sent. Verified on DeepInfra, Cheaper Inference and Surplus, where a customer
    /// could otherwise switch it on (experiment J).
    ThinkingOff,
    /// The proxy forces the provider's thinking-on form at its default effort and removes every
    /// reasoning field the customer sent; reasoning streams as `reasoning_content` and is billed
    /// as output.
    ThinkingOn,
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
    /// Shape-changing features a provider may refuse (ADR 0028, decision 17): read raw, only
    /// whether they are set.
    #[serde(borrow, default)]
    pub functions: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub function_call: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub logprobs: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub top_logprobs: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub response_format: Option<&'a RawValue>,
}

/// Whether a raw member is set to something: absent, `null` and `false` are not.
fn set(raw: Option<&RawValue>) -> bool {
    raw.is_some_and(|r| !matches!(r.get().trim(), "null" | "false"))
}

impl ChatView<'_> {
    /// The features this request uses that a whitelist row may lack.
    pub fn uses(&self) -> crate::snapshot::Lacks {
        let text_format = self.response_format.is_some_and(|r| {
            let compact: String = r.get().chars().filter(|c| !c.is_whitespace()).collect();
            compact == r#"{"type":"text"}"#
        });
        crate::snapshot::Lacks {
            images: self.messages.iter().any(|m| m.has_part(&IMAGE_PARTS)),
            functions: set(self.functions) || set(self.function_call),
            logprobs: set(self.logprobs) || set(self.top_logprobs),
            response_format: set(self.response_format) && !text_format,
        }
    }
}

/// One content part's `type`, the rest skipped.
#[derive(Debug, Deserialize)]
struct PartKind<'a> {
    #[serde(borrow, rename = "type", default)]
    kind: Option<Cow<'a, str>>,
}

/// Part types that carry video, in the spellings providers document.
const VIDEO_PARTS: [&str; 3] = ["video", "video_url", "input_video"];
/// Part types that carry an image.
const IMAGE_PARTS: [&str; 3] = ["image_url", "image", "input_image"];

#[derive(Debug, Deserialize)]
pub struct MessageView<'a> {
    #[serde(borrow)]
    pub role: Cow<'a, str>,
    /// The raw JSON of the content (a string or a parts array), not parsed.
    #[serde(borrow, default)]
    pub content: Option<&'a RawValue>,
}

impl MessageView<'_> {
    fn has_video(&self) -> bool {
        self.has_part(&VIDEO_PARTS)
    }

    /// Whether the content is a parts array holding a part of one of `kinds`. A string content
    /// holds none. Each part is read on its own: one that is not an object with a string `type`
    /// is skipped, never a reason to miss the image or video beside it (Codex, 5 Dec).
    fn has_part(&self, kinds: &[&str]) -> bool {
        let Some(raw) = self.content else { return false };
        if !raw.get().trim_start().starts_with('[') {
            return false;
        }
        let parts: Vec<&RawValue> = serde_json::from_str(raw.get()).unwrap_or_default();
        debug_assert!(parts.len() <= raw.get().len(), "every part takes at least a byte");
        parts.iter().any(|part| match serde_json::from_str::<PartKind<'_>>(part.get()) {
            Ok(p) => p.kind.as_deref().is_some_and(|k| kinds.contains(&k)),
            // A part whose type cannot be read (a repeated `type`, which a provider reads last
            // wins) holds a kind it names anywhere as a string (Codex, 5 Dec).
            Err(_) => kinds.iter().any(|k| names(part.get(), k)),
        })
    }
}

/// Whether `json` has `"word"` in it: the word as a whole JSON string.
fn names(json: &str, word: &str) -> bool {
    debug_assert!(!word.is_empty() && !word.contains('"'));
    let bytes = json.as_bytes();
    json.match_indices(word).any(|(at, _)| {
        let before = at.checked_sub(1).and_then(|i| bytes.get(i));
        let after = at.checked_add(word.len()).and_then(|i| bytes.get(i));
        before == Some(&b'"') && after == Some(&b'"')
    })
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

/// The whole body is one JSON value, valid against the full grammar, nested at most `depth_max`
/// deep, with every escape a scalar value or a surrogate pair: checked by the shared strict
/// scanner ([`crate::json`]).
///
/// The JSON parser does not look inside the strings of fields it skips, so a broken `\u` escape or
/// an unpaired surrogate there would be accepted by it and read differently, or refused, by a
/// provider (found by fuzzing).
fn structure_ok(body: &[u8], depth_max: u32) -> bool {
    debug_assert!(depth_max > 0 && depth_max <= crate::json::DEPTH_BITS);
    let start = crate::json::ws(body, 0);
    crate::json::skip(body, start, depth_max)
        .is_some_and(|end| crate::json::ws(body, end) == body.len())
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
    /// No model is served with video input yet (ADR 0028); images are accepted.
    #[error("video input is not supported")]
    VideoUnsupported,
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
    /// The largest limit of any model (`Model::output_max`); each model's own bound is checked
    /// when a request is parsed.
    pub const MAX: u32 = 131_072;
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
    uses: crate::snapshot::Lacks,
    body: Bytes,
}

impl Admitted {
    /// Validates and extracts in one pass over the body. Allocates only the small message index.
    pub fn parse(id: RequestId, caller: Caller, body: Bytes) -> Result<Self, RequestError> {
        let view = ChatView::parse(&body)?;
        let model = Model::from_request(&view.model).ok_or(RequestError::UnknownModel)?;
        if view.messages.iter().any(MessageView::has_video) {
            return Err(RequestError::VideoUnsupported);
        }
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
                    .filter(|x| *x <= model.output_max())
                    .and_then(NonZeroU32::new)
                    .ok_or(RequestError::LimitOutOfRange)?;
                OutputLimit { tokens: x, defaulted: false }
            }
            (None, None) => OutputLimit::new(model.output_default(), true)?,
        };
        debug_assert!(limit.tokens() >= 1);
        debug_assert!(limit.tokens() <= model.output_max());
        debug_assert!(
            !limit.defaulted() || limit.tokens() == model.output_default(),
            "the model's default"
        );
        debug_assert!(!view.messages.is_empty());
        let affinity = affinity_of(caller.customer, model, &view);
        let uses = view.uses();
        debug_assert!(!uses.images || view.messages.iter().any(|m| m.content.is_some()));
        Ok(Self { id, caller, model, stream: view.stream, limit, affinity, uses, body })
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
    /// The features this request uses that a whitelist row may lack: routing skips such rows.
    pub const fn uses(&self) -> crate::snapshot::Lacks {
        self.uses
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
        worst
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::RateVersion;
    use crate::snapshot::Lacks;
    use crate::units::PerToken;
    use crate::units::Rate;

    const M: &str = "deepseek-ai/DeepSeek-V4.1-Flash-1017";
    fn caller() -> Caller {
        Caller { customer: CustomerId::new(7), key: KeyId::new(1) }
    }
    fn parse(body: String) -> Result<Admitted, RequestError> {
        Admitted::parse(RequestId::from_random(1), caller(), Bytes::from(body))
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
        let a = Admitted::parse(RequestId::from_random(1), caller(), body.clone()).unwrap();
        assert_eq!(a.body().as_ptr(), body.as_ptr(), "same allocation");
        assert!(a.stream() && a.limit().defaulted() && a.limit().tokens() == 32_768);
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
            Admitted::parse(RequestId::from_random(1), caller(), Bytes::from(bad)).unwrap_err(),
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

    #[test]
    fn each_model_has_its_own_default_and_largest_output_limit() {
        let body = |model: &str, extra: &str| {
            format!(r#"{{"model":"{model}",{extra}"messages":[{{"role":"user","content":"hi"}}]}}"#)
        };
        for (model, default, max) in [
            (M, 32_768, 65_536),
            ("glm-5.3-flash", 65_536, 131_072),
            ("moonshotai/kimi-k3.1-pro", 65_536, 131_072),
            ("Qwen/Qwen3.8-27B", 65_536, 131_072),
        ] {
            let a = parse(body(model, "")).unwrap();
            assert_eq!((a.limit().tokens(), a.limit().defaulted()), (default, true), "{model}");
            let a = parse(body(model, &format!(r#""max_tokens":{max},"#))).unwrap();
            assert_eq!(a.limit().tokens(), max, "{model}");
            let over = body(model, &format!(r#""max_tokens":{},"#, max + 1));
            assert_eq!(parse(over).unwrap_err(), RequestError::LimitOutOfRange, "{model}");
        }
    }

    #[test]
    fn video_is_refused_and_images_and_odd_parts_are_not() {
        let with = |part: &str| {
            format!(
                r#"{{"model":"{M}","messages":[{{"role":"user","content":[{{"type":"text","text":"x"}},{part}]}}]}}"#
            )
        };
        for kind in ["video", "video_url", "input_video"] {
            let part =
                format!(r#"{{"type":"{kind}","{kind}":{{"url":"https://v.example/a.mp4"}}}}"#);
            assert_eq!(parse(with(&part)).unwrap_err(), RequestError::VideoUnsupported, "{kind}");
        }
        let image = r#"{"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="}}"#;
        assert!(parse(with(image)).is_ok());
        assert!(parse(with(r#""a string part""#)).is_ok(), "a part that is no object passes on");
        assert!(parse(with(r#"{"no_type":1}"#)).is_ok());
    }

    #[test]
    fn a_request_says_which_features_a_row_may_lack() {
        let with = |extra: &str, content: &str| {
            parse(format!(
                r#"{{"model":"{M}",{extra}"messages":[{{"role":"user","content":{content}}}]}}"#
            ))
            .unwrap()
            .uses()
        };
        assert_eq!(with("", r#""hi""#), Lacks::NONE);
        let image = r#"[{"type":"image_url","image_url":{"url":"data:,"}}]"#;
        assert_eq!(with("", image), Lacks { images: true, ..Lacks::NONE });
        let f = r#""functions":[{"name":"f"}],"#;
        assert_eq!(with(f, r#""hi""#), Lacks { functions: true, ..Lacks::NONE });
        assert_eq!(with(r#""logprobs":true,"#, r#""hi""#).logprobs, true);
        assert_eq!(with(r#""logprobs":false,"functions":null,"#, r#""hi""#), Lacks::NONE);
        let json = r#""response_format":{"type":"json_object"},"#;
        assert!(with(json, r#""hi""#).response_format);
        let text = r#""response_format":{ "type": "text" },"#;
        assert!(!with(text, r#""hi""#).response_format, "plain text is no format at all");
        assert!(Lacks { images: true, ..Lacks::NONE }.refuses(with("", image)));
        assert!(!Lacks { functions: true, ..Lacks::NONE }.refuses(with("", image)));
        // A part that does not read as a typed object never hides the image beside it.
        let mixed = r#"["odd",{"type":7},{"type":"image_url","image_url":{"url":"data:,"}}]"#;
        assert!(with("", mixed).images);
        let video = format!(
            r#"{{"model":"{M}","messages":[{{"role":"user","content":
            [{{"type":7}},{{"type":"video_url","video_url":{{"url":"x"}}}}]}}]}}"#
        );
        assert_eq!(parse(video).err(), Some(RequestError::VideoUnsupported));
        // A repeated `type` is read as a provider reading the last one would.
        let twice = r#"[{"type":"text","type":"image_url","image_url":{"url":"data:,"}}]"#;
        assert!(with("", twice).images);
        let video = format!(
            r#"{{"model":"{M}","messages":[{{"role":"user","content":
            [{{"type":"video_url","type":"video_url","video_url":{{"url":"x"}}}}]}}]}}"#
        );
        assert_eq!(parse(video).err(), Some(RequestError::VideoUnsupported));
    }
}
