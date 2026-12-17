//! Errors: what went wrong inside, and the only things a customer may ever be told.
//!
//! Two types, one direction.
//!
//! [`Failure`] is the internal truth: every way a request can fail to complete, with as much detail
//! as we have. It goes to logs and metrics. It is never serialised to a customer.
//!
//! [`PublicError`] is the closed list of answers a customer can receive. Each has a fixed status,
//! type, code and message written in this file. The only way to get one is [`Failure::public`],
//! whose `match` has no wildcard: adding a new failure does not compile until someone decides what
//! the customer sees for it.
//!
//! Nothing from a provider or a miner can reach a customer by accident, because `PublicError` has
//! nowhere to put it. The one exception is a provider's own complaint about the customer's request
//! (a 4xx), which is useful to the customer: that text travels as [`Scrubbed`], a type that can
//! only be made by the scrubber.
//!
//! The wire bodies for the cases the v1 relay already answers are kept byte for byte, so the
//! customer integrated with the relay today sees no change.

use std::fmt;

use crate::ids::{Model, Provider};
use crate::outcome::{AttemptFailure, FaultSide};
use crate::request::RequestError;
use crate::snapshot::Lacks;
use crate::units::Charge;

// ------------------------------------------------------------------ what happened (internal)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailure {
    Missing,
    Malformed,
    Unknown,
    Revoked,
    Expired,
    CustomerDisabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overload {
    /// The router's own in-flight cap.
    Global,
    /// This customer's in-flight cap.
    Customer,
    /// No usable slot has room for this model.
    NoCapacity,
    /// Shutting down: no new requests.
    Draining,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternalFault {
    MoneyStore,
    Registry,
    Bug,
}

/// A provider said the customer's request is at fault. `kind` is our reading of it; `message` is
/// the provider's text after scrubbing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFault {
    pub kind: ClientFaultKind,
    pub message: Scrubbed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientFaultKind {
    ContextLengthExceeded,
    PayloadTooLarge,
    InvalidParameter,
    Unprocessable,
    Other,
}

/// Why no provider a request may use can ever take it: not a lack of capacity, so a retry never
/// helps and the customer is told what to change. Judged over every provider the request's pot may
/// use, whatever their health or room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfit {
    /// The body is larger than every provider's body limit; `limit_bytes` is the largest.
    Body { limit_bytes: u32, body_bytes: u64 },
    /// The prompt bound plus the output limit is more than every provider's context;
    /// `limit_tokens` is the largest.
    Context { limit_tokens: u32, tokens: u64 },
    /// Every provider refuses a feature the request uses: these.
    Feature(Lacks),
    /// Each provider refuses it, for reasons no one limit explains.
    Mixed,
}

/// Every way a request fails to complete normally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Auth(AuthFailure),
    MethodNotAllowed,
    NoSuchRoute,
    Request(RequestError),
    BodyTooLarge,
    InsufficientCredit {
        available: Charge,
    },
    /// The request id is already held or was settled a moment ago (S9): refused at the hold, so
    /// two requests can never share one settlement.
    DuplicateRequest,
    Overloaded(Overload),
    /// No provider the request may use can ever take it.
    Unfit(Unfit),
    /// Every attempt failed before output. Slots tried, in order, with why each failed.
    NotServed {
        attempts: Vec<(Provider, AttemptFailure)>,
    },
    /// A provider refused the request as the customer's fault. Not retried.
    Client(ClientFault),
    /// Output began, then the stream broke.
    Interrupted(FaultSide),
    /// The customer went away before any output. Nobody is told anything (G6).
    CustomerLeft,
    Internal(InternalFault),
}

impl Failure {
    /// A stable label for logs and metrics. Never sent to a customer.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Auth(AuthFailure::Missing) => "auth_missing",
            Self::Auth(AuthFailure::Malformed) => "auth_malformed",
            Self::Auth(AuthFailure::Unknown) => "auth_unknown",
            Self::Auth(AuthFailure::Revoked) => "auth_revoked",
            Self::Auth(AuthFailure::Expired) => "auth_expired",
            Self::Auth(AuthFailure::CustomerDisabled) => "auth_customer_disabled",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::NoSuchRoute => "no_such_route",
            Self::Request(RequestError::Malformed) => "request_malformed",
            Self::Request(RequestError::UnknownModel) => "request_unknown_model",
            Self::Request(RequestError::MultipleChoices) => "request_n_above_one",
            Self::Request(RequestError::ConflictingLimits) => "request_conflicting_limits",
            Self::Request(RequestError::LimitOutOfRange) => "request_limit_out_of_range",
            Self::Request(RequestError::NoMessages) => "request_no_messages",
            Self::Request(RequestError::TooLarge) => "request_too_large",
            Self::Request(RequestError::VideoUnsupported) => "request_video_unsupported",
            Self::BodyTooLarge => "body_too_large",
            Self::InsufficientCredit { .. } => "insufficient_credit",
            Self::DuplicateRequest => "duplicate_request",
            Self::Overloaded(Overload::Global) => "overloaded_global",
            Self::Overloaded(Overload::Customer) => "overloaded_customer",
            Self::Overloaded(Overload::NoCapacity) => "overloaded_no_capacity",
            Self::Overloaded(Overload::Draining) => "overloaded_draining",
            Self::Unfit(Unfit::Body { .. }) => "unfit_body",
            Self::Unfit(Unfit::Context { .. }) => "unfit_context",
            Self::Unfit(Unfit::Feature(_)) => "unfit_feature",
            Self::Unfit(Unfit::Mixed) => "unfit_mixed",
            Self::NotServed { attempts } => match summarise(attempts) {
                NotServedAs::Busy => "not_served_busy",
                NotServedAs::Timeout => "not_served_timeout",
                NotServedAs::Unavailable => "not_served_unavailable",
            },
            Self::Client(_) => "client_fault",
            Self::Interrupted(FaultSide::Miner) => "interrupted_miner",
            Self::Interrupted(FaultSide::Router) => "interrupted_router",
            Self::CustomerLeft => "customer_left",
            Self::Internal(InternalFault::MoneyStore) => "internal_money_store",
            Self::Internal(InternalFault::Registry) => "internal_registry",
            Self::Internal(InternalFault::Bug) => "internal_bug",
        }
    }

    /// What the customer is told. Total, with no wildcard arm: a new failure must be given a public
    /// face here.
    ///
    /// Rules, following the v1 relay:
    /// - every authentication failure looks the same, so a caller cannot tell a revoked key from a
    ///   wrong one;
    /// - when every slot was busy the customer is told to slow down (429); when attempts timed out,
    ///   504; any other mix, 503. Which miner or provider failed, and why, is never said;
    /// - a money store that did not answer in time is our hiccup and passes: 503 with
    ///   `Retry-After`, like a router with no capacity; any other internal fault is a 500 with no
    ///   detail;
    /// - a customer who left is told nothing: `None`.
    pub fn public(&self) -> Option<PublicError> {
        let public = match self {
            Self::Auth(
                AuthFailure::Missing
                | AuthFailure::Malformed
                | AuthFailure::Unknown
                | AuthFailure::Revoked
                | AuthFailure::Expired
                | AuthFailure::CustomerDisabled,
            ) => PublicError::InvalidApiKey,
            Self::MethodNotAllowed => PublicError::MethodNotAllowed,
            Self::NoSuchRoute => PublicError::NotFound,
            Self::Request(RequestError::UnknownModel) => PublicError::ModelNotFound,
            Self::Request(RequestError::Malformed) => {
                PublicError::BadRequest(BadRequest::Malformed)
            }
            Self::Request(RequestError::MultipleChoices) => {
                PublicError::BadRequest(BadRequest::MultipleChoices)
            }
            Self::Request(RequestError::ConflictingLimits) => {
                PublicError::BadRequest(BadRequest::ConflictingLimits)
            }
            Self::Request(RequestError::LimitOutOfRange) => {
                PublicError::BadRequest(BadRequest::LimitOutOfRange)
            }
            Self::Request(RequestError::NoMessages) => {
                PublicError::BadRequest(BadRequest::NoMessages)
            }
            Self::Request(RequestError::TooLarge) => PublicError::PayloadTooLarge,
            Self::Request(RequestError::VideoUnsupported) => {
                PublicError::BadRequest(BadRequest::VideoUnsupported)
            }
            Self::BodyTooLarge => PublicError::PayloadTooLarge,
            Self::InsufficientCredit { available: _ } => PublicError::InsufficientCredit,
            Self::DuplicateRequest => PublicError::DuplicateRequest,
            Self::Overloaded(Overload::Global | Overload::Customer) => {
                PublicError::TooManyRequests { retry_after_secs: 5 }
            }
            Self::Overloaded(Overload::NoCapacity | Overload::Draining) => {
                PublicError::Unavailable { retry_after_secs: 5 }
            }
            Self::Unfit(unfit) => PublicError::Unfit(*unfit),
            Self::NotServed { attempts } => match summarise(attempts) {
                NotServedAs::Busy => PublicError::TooManyRequests { retry_after_secs: 5 },
                NotServedAs::Timeout => PublicError::Timeout,
                NotServedAs::Unavailable => PublicError::Unavailable { retry_after_secs: 30 },
            },
            Self::Client(fault) => PublicError::Rejected(fault.clone()),
            Self::Interrupted(FaultSide::Miner | FaultSide::Router) => PublicError::Interrupted,
            Self::CustomerLeft => return None,
            Self::Internal(InternalFault::MoneyStore) => {
                PublicError::Unavailable { retry_after_secs: 5 }
            }
            Self::Internal(InternalFault::Registry | InternalFault::Bug) => PublicError::Internal,
        };
        Some(public)
    }
}

impl Unfit {
    /// What the customer is told: the limit and what the request asked for.
    fn message(self) -> String {
        debug_assert!(
            !matches!(self, Self::Feature(features) if features.is_none()),
            "a feature refusal names a feature"
        );
        match self {
            Self::Body { limit_bytes, body_bytes } => format!(
                "the request body is {body_bytes} bytes; the most this model accepts is \
                 {limit_bytes} bytes"
            ),
            Self::Context { limit_tokens, tokens } => format!(
                "This model's maximum context length is {limit_tokens} tokens. However, this \
                 request may need up to {tokens} tokens (the prompt plus the output limit). \
                 Please reduce the length of the messages or the output limit."
            ),
            Self::Feature(features) => {
                format!("no provider of this model supports {}", features.names().join(", "))
            }
            Self::Mixed => "no provider of this model accepts this request: its size, context \
                            and features together exceed what each one takes"
                .to_owned(),
        }
    }
}

enum NotServedAs {
    Busy,
    Timeout,
    Unavailable,
}

fn summarise(attempts: &[(Provider, AttemptFailure)]) -> NotServedAs {
    let all =
        |f: fn(&AttemptFailure) -> bool| !attempts.is_empty() && attempts.iter().all(|(_, a)| f(a));
    if all(|a| matches!(a, AttemptFailure::Busy { .. })) {
        NotServedAs::Busy
    } else if all(|a| matches!(a, AttemptFailure::Timeout)) {
        NotServedAs::Timeout
    } else {
        NotServedAs::Unavailable
    }
}

impl From<RequestError> for Failure {
    fn from(e: RequestError) -> Self {
        Self::Request(e)
    }
}

// ------------------------------------------------------------------ what the customer is told

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadRequest {
    Malformed,
    MultipleChoices,
    ConflictingLimits,
    LimitOutOfRange,
    NoMessages,
    VideoUnsupported,
}

/// The closed list of answers a customer can receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicError {
    InvalidApiKey,
    MethodNotAllowed,
    NotFound,
    ModelNotFound,
    BadRequest(BadRequest),
    PayloadTooLarge,
    InsufficientCredit,
    /// 409: the request id is in use (S9).
    DuplicateRequest,
    TooManyRequests {
        retry_after_secs: u32,
    },
    Unavailable {
        retry_after_secs: u32,
    },
    Timeout,
    /// Only ever sent inside a stream that had already started.
    Interrupted,
    /// A provider's complaint about the request, passed on scrubbed.
    Rejected(ClientFault),
    /// No provider of the model can take the request: what limit it is over, never retried.
    Unfit(Unfit),
    Internal,
}

/// The fixed part of a public error.
struct Face {
    status: u16,
    kind: &'static str,
    code: Option<&'static str>,
    message: &'static str,
}

const fn face(
    status: u16,
    kind: &'static str,
    code: Option<&'static str>,
    message: &'static str,
) -> Face {
    Face { status, kind, code, message }
}

impl PublicError {
    fn face(&self) -> Face {
        match self {
            Self::InvalidApiKey
            | Self::MethodNotAllowed
            | Self::NotFound
            | Self::TooManyRequests { .. }
            | Self::Unavailable { .. }
            | Self::Timeout
            | Self::Interrupted => self.face_relay(),
            Self::BadRequest(kind) => Self::face_bad_request(*kind),
            Self::Rejected(fault) => Self::face_rejected(fault.kind),
            Self::Unfit(unfit) => Self::face_unfit(*unfit),
            Self::ModelNotFound
            | Self::PayloadTooLarge
            | Self::InsufficientCredit
            | Self::DuplicateRequest
            | Self::Internal => self.face_v2(),
        }
    }

    /// Byte-compatible with the v1 relay's answers.
    fn face_relay(&self) -> Face {
        const INVALID: &str = "invalid_request_error";
        match self {
            Self::InvalidApiKey => face(401, INVALID, Some("invalid_api_key"), "invalid api key"),
            Self::MethodNotAllowed => face(405, INVALID, None, "method not allowed"),
            Self::NotFound => face(404, INVALID, None, "not found"),
            Self::TooManyRequests { .. } => face(
                429,
                "rate_limit_error",
                Some("rate_limit_exceeded"),
                "too many concurrent requests",
            ),
            Self::Unavailable { .. } => {
                face(503, "service_unavailable", None, "upstream capacity unavailable")
            }
            Self::Timeout => face(504, "timeout_error", None, "upstream timeout"),
            _ => {
                debug_assert!(
                    matches!(self, Self::Interrupted),
                    "face() sends only relay errors here"
                );
                face(200, "upstream_error", None, "upstream stream interrupted")
            }
        }
    }

    /// New in v2.
    fn face_v2(&self) -> Face {
        const INVALID: &str = "invalid_request_error";
        match self {
            Self::ModelNotFound => face(
                404,
                INVALID,
                Some("model_not_found"),
                "the model does not exist or is not served",
            ),
            Self::PayloadTooLarge => {
                face(413, INVALID, Some("payload_too_large"), "the request body is too large")
            }
            Self::InsufficientCredit => face(
                402,
                "insufficient_quota",
                Some("insufficient_credit"),
                "not enough credit for the worst case of this request",
            ),
            Self::DuplicateRequest => face(
                409,
                INVALID,
                Some("duplicate_request"),
                "a request with this id is already in progress",
            ),
            _ => {
                debug_assert!(matches!(self, Self::Internal), "face() sends only v2 errors here");
                face(500, "server_error", None, "internal error")
            }
        }
    }

    fn face_bad_request(kind: BadRequest) -> Face {
        const INVALID: &str = "invalid_request_error";
        let (code, message) = match kind {
            BadRequest::Malformed => {
                ("invalid_body", "the request body is not a valid chat completion request")
            }
            BadRequest::MultipleChoices => ("unsupported_n", "n greater than 1 is not supported"),
            BadRequest::ConflictingLimits => {
                ("conflicting_limits", "max_tokens and max_completion_tokens disagree")
            }
            BadRequest::LimitOutOfRange => {
                ("limit_out_of_range", "the output token limit is out of range")
            }
            BadRequest::NoMessages => ("no_messages", "messages must not be empty"),
            BadRequest::VideoUnsupported => ("video_unsupported", "video input is not supported"),
        };
        face(400, INVALID, Some(code), message)
    }

    /// The message names the limit, so the fixed message is empty ([`Unfit::message`]). A context
    /// too long is OpenAI's `context_length_exceeded`, which client libraries recognise.
    fn face_unfit(unfit: Unfit) -> Face {
        const INVALID: &str = "invalid_request_error";
        debug_assert!(
            match unfit {
                Unfit::Body { limit_bytes, body_bytes } => u64::from(limit_bytes) < body_bytes,
                Unfit::Context { limit_tokens, tokens } => u64::from(limit_tokens) < tokens,
                Unfit::Feature(_) | Unfit::Mixed => true,
            },
            "an unfit request is over the limit it is told"
        );
        match unfit {
            Unfit::Body { .. } => face(413, INVALID, Some("payload_too_large"), ""),
            Unfit::Context { .. } => face(400, INVALID, Some("context_length_exceeded"), ""),
            Unfit::Feature(_) => face(400, INVALID, Some("unsupported_feature"), ""),
            Unfit::Mixed => face(400, INVALID, Some("unsupported_request"), ""),
        }
    }

    /// The message of a rejection is the provider's scrubbed text, so the fixed message is empty.
    fn face_rejected(kind: ClientFaultKind) -> Face {
        const INVALID: &str = "invalid_request_error";
        match kind {
            ClientFaultKind::ContextLengthExceeded => {
                face(400, INVALID, Some("context_length_exceeded"), "")
            }
            ClientFaultKind::PayloadTooLarge => face(413, INVALID, Some("payload_too_large"), ""),
            ClientFaultKind::InvalidParameter => face(400, INVALID, Some("invalid_parameter"), ""),
            ClientFaultKind::Unprocessable => face(422, INVALID, Some("unprocessable"), ""),
            ClientFaultKind::Other => face(400, INVALID, None, ""),
        }
    }

    /// The HTTP status when the error is the whole response. `None` for `Interrupted`, which only
    /// ever travels as an event inside a stream whose head already said 200 (G6).
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Interrupted => None,
            _ => Some(self.face().status),
        }
    }

    /// Seconds for the `Retry-After` header. Every refusal a client may retry carries one
    /// (experiment F: retrying clients produced 294,000 refusals in 15 s without it).
    pub fn retry_after_secs(&self) -> Option<u32> {
        match self {
            Self::TooManyRequests { retry_after_secs } | Self::Unavailable { retry_after_secs } => {
                Some(*retry_after_secs)
            }
            Self::Timeout => Some(30),
            _ => None,
        }
    }

    fn message(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Rejected(fault) => fault.message.as_str().into(),
            Self::Unfit(unfit) => unfit.message().into(),
            other => other.face().message.into(),
        }
    }

    /// The JSON body, appended to `out`. OpenAI's error shape:
    /// `{"error":{"message","type"[,"code"]}}`.
    pub fn write_json(&self, out: &mut Vec<u8>) {
        let face = self.face();
        out.extend_from_slice(br#"{"error":{"message":"#);
        write_json_string(&self.message(), out);
        out.extend_from_slice(br#","type":""#);
        out.extend_from_slice(face.kind.as_bytes());
        out.push(b'"');
        if let Some(code) = face.code {
            out.extend_from_slice(br#","code":""#);
            out.extend_from_slice(code.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"}}");
    }

    /// The same error as one SSE event, for a response whose headers have already been sent.
    pub fn write_sse(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"data: ");
        self.write_json(out);
        out.extend_from_slice(b"\n\n");
    }

    pub fn to_json(&self) -> String {
        let mut bytes = Vec::with_capacity(160);
        self.write_json(&mut bytes);
        debug_assert!(std::str::from_utf8(&bytes).is_ok(), "only UTF-8 is written");
        debug_assert!(bytes.starts_with(br#"{"error":{"message":""#));
        debug_assert!(bytes.ends_with(b"}}"));
        String::from_utf8(bytes).unwrap_or_default()
    }
}

fn write_json_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br"\\"),
            '\n' => out.extend_from_slice(br"\n"),
            '\r' => out.extend_from_slice(br"\r"),
            '\t' => out.extend_from_slice(br"\t"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes())
            }
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out.push(b'"');
}

// ------------------------------------------------------------------ provider text that may be
// shown

/// A provider's error text that is safe to show: one line, bounded, with the provider's name, its
/// model ids, any URL, email address and long identifier removed. The only constructor is
/// [`Scrubbed::from_provider`], so a raw provider string cannot be put where a `Scrubbed` is
/// required.
#[derive(Clone, PartialEq, Eq)]
pub struct Scrubbed(String);

/// Longest message passed on, in characters.
pub const SCRUBBED_MAX_CHARS: usize = 300;

/// Names that must never appear in what a customer reads: every provider, common spellings, and
/// words that would describe how we serve.
const HIDDEN: &[&str] = &[
    // Every launch provider (`Provider::scrub_names`; a test keeps the two in step).
    "deepinfra",
    "deep infra",
    "cheaperinference",
    "cheaper inference",
    "surplusintelligence",
    "surplus intelligence",
    "surplus",
    "openscale",
    "open scale",
    "libertai",
    "libert.ai",
    "libert ai",
    "fireworks",
    "engy",
    "inference.net",
    "inferencenet",
    "kuzco",
    "telnyx",
    "nearai",
    "near.ai",
    "near ai",
    "near-ai",
    "primeintellect",
    "prime intellect",
    "prime-intellect",
    "redpill",
    "red pill",
    "phala",
    "opencode",
    "open code",
    "nanogpt",
    "nano-gpt",
    "nano gpt",
    "saygm",
    "say gm",
    "gm_live_",
    // Other gateways and hosts, and words that would describe how we serve.
    "runware",
    "openrouter",
    "togetherai",
    "together.ai",
    "together ai",
    "novita",
    "nebius",
    "chutes",
    "bittensor",
    "miner",
    "subnet",
    "sn46",
];

/// What a hidden name, a link or an identifier is replaced with. Neither contains a hidden name.
const REPLACED_NAME: &str = "upstream";
const REPLACED_NAME_SPACED: &str = " upstream ";
const REPLACED_TOKEN: &str = "[removed]";
/// What is shown when nothing is left.
const EMPTY_MESSAGE: &str = "the request was rejected";
/// Input beyond this many characters is not looked at.
const SCRUB_INPUT_CHARS_MAX: usize = 4 * SCRUBBED_MAX_CHARS;

impl Scrubbed {
    /// `upstream_model`: the provider's own id for the model that was asked for; it is shown as the
    /// public id.
    pub fn from_provider(raw: &str, model: Model, upstream_model: &str) -> Self {
        let public = model.public_id();
        // One line, bounded while scanning.
        let mut text: String = raw
            .chars()
            .take(SCRUB_INPUT_CHARS_MAX)
            .map(|c| if c.is_control() || c.is_whitespace() { ' ' } else { c })
            .collect();
        if !upstream_model.is_empty() && upstream_model != public {
            text = text.replace(upstream_model, public);
        }
        // A support footer and everything after it.
        for marker in ["Unusual bug?", "unusual bug?", "Request ID", "request id", "request_id"] {
            if let Some(at) = text.find(marker) {
                text.truncate(at);
            }
        }
        // Two-word names first, replaced with spaces around them: found by fuzzing, replacing "deep
        // infra" inside "hdeep infrainer" after the word pass glued the pieces into
        // "hupstreaminer", which names a miner.
        // Runs of spaces are collapsed before looking for them: found by fuzzing, "deep<control>
        // infra" became "deep  infra", slipped past the two-word match, and was joined back
        // to one space afterwards.
        let text: String =
            text.split(' ').filter(|word| !word.is_empty()).collect::<Vec<_>>().join(" ");
        let text = scrub_spaced_names(text);
        let mut out = String::with_capacity(text.len());
        for word in text.split(' ').filter(|word| !word.is_empty()) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&scrub_word(word, public));
        }
        let out: String = out.trim().chars().take(SCRUBBED_MAX_CHARS).collect();
        let scrubbed = Self(if out.trim().is_empty() { EMPTY_MESSAGE.to_owned() } else { out });
        scrubbed.debug_check(public);
        scrubbed
    }

    /// What is true of every scrubbed message. The fuzzer leans on this.
    fn debug_check(&self, public_model: &str) {
        debug_assert!(!self.0.is_empty());
        debug_assert!(self.0.chars().count() <= SCRUBBED_MAX_CHARS);
        debug_assert!(!self.0.chars().any(char::is_control), "one line, no control characters");
        let without_model = self.0.replace(public_model, " ").to_ascii_lowercase();
        for hidden in HIDDEN {
            debug_assert!(
                !without_model.contains(hidden),
                "a hidden name survived scrubbing: {hidden}"
            );
        }
        debug_assert!(!without_model.contains("://"), "a link survived scrubbing");
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One word, made safe. The public model id is the only long token allowed through, and only as
/// itself: whatever is attached to it is judged on its own.
fn scrub_word(word: &str, public_model: &str) -> String {
    debug_assert!(!word.is_empty());
    debug_assert!(!word.contains(' '));
    let rest = word.replace(public_model, "");
    let rest_lower = rest.to_ascii_lowercase();
    let has_model = rest.len() < word.len();
    let is_link =
        rest_lower.contains("://") || rest_lower.contains("www.") || rest_lower.contains('@');
    let alphanumeric = rest.chars().filter(char::is_ascii_alphanumeric).count();
    // Twenty or more characters, nine in ten of them letters or digits: an account id, a key, a
    // hash, an address.
    let is_identifier =
        rest.len() >= 20 && alphanumeric.saturating_mul(10) >= rest.len().saturating_mul(9);
    let names_hidden = HIDDEN.iter().any(|hidden| rest_lower.contains(hidden));
    if is_link || is_identifier {
        return REPLACED_TOKEN.to_owned();
    }
    if names_hidden {
        return REPLACED_NAME.to_owned();
    }
    if has_model && !rest.chars().all(|c| c.is_ascii_punctuation()) {
        // Something other than punctuation is glued to the model id: show the id alone.
        return public_model.to_owned();
    }
    word.to_owned()
}

/// Two-word names ("deep infra") survive word-by-word scrubbing. Bounded: every pass removes one
/// occurrence and the replacement contains no hidden name.
fn scrub_spaced_names(mut text: String) -> String {
    // Each pass removes one occurrence of at least nine bytes and adds ten, so occurrences bound
    // the passes.
    let passes_max = text.len().saturating_add(1);
    let mut passes: usize = 0;
    for hidden in HIDDEN.iter().filter(|hidden| hidden.contains(' ')) {
        loop {
            let lowered = text.to_ascii_lowercase();
            debug_assert_eq!(lowered.len(), text.len(), "ASCII lowercasing keeps byte offsets");
            let Some(at) = lowered.find(hidden) else { break };
            let end = at.saturating_add(hidden.len());
            if !text.is_char_boundary(at) || !text.is_char_boundary(end) {
                break;
            }
            text.replace_range(at..end, REPLACED_NAME_SPACED);
            passes = passes.saturating_add(1);
            if passes > passes_max {
                debug_assert!(false, "scrubbing did not converge");
                return EMPTY_MESSAGE.to_owned();
            }
        }
    }
    text
}

impl fmt::Debug for Scrubbed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Scrubbed({:?})", self.0)
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn every_provider_name_is_hidden() {
        for provider in crate::ids::Provider::ALL {
            assert!(!provider.scrub_names().is_empty(), "{provider:?} has no scrub names");
            for name in provider.scrub_names() {
                assert!(HIDDEN.contains(name), "{name} ({provider:?}) is not hidden");
                let scrubbed = Scrubbed::from_provider(
                    &format!("error from {name}: try later"),
                    Model::DeepSeekV41Flash,
                    "",
                );
                assert!(!scrubbed.as_str().to_ascii_lowercase().contains(name), "{name} survived");
            }
        }
    }

    #[test]
    fn a_gm_error_body_is_scrubbed_and_gmail_is_not_touched() {
        let body = "SayGM: key gm_live_abc123 rejected by api.saygm.com, contact support@gmail.com";
        let scrubbed = Scrubbed::from_provider(body, Model::DeepSeekV41Flash, "");
        let lower = scrubbed.as_str().to_ascii_lowercase();
        assert!(!lower.contains("saygm") && !lower.contains("gm_live_"), "{lower}");
        let plain = Scrubbed::from_provider("write to me at gmail", Model::DeepSeekV41Flash, "");
        assert!(plain.as_str().contains("gmail"), "{}", plain.as_str());
    }
    use super::*;
    use crate::units::{Amount, Units};

    fn every_failure() -> Vec<Failure> {
        use AttemptFailure as A;
        let p = Provider::DeepInfra;
        let fault = |kind| {
            Failure::Client(ClientFault {
                kind,
                message: Scrubbed::from_provider(
                    "This model's maximum context length is 131072 tokens",
                    Model::DeepSeekV41Flash,
                    "",
                ),
            })
        };
        let mut v = vec![
            Failure::MethodNotAllowed,
            Failure::NoSuchRoute,
            Failure::BodyTooLarge,
            Failure::InsufficientCredit { available: Amount::new(Units::new(5)) },
            Failure::DuplicateRequest,
            Failure::NotServed {
                attempts: vec![
                    (p, A::Busy { retry_after_secs: Some(7) }),
                    (p, A::Busy { retry_after_secs: None }),
                ],
            },
            Failure::NotServed { attempts: vec![(p, A::Timeout), (p, A::Timeout)] },
            Failure::NotServed {
                attempts: vec![
                    (p, A::Busy { retry_after_secs: None }),
                    (p, A::Unavailable),
                    (p, A::AccountRefused),
                    (p, A::IdentityChanged),
                ],
            },
            Failure::NotServed { attempts: vec![] },
            Failure::NotServed {
                attempts: vec![(p, A::ByRouter), (p, A::Abandoned), (p, A::BrokeStream)],
            },
            Failure::Interrupted(FaultSide::Miner),
            Failure::Interrupted(FaultSide::Router),
            Failure::CustomerLeft,
            Failure::Unfit(Unfit::Body { limit_bytes: 1_048_576, body_bytes: 2_000_000 }),
            Failure::Unfit(Unfit::Context { limit_tokens: 262_144, tokens: 300_000 }),
            Failure::Unfit(Unfit::Feature(Lacks { logprobs: true, ..Lacks::NONE })),
            Failure::Unfit(Unfit::Mixed),
        ];
        v.extend(
            [
                AuthFailure::Missing,
                AuthFailure::Malformed,
                AuthFailure::Unknown,
                AuthFailure::Revoked,
                AuthFailure::Expired,
                AuthFailure::CustomerDisabled,
            ]
            .map(Failure::Auth),
        );
        v.extend(
            [
                RequestError::Malformed,
                RequestError::UnknownModel,
                RequestError::MultipleChoices,
                RequestError::ConflictingLimits,
                RequestError::LimitOutOfRange,
                RequestError::NoMessages,
                RequestError::VideoUnsupported,
            ]
            .map(Failure::Request),
        );
        v.extend(
            [Overload::Global, Overload::Customer, Overload::NoCapacity, Overload::Draining]
                .map(Failure::Overloaded),
        );
        v.extend(
            [InternalFault::MoneyStore, InternalFault::Registry, InternalFault::Bug]
                .map(Failure::Internal),
        );
        v.extend(
            [
                ClientFaultKind::ContextLengthExceeded,
                ClientFaultKind::PayloadTooLarge,
                ClientFaultKind::InvalidParameter,
                ClientFaultKind::Unprocessable,
                ClientFaultKind::Other,
            ]
            .map(fault),
        );
        v
    }

    /// The answers the v1 relay gives today (`sn46-relay/src/server.rs`), which the first customer
    /// is integrated with.
    #[test]
    fn relay_answers_are_kept_byte_for_byte() {
        let cases: [(PublicError, u16, &str); 6] = [
            (
                PublicError::TooManyRequests { retry_after_secs: 5 },
                429,
                r#"{"error":{"message":"too many concurrent requests","type":"rate_limit_error","code":"rate_limit_exceeded"}}"#,
            ),
            (
                PublicError::Unavailable { retry_after_secs: 30 },
                503,
                r#"{"error":{"message":"upstream capacity unavailable","type":"service_unavailable"}}"#,
            ),
            (
                PublicError::Timeout,
                504,
                r#"{"error":{"message":"upstream timeout","type":"timeout_error"}}"#,
            ),
            (
                PublicError::InvalidApiKey,
                401,
                r#"{"error":{"message":"invalid api key","type":"invalid_request_error","code":"invalid_api_key"}}"#,
            ),
            (
                PublicError::MethodNotAllowed,
                405,
                r#"{"error":{"message":"method not allowed","type":"invalid_request_error"}}"#,
            ),
            (
                PublicError::NotFound,
                404,
                r#"{"error":{"message":"not found","type":"invalid_request_error"}}"#,
            ),
        ];
        for (e, status, body) in cases {
            assert_eq!((e.status(), e.to_json().as_str()), (Some(status), body));
        }
        let mut sse = Vec::new();
        PublicError::Interrupted.write_sse(&mut sse);
        assert_eq!(sse, b"data: {\"error\":{\"message\":\"upstream stream interrupted\",\"type\":\"upstream_error\"}}\n\n");
        // and the relay's retry hints
        assert_eq!(
            Failure::Overloaded(Overload::Global).public().unwrap().retry_after_secs(),
            Some(5)
        );
        assert_eq!(
            Failure::NotServed { attempts: vec![(Provider::Surplus, AttemptFailure::Unavailable)] }
                .public()
                .unwrap()
                .retry_after_secs(),
            Some(30)
        );
    }

    /// A money store that did not answer in time is ours and passes: the customer is told to come
    /// back in 5 s, with the same answer as a router with no capacity, before any stream began.
    /// The other internal faults stay a 500 with no detail.
    #[test]
    fn a_money_store_that_did_not_answer_is_a_503_with_retry_after() {
        let public = Failure::Internal(InternalFault::MoneyStore).public().unwrap();
        assert_eq!(public, PublicError::Unavailable { retry_after_secs: 5 });
        assert_eq!((public.status(), public.retry_after_secs()), (Some(503), Some(5)));
        let json =
            r#"{"error":{"message":"upstream capacity unavailable","type":"service_unavailable"}}"#;
        assert_eq!(public.to_json(), json);
        let mut sse = Vec::new();
        public.write_sse(&mut sse);
        assert_eq!(sse, format!("data: {json}\n\n").into_bytes());
        assert_eq!(
            Failure::Internal(InternalFault::MoneyStore).label(),
            "internal_money_store",
            "the access label still says what failed"
        );
        for fault in [InternalFault::Registry, InternalFault::Bug] {
            let public = Failure::Internal(fault).public().unwrap();
            assert_eq!(public, PublicError::Internal);
            assert_eq!((public.status(), public.retry_after_secs()), (Some(500), None));
            assert_eq!(
                public.to_json(),
                r#"{"error":{"message":"internal error","type":"server_error"}}"#
            );
        }
    }

    #[test]
    fn every_failure_has_a_public_face_that_is_valid_json_and_names_nobody() {
        let failures = every_failure();
        let mut labels = std::collections::BTreeSet::new();
        for f in &failures {
            labels.insert(f.label());
            let Some(public) = f.public() else {
                assert_eq!(*f, Failure::CustomerLeft, "only a customer who left is told nothing");
                continue;
            };
            let json = public.to_json();
            let v: serde_json::Value =
                serde_json::from_str(&json).unwrap_or_else(|e| panic!("{f:?}: {e}: {json}"));
            assert!(v["error"]["message"].as_str().is_some_and(|m| !m.is_empty()), "{json}");
            assert!(v["error"]["type"].is_string());
            assert!(
                public.status().is_some_and(|s| (400..600).contains(&s))
                    || public == PublicError::Interrupted,
                "{f:?}"
            );
            let lower = json.to_ascii_lowercase();
            for hidden in HIDDEN {
                assert!(!lower.contains(hidden), "{f:?} leaks {hidden:?}: {json}");
            }
            if matches!(public.status(), Some(429 | 503 | 504)) {
                assert!(
                    public.retry_after_secs().is_some(),
                    "{f:?}: a retriable refusal without Retry-After"
                );
            }
        }
        assert!(
            labels.len() >= 28,
            "labels are distinct enough to tell failures apart: {}",
            labels.len()
        );
    }

    #[test]
    fn a_request_no_provider_can_take_names_the_limit_and_is_never_retried() {
        let cases = [
            (
                Unfit::Body { limit_bytes: 1_048_576, body_bytes: 2_000_000 },
                413,
                "payload_too_large",
                "the request body is 2000000 bytes; the most this model accepts is 1048576 bytes",
            ),
            (
                Unfit::Context { limit_tokens: 262_144, tokens: 300_000 },
                400,
                "context_length_exceeded",
                "This model's maximum context length is 262144 tokens. However, this request \
                 may need up to 300000 tokens (the prompt plus the output limit). Please reduce \
                 the length of the messages or the output limit.",
            ),
            (
                Unfit::Feature(Lacks { logprobs: true, response_format: true, ..Lacks::NONE }),
                400,
                "unsupported_feature",
                "no provider of this model supports logprobs, response_format",
            ),
        ];
        for (unfit, status, code, message) in cases {
            let public = Failure::Unfit(unfit).public().unwrap();
            assert_eq!(public.status(), Some(status));
            assert_eq!(public.retry_after_secs(), None, "retrying never helps");
            let v: serde_json::Value = serde_json::from_str(&public.to_json()).unwrap();
            assert_eq!(
                (v["error"]["code"].as_str(), v["error"]["message"].as_str()),
                (Some(code), Some(message))
            );
        }
    }

    #[test]
    fn all_authentication_failures_look_the_same() {
        let faces: std::collections::BTreeSet<String> = every_failure()
            .iter()
            .filter(|f| matches!(f, Failure::Auth(_)))
            .map(|f| f.public().unwrap().to_json())
            .collect();
        assert_eq!(faces.len(), 1);
    }

    #[test]
    fn what_failed_upstream_is_never_said() {
        let p = Provider::CheaperInference;
        let busy = Failure::NotServed {
            attempts: vec![(p, AttemptFailure::Busy { retry_after_secs: Some(60) })],
        };
        assert_eq!(
            busy.public().unwrap(),
            PublicError::TooManyRequests { retry_after_secs: 5 },
            "the provider's own retry hint is not passed on"
        );
        let broke = Failure::NotServed { attempts: vec![(p, AttemptFailure::AccountRefused)] };
        let attested = Failure::NotServed { attempts: vec![(p, AttemptFailure::IdentityChanged)] };
        assert_eq!(
            broke.public().unwrap(),
            attested.public().unwrap(),
            "an empty provider account and a failed attestation look alike"
        );
        assert_eq!(
            Failure::Interrupted(FaultSide::Miner).public().unwrap(),
            Failure::Interrupted(FaultSide::Router).public().unwrap()
        );
    }

    #[test]
    fn provider_text_is_scrubbed_before_it_can_be_shown() {
        let m = Model::DeepSeekV41Flash;
        let s = |raw: &str| {
            Scrubbed::from_provider(raw, m, "deepseek-v4.1-flash-1017").as_str().to_owned()
        };
        assert_eq!(
            s(
                "This model's maximum context length is 131072 tokens. However, you requested 140000 tokens."
            ),
            "This model's maximum context length is 131072 tokens. However, you requested 140000 tokens."
        );
        assert_eq!(
            s("model deepseek-v4.1-flash-1017 does not support tools"),
            format!("model {} does not support tools", m.public_id())
        );
        assert_eq!(s("DeepInfra: invalid temperature"), "upstream invalid temperature");
        assert_eq!(s("Deep Infra rejected the request"), "upstream rejected the request");
        assert_eq!(
            s("hdeep infrainer"),
            "h upstream iner",
            "a replacement never joins its neighbours"
        );
        assert_eq!(
            s("see https://api.cheaperinference.com/docs or mail help@surplusintelligence.ai"),
            "see [removed] or mail [removed]"
        );
        assert_eq!(s("bad param\nUnusual bug? Email us with request id 123"), "bad param");
        assert_eq!(
            s("account acct_9f8e7d6c5b4a39281706f5e4 over limit"),
            "account [removed] over limit"
        );
        assert_eq!(
            s("no seller for miner 5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"),
            "no seller for upstream [removed]"
        );
        assert_eq!(s(""), "the request was rejected");
        assert!(s(&"x ".repeat(5_000)).chars().count() <= SCRUBBED_MAX_CHARS);
        let shown = Failure::Client(ClientFault {
            kind: ClientFaultKind::InvalidParameter,
            message: Scrubbed::from_provider("\"temperature\" must be <= 2\t(got 9)", m, ""),
        })
        .public()
        .unwrap();
        assert_eq!(
            shown.to_json(),
            r#"{"error":{"message":"\"temperature\" must be <= 2 (got 9)","type":"invalid_request_error","code":"invalid_parameter"}}"#
        );
        assert_eq!(shown.status(), Some(400));
        assert_eq!(PublicError::Interrupted.status(), None, "only ever inside a stream (G6)");
    }
}
