//! The head of a proxy's answer to an attempt when it is not the answer's stream: a closed set of
//! outcomes, written by the proxy with [`Head::to_response`] and read by the router with
//! [`Head::from_response`]. A status of 200 is the stream itself ([`crate::stream`]) and never
//! comes here.
//!
//! Before this module the proxy's own failures travelled as a provider's: "no key" as a provider
//! status 0, "unreadable request" as a provider's 400, an upload that did not arrive as "too
//! large", and "no room for a body" as a busy group with id 0 and capacity 0. Each now has its own
//! outcome. The forms on the wire only gained: every body a proxy wrote before still reads, through
//! [`Head::from_legacy`], to what the router made of it then.
//!
//! [`Meaning`] is the one place a provider's status is given a meaning, for the router's retry
//! table and for the proxy's key pool, account watch and probe alike; [`Meaning::of_text`] is the
//! only reader of a provider's text.
//!
//! # What follows from each outcome
//!
//! What the router's flow does with a head, from the flow's own rules (`sn46-flow` `attempt.rs`:
//! `on_headers`, `on_unsendable`, `fail_attempt`; `AttemptFailure::try_next_slot` and
//! `blames_slot`) and ADR 0007. Fault, retry cost and payment are separate decisions (Codex plan
//! review, finding 23), so each has its column:
//!
//! - **flow action**: the head result the router hands the flow. A refusal goes on to the next slot
//!   (the racing attempt, if a hedge is on) unless the row says the request ends.
//! - **blame**: whether the slot's health is charged with the failure.
//! - **retry cost**: `ordinary` is one of the request's attempts; a `spare` is free (R11) until the
//!   request's spares are spent, then it is an attempt too.
//! - **charge**, **paid**: whether the customer is charged and the miner paid for the attempt. An
//!   attempt that fails before output writes no settlement, so every row says no. A provider that
//!   answered with an error status may still have billed the miner's account for the prompt it
//!   read; the miner is not paid for it (ADR 0007: a failure on the miner's side).
//!
//! | outcome | flow action | blame | retry cost | charge | paid |
//! |---|---|---|---|---|---|
//! | `Full` | `Full` | no | spare | no | no |
//! | `ProviderBusy` | refused `Busy` | yes | ordinary | no | no |
//! | `Envelope` | refused `ByRouter` | no | ordinary | no | no |
//! | `NoKey` | refused `Unavailable` | yes | ordinary | no | no |
//! | `TooLarge` | rejected `413`: once elsewhere (4) | no | ordinary | no | no |
//! | `UploadUnfinished` | refused `Unavailable` (1) | no | ordinary | no | no |
//! | `ProxyFault` | refused `Unavailable` (2) | yes | ordinary | no | no |
//! | `Provider`: `Busy` | refused `Busy` | yes | ordinary | no | no |
//! | `Provider`: `KeyRefused`, `Unpaid` | refused `AccountRefused` | yes | ordinary | no | no |
//! | `Provider`: `Timeout`, `Unreachable` | refused `Timeout` | yes | ordinary | no | no |
//! | `Provider`: `Parameter`, `Unprocessable` | rejected: ends (3) | no | no retry | no | no |
//! | `Provider`: `Context`, `TooLarge` | rejected: once elsewhere (4) | no | ordinary | no | no |
//! | `Provider`: `Other`, `Failed` | refused `Unavailable` | yes | ordinary | no | no |
//! | no head can be read (`Err`) | refused `Unavailable` | yes | ordinary | no | no |
//!
//! 1. Never the customer's 413 (the old form, `too_large`, was read as one). Another slot is tried
//!    while the request can still be sent, at the cost of an attempt, so retries stay bounded. The
//!    slot is not blamed, though the flow's `Unavailable` alone would blame it: the cause may be
//!    the customer's upload, the router's network or the proxy, and one head cannot tell. No
//!    provider was called, so nobody pays (ADR 0007).
//! 2. The proxy's own fault: the router had accepted the request, so it is never the customer's
//!    parameter (ADR 0004), which its old form (a provider status 400) was read as.
//! 3. The customer gets the provider's status with its scrubbed message.
//! 4. A size or context complaint is retried once at another provider (C4) when one is left and an
//!    attempt is; if that does not serve, the complaint is the answer. A proxy's own `TooLarge` is
//!    one too: the router placed the body by the whitelist's limit, which can be above the limit
//!    the proxy enforces for that provider, so it is that slot's limit, not the customer's fault.

use serde::{Deserialize, Serialize};
use sn46_types::error::ClientFaultKind;
use sn46_types::ids::Provider;

use crate::format::{EnvelopeWord, FormatError, GroupNow, Refused};
use crate::http::{PROVIDER_FAULT_STATUS, ProviderFault};
use crate::limits::FAULT_MESSAGE_BYTES_MAX;

/// Longest head body in the form of this module.
pub const HEAD_BYTES_MAX: usize = 8 * FAULT_MESSAGE_BYTES_MAX;

sn46_types::static_check!(
    HEAD_BYTES_MAX >= 6 * FAULT_MESSAGE_BYTES_MAX + 256,
    "a whole message fits with every byte of it escaped, beside the other fields"
);

/// How an upload ended before the proxy had the whole body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadEnd {
    /// Not there within [`crate::limits::UPLOAD_MAX`].
    Deadline,
    /// The router reset the stream.
    Reset,
    /// The body broke HTTP/2's rules, or was longer than it declared.
    Protocol,
}

/// What a proxy could not do on its own side, before or after the provider call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyWhy {
    /// The body the envelope covers could not be read as a chat request.
    RequestUnreadable,
    /// The provider answered and the proxy could not relay it.
    AnswerUnrelayable,
}

/// What a provider found wrong with the request it was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// A 400.
    Parameter,
    /// A 400 whose text speaks of the context: the prompt is too long for the model here.
    Context,
    /// A 413.
    TooLarge,
    /// A 422.
    Unprocessable,
    /// Any other 4xx that is not about the key, the account or time (404, 405, 409, ...).
    Other,
}

impl RequestKind {
    /// The fault a customer is shown, for the kinds a customer can mend; `None` for
    /// [`RequestKind::Other`], which says the provider does not serve the request, not that the
    /// customer wrote it wrong.
    pub const fn fault(self) -> Option<ClientFaultKind> {
        match self {
            Self::Parameter => Some(ClientFaultKind::InvalidParameter),
            Self::Context => Some(ClientFaultKind::ContextLengthExceeded),
            Self::TooLarge => Some(ClientFaultKind::PayloadTooLarge),
            Self::Unprocessable => Some(ClientFaultKind::Unprocessable),
            Self::Other => None,
        }
    }
}

/// What a provider's status means, before any answer byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Meaning {
    /// 429: the account is at its limit for now.
    Busy,
    /// 401, 403: the provider refuses the key.
    KeyRefused,
    /// 402: the account is out of credit.
    Unpaid,
    /// Another 4xx: the provider will not serve this request.
    Request(RequestKind),
    /// 408, 504: the provider, or something before it, gave up waiting.
    Timeout,
    /// 0: no answer came at all (no connection, or no headers in time).
    Unreachable,
    /// Anything else: the provider failed.
    Failed,
}

impl Meaning {
    /// The meaning of a provider's `status`; 0 stands for no answer.
    pub const fn of(status: u16) -> Self {
        let meaning = match status {
            0 => Self::Unreachable,
            400 => Self::Request(RequestKind::Parameter),
            401 | 403 => Self::KeyRefused,
            402 => Self::Unpaid,
            408 | 504 => Self::Timeout,
            413 => Self::Request(RequestKind::TooLarge),
            422 => Self::Request(RequestKind::Unprocessable),
            429 => Self::Busy,
            _ if matches!(status, 400..=499) => Self::Request(RequestKind::Other),
            _ => Self::Failed,
        };
        // The proxy's probe leaves a model out on exactly the requests a provider will not serve.
        debug_assert!(
            matches!(meaning, Self::Request(_))
                == (matches!(status, 400..=499) && !matches!(status, 401..=403 | 408 | 429)),
            "a client error not about the key, the account or time, and nothing else"
        );
        meaning
    }

    /// [`Meaning::of`], with the one thing only the provider's text tells: a 400 that speaks of
    /// the context is about the prompt's length. The word is matched as the providers write it,
    /// in lower case.
    pub fn of_text(status: u16, message: &str) -> Self {
        let meaning = match Self::of(status) {
            Self::Request(RequestKind::Parameter) if message.contains("context") => {
                Self::Request(RequestKind::Context)
            }
            meaning => meaning,
        };
        debug_assert!(meaning == Self::of(status) || status == 400, "only a 400 is read by text");
        meaning
    }
}

/// A proxy's answer to an attempt that is not the answer's stream.
#[derive(Clone, PartialEq, Eq)]
pub enum Head {
    /// The proxy has no room: `group` is full (it carries its capacity or more), or (`None`)
    /// there is no room for another body. Nothing reached a provider.
    Full { group: Option<GroupNow> },
    /// The group has room (it carries less than its capacity) but its keys are closed after the
    /// provider's 429s.
    ProviderBusy { group: GroupNow },
    /// The envelope was refused.
    Envelope { error: EnvelopeWord },
    /// The provider has no live key on this proxy, or does not serve the model here.
    NoKey { provider: Provider },
    /// The body is over the provider's limit of `limit` bytes (O13). Only that: a body that did
    /// not arrive is [`Head::UploadUnfinished`].
    TooLarge { limit: u64 },
    /// The body did not arrive whole. Nothing reached a provider.
    UploadUnfinished { why: UploadEnd },
    /// The proxy failed on its own side.
    ProxyFault { why: ProxyWhy },
    /// The provider gave no answer, or an error status before any answer byte. `message` is its
    /// text, scrubbed, at most [`FAULT_MESSAGE_BYTES_MAX`] bytes; `meaning` is
    /// [`Meaning::of_text`] of the other two ([`Head::provider`] makes all three).
    Provider { meaning: Meaning, status: u16, message: String },
}

/// The message can echo a customer's text back (a provider quoting the prompt it refused), so
/// Debug shows only its length (AGENTS.md: customer text never in Debug).
impl std::fmt::Debug for Head {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full { group } => f.debug_struct("Full").field("group", group).finish(),
            Self::ProviderBusy { group } => {
                f.debug_struct("ProviderBusy").field("group", group).finish()
            }
            Self::Envelope { error } => f.debug_struct("Envelope").field("error", error).finish(),
            Self::NoKey { provider } => {
                f.debug_struct("NoKey").field("provider", provider).finish()
            }
            Self::TooLarge { limit } => f.debug_struct("TooLarge").field("limit", limit).finish(),
            Self::UploadUnfinished { why } => {
                f.debug_struct("UploadUnfinished").field("why", why).finish()
            }
            Self::ProxyFault { why } => f.debug_struct("ProxyFault").field("why", why).finish(),
            Self::Provider { meaning, status, message } => f
                .debug_struct("Provider")
                .field("meaning", meaning)
                .field("status", status)
                .field("message_bytes", &message.len())
                .finish(),
        }
    }
}

/// A head as its body spells it.
#[derive(Serialize, Deserialize)]
#[serde(tag = "head", rename_all = "snake_case", deny_unknown_fields)]
enum Wire {
    Full {
        #[serde(deserialize_with = "Option::deserialize")]
        group: Option<GroupNow>,
    },
    ProviderBusy {
        group: GroupNow,
    },
    Envelope {
        error: EnvelopeWord,
    },
    NoKey {
        provider: Provider,
    },
    TooLarge {
        limit_bytes: u64,
    },
    UploadUnfinished {
        why: UploadEnd,
    },
    ProxyFault {
        why: ProxyWhy,
    },
    Provider {
        status: u16,
        message: String,
    },
}

impl From<Wire> for Head {
    fn from(wire: Wire) -> Self {
        match wire {
            Wire::Full { group } => Self::Full { group },
            Wire::ProviderBusy { group } => Self::ProviderBusy { group },
            Wire::Envelope { error } => Self::Envelope { error },
            Wire::NoKey { provider } => Self::NoKey { provider },
            Wire::TooLarge { limit_bytes } => Self::TooLarge { limit: limit_bytes },
            Wire::UploadUnfinished { why } => Self::UploadUnfinished { why },
            Wire::ProxyFault { why } => Self::ProxyFault { why },
            Wire::Provider { status, message } => Self::provider(status, &message),
        }
    }
}

impl Head {
    /// What a provider said: `status` (0 for no answer) and its scrubbed `message`, cut to
    /// [`FAULT_MESSAGE_BYTES_MAX`] bytes at a character's end. The meaning is read from the
    /// message as it travels, so both ends read the same one.
    pub fn provider(status: u16, message: &str) -> Self {
        let message = cut(message).to_owned();
        debug_assert!(message.len() <= FAULT_MESSAGE_BYTES_MAX);
        Self::Provider { meaning: Meaning::of_text(status, &message), status, message }
    }

    /// A group that takes no attempt now: full when it carries its capacity or more, else its
    /// keys are closed after the provider's 429s and it is the provider that is busy.
    pub fn busy(group: GroupNow) -> Self {
        if group.in_flight >= group.capacity {
            return Self::Full { group: Some(group) };
        }
        debug_assert!(group.capacity > 0, "room in a group with a capacity");
        Self::ProviderBusy { group }
    }

    /// The HTTP status the head travels with.
    pub const fn status(&self) -> u16 {
        match self {
            Self::Full { .. } | Self::ProviderBusy { .. } => 429,
            Self::Envelope { .. } => 403,
            Self::NoKey { .. } => 503,
            Self::TooLarge { .. } => 413,
            Self::UploadUnfinished { .. } => 408,
            Self::ProxyFault { .. } => 500,
            Self::Provider { .. } => PROVIDER_FAULT_STATUS,
        }
    }

    /// The HTTP status and body a proxy answers with. A provider's message over
    /// [`FAULT_MESSAGE_BYTES_MAX`] is cut here, as [`Head::provider`] cuts it, and its meaning is
    /// the one [`Head::from_response`] will read. A group is written full or its provider busy
    /// as its load says, whichever of the two the caller named.
    pub fn to_response(&self) -> (u16, Vec<u8>) {
        let wire = match self {
            Self::Full { group: None } => Wire::Full { group: None },
            // Which of the two a group is, its load says ([`Head::busy`]).
            Self::Full { group: Some(group) } | Self::ProviderBusy { group } => {
                if group.in_flight >= group.capacity {
                    Wire::Full { group: Some(*group) }
                } else {
                    Wire::ProviderBusy { group: *group }
                }
            }
            Self::Envelope { error } => Wire::Envelope { error: *error },
            Self::NoKey { provider } => Wire::NoKey { provider: *provider },
            Self::TooLarge { limit } => Wire::TooLarge { limit_bytes: *limit },
            Self::UploadUnfinished { why } => Wire::UploadUnfinished { why: *why },
            Self::ProxyFault { why } => Wire::ProxyFault { why: *why },
            Self::Provider { status, message, .. } => {
                Wire::Provider { status: *status, message: cut(message).to_owned() }
            }
        };
        let body = serde_json::to_vec(&wire).unwrap_or_default();
        debug_assert!(body.len() <= HEAD_BYTES_MAX);
        // Pair: what is written reads back as the same head.
        debug_assert_eq!(Self::from_response(self.status(), &body), Ok(Self::from(wire)));
        (self.status(), body)
    }

    /// The head of an answer whose status is not 200: this module's form, or one of the forms
    /// before it ([`Head::from_legacy`]). `Err` is a body neither reads, which the router treats
    /// as an unavailable slot.
    pub fn from_response(status: u16, body: &[u8]) -> Result<Self, FormatError> {
        if let Some(head) = Self::from_new(status, body) {
            return Ok(head);
        }
        let head = Self::from_legacy(status, body)?;
        // Pair: an old form, written again in the new one, reads as the same head.
        debug_assert_eq!(
            Self::from_new(head.status(), &head.to_response().1).as_ref(),
            Some(&head)
        );
        Ok(head)
    }

    /// This module's form: one tagged object, travelling with its own status.
    fn from_new(status: u16, body: &[u8]) -> Option<Self> {
        if body.len() > HEAD_BYTES_MAX || !only_objects(body) {
            return None;
        }
        let wire: Wire = serde_json::from_slice(body).ok()?;
        // A group named full with room left, or busy without any, contradicts itself: the two
        // cost a request differently, and a full one's numbers go to the router's table.
        let contradicts = match &wire {
            Wire::Full { group: Some(group) } => group.in_flight < group.capacity,
            Wire::ProviderBusy { group } => group.in_flight >= group.capacity,
            _ => false,
        };
        if contradicts {
            return None;
        }
        if let Wire::Provider { message, .. } = &wire
            && message.len() > FAULT_MESSAGE_BYTES_MAX
        {
            return None;
        }
        let head = Self::from(wire);
        debug_assert_ne!(head.status(), 200, "no head travels as an accepted stream");
        (head.status() == status).then_some(head)
    }

    /// The forms a proxy built before this module answers with, read as the router read them then
    /// (its `attempt.rs` `refusal`, `proxy_busy` and `proxy_refused`, row for row). Called only
    /// when the body is not in this module's form; to be retired when admission keeps every
    /// older proxy out.
    ///
    /// - `busy` with the group `id 0, capacity 0` (no room for a body): [`Head::Full`] without a
    ///   group. With any other group: [`Head::busy`], full or the provider busy.
    /// - `envelope`, `no_key`, `too_large`: the same outcome.
    /// - a provider fault: [`Head::provider`] of its status and message.
    /// - anything else: `Err`.
    ///
    /// Three old forms cannot tell their real cause and are mapped as they always were: a fault
    /// with status 0 is also the proxy's unreadable key, a fault with status 400 is also the
    /// proxy's "unreadable request" and "invalid output limit", and `too_large` is also every
    /// upload that did not arrive. The HTTP status was never read, and is not here.
    pub fn from_legacy(_status: u16, body: &[u8]) -> Result<Self, FormatError> {
        let head = if let Ok(refused) = Refused::from_body(body) {
            match refused {
                Refused::Busy { group } if group.id == 0 && group.capacity == 0 => {
                    Self::Full { group: None }
                }
                Refused::Busy { group } => Self::busy(group),
                Refused::Envelope { error } => Self::Envelope { error },
                Refused::TooLarge { limit_bytes } => Self::TooLarge { limit: limit_bytes },
                Refused::NoKey { provider } => Self::NoKey { provider },
            }
        } else {
            let fault = ProviderFault::from_body(body)?;
            debug_assert!(fault.message.len() <= FAULT_MESSAGE_BYTES_MAX);
            Self::provider(fault.status, &fault.message)
        };
        debug_assert!(
            !matches!(head, Self::UploadUnfinished { .. } | Self::ProxyFault { .. }),
            "only a proxy with this module writes these"
        );
        Ok(head)
    }

    /// A full proxy's numbers for the group an attempt was sent to (`sent_to`, the envelope's
    /// slot), for the router's table: only that group's own, and only when it names a capacity.
    /// The load counts the refused attempt too: the table still holds its ticket and subtracts
    /// this router's own tickets from the proxy's count, though the proxy never took it.
    pub const fn full_for(&self, sent_to: u16) -> Option<GroupNow> {
        match self {
            Self::Full { group: Some(group) } if group.id == sent_to && group.capacity != 0 => {
                Some(GroupNow {
                    id: group.id,
                    capacity: group.capacity,
                    in_flight: group.in_flight.saturating_add(1),
                })
            }
            _ => None,
        }
    }
}

/// Whether `body` starts as a JSON object and holds no array at any depth. serde's derived
/// readers also take a positional array for a struct or a tagged enum (`["provider",400,"x"]`,
/// `"group":[259,20,20]`); none of the hop's own forms holds an array, so a `[` outside a string
/// is never one of them.
pub(crate) fn only_objects(body: &[u8]) -> bool {
    let first = body.iter().find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
    let (mut in_string, mut escaped, mut arrays) = (false, false, false);
    for byte in body {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            b'[' if !in_string => arrays = true,
            _ => {}
        }
    }
    debug_assert!(!arrays || body.contains(&b'['));
    first == Some(&b'{') && !arrays
}

/// `message` cut to [`FAULT_MESSAGE_BYTES_MAX`] bytes, at a character's end.
fn cut(message: &str) -> &str {
    let mut end = message.len().min(FAULT_MESSAGE_BYTES_MAX);
    // Bounded: a character is at most four bytes, so its start is at most three back.
    while !message.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let kept = message.get(..end).unwrap_or_default();
    debug_assert!(kept.len() <= FAULT_MESSAGE_BYTES_MAX);
    debug_assert!(message.starts_with(kept));
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_has_one_meaning() {
        assert_eq!(Meaning::of(0), Meaning::Unreachable);
        assert_eq!(Meaning::of(429), Meaning::Busy);
        assert_eq!(Meaning::of(402), Meaning::Unpaid);
        for status in [401, 403] {
            assert_eq!(Meaning::of(status), Meaning::KeyRefused, "{status}");
        }
        for status in [408, 504] {
            assert_eq!(Meaning::of(status), Meaning::Timeout, "{status}");
        }
        assert_eq!(Meaning::of(400), Meaning::Request(RequestKind::Parameter));
        assert_eq!(Meaning::of(413), Meaning::Request(RequestKind::TooLarge));
        assert_eq!(Meaning::of(422), Meaning::Request(RequestKind::Unprocessable));
        for status in [404, 405, 409, 410, 415, 451, 499] {
            assert_eq!(Meaning::of(status), Meaning::Request(RequestKind::Other), "{status}");
        }
        for status in [1, 200, 204, 302, 399, 500, 502, 503, 599, 600, u16::MAX] {
            assert_eq!(Meaning::of(status), Meaning::Failed, "{status}");
        }
    }

    /// The proxy's probe leaves a model out on exactly these (its `cannot_serve`): a client error
    /// that is not a refused key, an unpaid account, a timeout or a busy account.
    #[test]
    fn a_request_meaning_is_every_client_error_not_about_key_account_or_time() {
        for status in 0..=u16::MAX {
            let old = matches!(status, 400..=499) && !matches!(status, 401..=403 | 408 | 429);
            assert_eq!(matches!(Meaning::of(status), Meaning::Request(_)), old, "{status}");
        }
    }

    #[test]
    fn only_a_400_that_says_context_in_lower_case_is_about_the_context() {
        let context = Meaning::Request(RequestKind::Context);
        assert_eq!(Meaning::of_text(400, "maximum context length is 8192"), context);
        let parameter = Meaning::Request(RequestKind::Parameter);
        assert_eq!(Meaning::of_text(400, "Context window exceeded"), parameter);
        assert_eq!(Meaning::of_text(400, "CONTEXT"), parameter);
        assert_eq!(Meaning::of_text(400, ""), parameter);
        for status in [0, 401, 402, 404, 408, 413, 422, 429, 500] {
            assert_eq!(Meaning::of_text(status, "context"), Meaning::of(status), "{status}");
        }
    }

    #[test]
    fn a_long_message_is_cut_at_a_characters_end_when_made_and_when_written() {
        // 511 bytes, then a two-byte character across the limit.
        let long = format!("{}é and more", "a".repeat(FAULT_MESSAGE_BYTES_MAX - 1));
        let kept = "a".repeat(FAULT_MESSAGE_BYTES_MAX - 1);
        let cut = Head::Provider { meaning: Meaning::Failed, status: 500, message: kept };
        assert_eq!(Head::provider(500, &long), cut);
        // A caller that filled the fields itself is cut the same way on the way out.
        let uncut = Head::Provider { meaning: Meaning::Failed, status: 500, message: long.clone() };
        let (status, body) = uncut.to_response();
        assert_eq!(Head::from_response(status, &body), Ok(Head::provider(500, &long)));
    }

    #[test]
    fn the_meaning_written_is_read_from_the_message_as_it_travels() {
        // "context" lies past the cut: neither end reads it.
        let late = format!("{} context", "a".repeat(FAULT_MESSAGE_BYTES_MAX));
        let parameter = Meaning::Request(RequestKind::Parameter);
        assert!(matches!(Head::provider(400, &late), Head::Provider { meaning, .. }
            if meaning == parameter));
        // A caller's own meaning that the status does not carry is not what travels.
        let wrong = Head::Provider { meaning: Meaning::Busy, status: 500, message: "x".into() };
        let (status, body) = wrong.to_response();
        assert_eq!(Head::from_response(status, &body), Ok(Head::provider(500, "x")));
    }

    #[test]
    fn a_provider_head_shows_only_status_meaning_and_length_in_debug() {
        let shown = format!("{:?}", Head::provider(400, "your prompt: tell me a secret"));
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("400") && shown.contains("29"), "{shown}");
        assert!(shown.contains("Parameter"), "{shown}");
    }

    #[test]
    fn a_head_spelled_as_a_positional_array_is_not_read() {
        let object = br#" {"head":"provider","status":400,"message":"bad"}"#;
        assert_eq!(Head::from_response(502, object), Ok(Head::provider(400, "bad")));
        for array in [
            &br#"["provider",400,"bad"]"#[..],
            br#"["full",null]"#,
            br#"["upload_unfinished","deadline"]"#,
            br#" ["proxy_fault","answer_unrelayable"]"#,
        ] {
            for status in [429, 408, 502, 503] {
                assert_eq!(Head::from_response(status, array), Err(FormatError::Malformed));
            }
        }
        // Nor a group inside an object: its numbers would go to the router's table.
        let full = br#"{"head":"full","group":{"id":259,"capacity":20,"in_flight":20}}"#;
        assert!(matches!(Head::from_response(429, full), Ok(Head::Full { group: Some(_) })));
        let nested = br#"{"head":"full","group":[259,20,20]}"#;
        assert_eq!(Head::from_response(429, nested), Err(FormatError::Malformed));
        let busy = br#"{"head":"provider_busy","group":[259,20,4]}"#;
        assert_eq!(Head::from_response(429, busy), Err(FormatError::Malformed));
        // A bracket in a provider's text is text.
        let text = br#"{"head":"provider","status":400,"message":"a \"[x]\" [y"}"#;
        assert_eq!(Head::from_response(502, text), Ok(Head::provider(400, "a \"[x]\" [y")));
    }

    #[test]
    fn a_group_named_full_with_room_or_busy_without_is_not_read_and_never_written() {
        let room = GroupNow { id: 7, capacity: 20, in_flight: 4 };
        let none = GroupNow { id: 7, capacity: 20, in_flight: 20 };
        let full_with_room = br#"{"head":"full","group":{"id":7,"capacity":20,"in_flight":4}}"#;
        assert_eq!(Head::from_response(429, full_with_room), Err(FormatError::Malformed));
        let busy_without =
            br#"{"head":"provider_busy","group":{"id":7,"capacity":20,"in_flight":20}}"#;
        assert_eq!(Head::from_response(429, busy_without), Err(FormatError::Malformed));
        // A caller that names the wrong one of the two is written as the load says.
        let (status, body) = Head::Full { group: Some(room) }.to_response();
        assert_eq!(Head::from_response(status, &body), Ok(Head::ProviderBusy { group: room }));
        let (status, body) = Head::ProviderBusy { group: none }.to_response();
        assert_eq!(Head::from_response(status, &body), Ok(Head::Full { group: Some(none) }));
        // No room for a body names no group, and reads whatever any group carries.
        let (status, body) = Head::Full { group: None }.to_response();
        assert_eq!(Head::from_response(status, &body), Ok(Head::Full { group: None }));
    }

    #[test]
    fn a_head_under_another_status_or_with_a_longer_message_is_not_read() {
        let (status, body) = Head::NoKey { provider: Provider::DeepInfra }.to_response();
        assert_eq!(status, 503);
        assert_eq!(Head::from_response(500, &body), Err(FormatError::Malformed));
        let long = "a".repeat(FAULT_MESSAGE_BYTES_MAX + 1);
        let body = format!(r#"{{"head":"provider","status":500,"message":"{long}"}}"#);
        assert_eq!(Head::from_response(502, body.as_bytes()), Err(FormatError::Malformed));
        let extra = br#"{"head":"full","group":null,"more":1}"#;
        assert_eq!(Head::from_response(429, extra), Err(FormatError::Malformed));
        // A why no proxy writes is no head: an unreadable key and an impossible output limit
        // cannot happen behind the key pool and the envelope check.
        for why in ["key_unreadable", "output_limit", "later"] {
            let body = format!(r#"{{"head":"proxy_fault","why":"{why}"}}"#);
            assert_eq!(Head::from_response(500, body.as_bytes()), Err(FormatError::Malformed));
        }
        let missing = br#"{"head":"full"}"#;
        assert_eq!(Head::from_response(429, missing), Err(FormatError::Malformed));
    }

    #[test]
    fn only_the_attempts_own_full_group_with_a_capacity_is_reported() {
        let group = GroupNow { id: 7, capacity: 20, in_flight: 20 };
        let full = Head::Full { group: Some(group) };
        assert_eq!(full.full_for(7), Some(GroupNow { in_flight: 21, ..group }));
        assert_eq!(full.full_for(8), None, "another group's numbers are not this slot's news");
        let empty = Head::Full { group: Some(GroupNow { id: 7, capacity: 0, in_flight: 0 }) };
        assert_eq!(empty.full_for(7), None);
        assert_eq!(Head::Full { group: None }.full_for(0), None);
        assert_eq!(Head::ProviderBusy { group }.full_for(7), None);
        let most = GroupNow { id: 7, capacity: 1, in_flight: u32::MAX };
        assert_eq!(Head::Full { group: Some(most) }.full_for(7), Some(most));
    }
}
