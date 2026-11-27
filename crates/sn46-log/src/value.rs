//! What may appear as a field value.

use std::fmt::Write;

use sn46_types::error::{Failure, Scrubbed};
use sn46_types::ids::{
    AttemptNo, Block, CustomerId, EpochId, Hotkey, KeyId, Model, Netuid, Provider, ProxyIdentity,
    RateVersion, RequestId, RouterInstance, SlotId, SlotNo, Uid, UnixMillis,
};
use sn46_types::outcome::{AttemptFailure, FaultSide};
use sn46_types::units::{Amount, Side, Units};

/// A type that prints itself as one log token: no spaces, no quotes, nothing secret.
///
/// Deliberately NOT implemented for `String` or `&str`. Text that comes from outside the program is
/// logged as a [`Detail`]; a fixed word is logged as `&'static str`.
pub trait LogValue {
    fn write(&self, out: &mut String);
}

macro_rules! display_value {
    ($($t:ty),*) => {
        $(
            impl LogValue for $t {
                fn write(&self, out: &mut String) {
                    let _ = write!(out, "{self}");
                }
            }
        )*
    };
}
display_value!(u8, u16, u32, u64, usize, i64, bool, RequestId, Hotkey);

/// A fixed word chosen by the programmer. Spaces become underscores so it stays one token.
impl LogValue for &'static str {
    fn write(&self, out: &mut String) {
        out.extend(self.chars().map(|c| if c.is_whitespace() || c == '"' { '_' } else { c }));
    }
}

macro_rules! get_value {
    ($($t:ty),*) => {
        $(
            impl LogValue for $t {
                fn write(&self, out: &mut String) {
                    let _ = write!(out, "{}", self.get());
                }
            }
        )*
    };
}
get_value!(
    CustomerId,
    KeyId,
    RateVersion,
    Netuid,
    Uid,
    Block,
    UnixMillis,
    AttemptNo,
    SlotNo,
    Units,
    RouterInstance
);

impl LogValue for SlotId {
    fn write(&self, out: &mut String) {
        let _ = write!(out, "{}#{}", self.hotkey, self.no.get());
    }
}

impl LogValue for Provider {
    fn write(&self, out: &mut String) {
        out.push_str(self.as_str());
    }
}

impl LogValue for Model {
    fn write(&self, out: &mut String) {
        out.push_str(self.public_id());
    }
}

impl LogValue for ProxyIdentity {
    /// The first 8 bytes: enough to tell proxies apart in a log.
    fn write(&self, out: &mut String) {
        self.0[..8].iter().for_each(|b| {
            let _ = write!(out, "{b:02x}");
        });
    }
}

impl LogValue for EpochId {
    fn write(&self, out: &mut String) {
        let _ = write!(out, "{}-{}-{}", self.netuid().get(), self.start().get(), self.end().get());
    }
}

impl<S: Side> LogValue for Amount<S> {
    /// Units (10^-10 USD) as a plain integer, so a log can be summed.
    fn write(&self, out: &mut String) {
        let _ = write!(out, "{}", self.units().get());
    }
}

impl LogValue for FaultSide {
    fn write(&self, out: &mut String) {
        out.push_str(match self {
            Self::Miner => "miner",
            Self::Router => "router",
        });
    }
}

impl LogValue for AttemptFailure {
    fn write(&self, out: &mut String) {
        match self {
            Self::Busy { retry_after_secs: Some(s) } => {
                let _ = write!(out, "busy:{s}");
            }
            Self::Busy { retry_after_secs: None } => out.push_str("busy"),
            Self::Unavailable => out.push_str("unavailable"),
            Self::AccountRefused => out.push_str("account_refused"),
            Self::Timeout => out.push_str("timeout"),
            Self::IdentityChanged => out.push_str("identity_changed"),
            Self::ClientFault { status } => {
                let _ = write!(out, "client_fault:{status}");
            }
            Self::ByRouter => out.push_str("by_router"),
            Self::Abandoned => out.push_str("abandoned"),
            Self::BrokeStream => out.push_str("broke_stream"),
        }
    }
}

impl LogValue for Failure {
    /// The failure's stable label. Its detail (attempt list, scrubbed text) is logged by the events
    /// that carry it.
    fn write(&self, out: &mut String) {
        out.push_str(self.label());
    }
}

/// `-` when absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opt<T>(pub Option<T>);

impl<T: LogValue> LogValue for Opt<T> {
    fn write(&self, out: &mut String) {
        match &self.0 {
            Some(v) => v.write(out),
            None => out.push('-'),
        }
    }
}

/// Text that came from outside the program: a provider's error body, an I/O error, a chain RPC
/// message. Made safe for a log line on construction: secrets redacted, one line, at most 200
/// characters, and printed in double quotes so the watcher masks it as one variable part.
#[derive(Clone, PartialEq, Eq)]
pub struct Detail(String);

/// Longest detail kept, in characters (the v1 relay's limit).
pub const DETAIL_CHARS: usize = 200;

impl Detail {
    pub fn from_untrusted(raw: &str) -> Self {
        let mut out = String::with_capacity(raw.len().min(4 * DETAIL_CHARS));
        for word in
            raw.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty())
        {
            if out.chars().count() >= DETAIL_CHARS {
                break;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            if looks_secret(word) {
                out.push_str("[redacted]");
            } else {
                out.extend(word.chars().map(|c| if c == '"' { '\'' } else { c }));
            }
        }
        // "Bearer <token>" and "key: <token>": the word after the marker goes too
        let mut words: Vec<&str> = out.split(' ').collect();
        // Decide from the words as they were, so redacting "Bearer" does not hide the marker for
        // the token after it.
        let marks: Vec<bool> = words
            .iter()
            .map(|w| {
                let w = w.trim_end_matches([':', '=']).to_ascii_lowercase();
                matches!(
                    w.as_str(),
                    "bearer"
                        | "authorization"
                        | "api-key"
                        | "apikey"
                        | "api_key"
                        | "x-api-key"
                        | "token"
                        | "secret"
                        | "password"
                )
            })
            .collect();
        debug_assert_eq!(marks.len(), words.len());
        for (word, after_marker) in words.iter_mut().skip(1).zip(marks.iter()) {
            if *after_marker {
                *word = "[redacted]";
            }
        }
        let detail = Self(words.join(" ").chars().take(DETAIL_CHARS).collect());
        debug_assert!(detail.0.chars().count() <= DETAIL_CHARS);
        debug_assert!(!detail.0.contains('"'), "a detail is printed inside double quotes");
        debug_assert!(!detail.0.chars().any(char::is_control), "one line");
        debug_assert!(
            !detail.0.split(' ').any(looks_secret),
            "a key-shaped word survived redaction"
        );
        detail
    }

    /// Provider text already scrubbed for customers is safe for a log too.
    pub fn from_scrubbed(s: &Scrubbed) -> Self {
        Self::from_untrusted(s.as_str())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Shortest run of key characters that is treated as a secret when it mixes letters and digits.
const SECRET_RUN_MIN: usize = 32;

/// Key-shaped words: our customer keys, provider keys, JWTs, and any long run of key characters.
///
/// Judged by runs, not by the whole word: a token with one odd character in it (`abc...%2F...`) is
/// still a token (found by fuzzing: such a word passed, and cutting the line at 200 characters then
/// exposed a clean-looking prefix of it). A prefix of a run is never longer than the run, so
/// truncation cannot create a new match.
fn looks_secret(word: &str) -> bool {
    let trimmed = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
    let lower = trimmed.to_ascii_lowercase();
    let known_prefix = ["sn46_", "instant_pk_", "sk-", "sk_", "pk_", "rk_", "eyj", "ghp_", "xox"]
        .iter()
        .any(|prefix| lower.starts_with(prefix));
    if known_prefix && trimmed.len() >= 12 {
        return true;
    }
    let is_key_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '=');
    word.split(|c: char| !is_key_char(c)).any(|run| {
        run.len() >= SECRET_RUN_MIN
            && run.chars().any(|c| c.is_ascii_digit())
            && run.chars().any(|c| c.is_ascii_alphabetic())
    })
}

impl LogValue for Detail {
    fn write(&self, out: &mut String) {
        out.push('"');
        out.push_str(&self.0);
        out.push('"');
    }
}

impl std::fmt::Debug for Detail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Detail({:?})", self.0)
    }
}
