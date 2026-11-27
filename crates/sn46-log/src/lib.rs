//! DRAFT for review: logging for every SN46 v2 service.
//!
//! The watcher (`sn46-watcher`) reads every line of every service from the journal, groups lines by
//! message, and classifies them with a per-module catalogue: serious lines alert at once, routine
//! ones alert when their rate jumps, and a message it has never seen alerts once. v1 services write
//! free-form `tracing` lines and the catalogues are kept by hand, so they drift. Here they cannot:
//!
//! - **Every line is a variant of a closed enum.** A service declares its events once with
//!   [`events!`]: name, level, fixed message, how the watcher treats it, and typed fields. There is
//!   no way to log a formatted string.
//! - **The watcher's catalogue is generated from the same declaration** ([`catalogue::toml`]) and a
//!   test compares it with the checked-in file. A new event that nobody classified does not pass
//!   CI.
//! - **A field can only be a type that knows how to print itself safely** ([`LogValue`]). `String`
//!   and `&str` are not such types, so an API key, a request body or a provider's raw error text
//!   cannot be put in a field by mistake. Text from outside goes through [`Detail`], which redacts,
//!   truncates and quotes it.
//! - **The line format is the one the watcher already parses**: `<time> LEVEL target: message
//!   key=value ...`, and the fixed message contains nothing the watcher masks as variable, so one
//!   event is always one template.
//! - **One access line per request** ([`access::Access`]) keeps the v1 relay's prefix, so
//!   `relay-usage` and the watcher's relay checks read it unchanged.
//! - **Every request leaves its whole story in that one line** ([`trace::Trace`]): the time of each
//!   stage, every attempt with its slot, provider, timings and failure, and the proxy's own timings
//!   reported back. Nothing has to be reproduced to see where a slow or failed request spent its
//!   time.
//! - **Each service says it is alive and how it is doing every few seconds** (the `Heartbeat`
//!   events): the watcher alarms on silence as well as on bad numbers.
//! - **Logging never blocks a request** ([`sink::Logger`]): lines go through a bounded queue to one
//!   writer; when it is full the line is counted as dropped, and a flood of one event is throttled
//!   to a summary line.
#![forbid(unsafe_code)]

pub mod access;
pub mod catalogue;
pub mod events;
pub mod sink;
pub mod trace;
mod value;

pub use value::{Detail, LogValue, Opt};

use sn46_types::ids::UnixMillis;

/// How bad a line is. The watcher reads this word from the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// How urgent an alert is, in the watcher's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

/// What the watcher does with an event. Every event has one: nothing a service logs is "unlisted".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Alert at once, as the incident `check`.
    Serious { severity: Severity, check: &'static str },
    /// Expected now and then: alert only when the hourly count jumps above `floor` and its usual
    /// busiest hour.
    Routine { floor: u32 },
    /// Never counted. For the access line and start-up notes.
    Ignore,
}

/// The fixed part of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventSpec {
    /// The Rust-path style target the watcher shows, e.g. `sn46_router::slots`.
    pub target: &'static str,
    /// The variant name. Unique within a service; written as `event=<name>`, which the catalogue
    /// matches on.
    pub name: &'static str,
    pub level: Level,
    /// Fixed text. No digits, quotes, addresses or `key=`: the watcher would mask or split them.
    pub message: &'static str,
    pub class: Class,
    /// At most this many lines a second; the rest are counted and reported as `suppressed=` on the
    /// next line.
    pub max_per_sec: u32,
}

/// Longest line an event may produce. Fields are typed and bounded, so this is never close.
pub const LINE_BYTES_MAX: usize = 4_096;

/// Collects the fields of one event as ` key=value` pairs.
#[derive(Debug)]
pub struct Fields<'a> {
    out: &'a mut String,
}

impl Fields<'_> {
    pub fn put<V: LogValue + ?Sized>(&mut self, key: &'static str, value: &V) {
        debug_assert!(!key.is_empty());
        debug_assert!(
            key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
        self.out.push(' ');
        self.out.push_str(key);
        self.out.push('=');
        let value_start = self.out.len();
        value.write(self.out);
        let written = self.out.get(value_start..).unwrap_or("");
        // One token: the watcher splits fields on spaces. A quoted `Detail` is the one value with
        // spaces inside.
        debug_assert!(!written.is_empty(), "field {key} wrote nothing");
        debug_assert!(!written.contains('\n'), "field {key} wrote a line break");
        debug_assert!(
            written.starts_with('"') || !written.contains(' '),
            "field {key} is not one token"
        );
    }
}

/// One thing a service can log. Implemented by the enums [`events!`] generates, never by hand.
pub trait Event {
    fn spec(&self) -> &'static EventSpec;
    fn fields(&self, w: &mut Fields<'_>);
}

/// Writes one line, without the trailing newline: `2026-11-26T12:00:00.123Z WARN target: message
/// event=Name k=v`.
pub fn render(at: UnixMillis, event: &impl Event, suppressed: u64, out: &mut String) {
    let spec = event.spec();
    debug_assert!(catalogue::lint(spec).is_ok(), "event {} is not a valid declaration", spec.name);
    let line_start = out.len();
    write_time(at, out);
    out.push(' ');
    out.push_str(spec.level.word());
    out.push(' ');
    out.push_str(spec.target);
    out.push_str(": ");
    out.push_str(spec.message);
    out.push_str(" event=");
    out.push_str(spec.name);
    event.fields(&mut Fields { out });
    if suppressed > 0 {
        out.push_str(" suppressed=");
        suppressed.write(out);
    }
    let line = out.get(line_start..).unwrap_or("");
    debug_assert!(!line.contains('\n'), "one event is one line");
    debug_assert!(line.len() <= LINE_BYTES_MAX, "a line of {} bytes", line.len());
}

/// RFC 3339 UTC with milliseconds.
// The civil-date arithmetic below works on a u64 of milliseconds divided down to days: far from any
// overflow.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_wrap)]
pub fn write_time(at: UnixMillis, out: &mut String) {
    use std::fmt::Write;
    let (secs, ms) = (at.get() / 1_000, at.get() % 1_000);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm), as the v1 relay does.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    );
}

/// Declares a service's events.
///
/// ```
/// use sn46_log::{Class, events};
/// use sn46_types::ids::{Provider, SlotId};
/// events! {
///     /// What the slot table logs.
///     pub enum SlotEvent in "sn46_router::slots" {
///         /// A provider rate-limited a slot.
///         Cooled {
///             slot: SlotId, provider: Provider, secs: u32,
///         } => Warn, "slot cooled down", Class::Routine { floor: 60 }, 20;
///     }
/// }
/// ```
/// The last number is the per-second line limit for that event.
#[macro_export]
macro_rules! events {
    (
        $(#[$em:meta])*
        $vis:vis enum $name:ident in $target:literal {
            $(
                $(#[$vm:meta])*
                $variant:ident { $($field:ident : $ty:ty),* $(,)? }
                    => $level:ident, $msg:literal, $class:expr, $rate:literal;
            )*
        }
    ) => {
        $(#[$em])*
        #[derive(Debug, Clone)]
        $vis enum $name {
            $( $(#[$vm])* $variant { $($field: $ty),* } ),*
        }

        impl $name {
            /// Every event this enum can log, for the catalogue.
            pub const SPECS: &'static [$crate::EventSpec] = &[
                $( $crate::EventSpec {
                    target: $target,
                    name: stringify!($variant),
                    level: $crate::Level::$level,
                    message: $msg,
                    class: $class,
                    max_per_sec: $rate,
                } ),*
            ];
        }

        impl $crate::Event for $name {
            fn spec(&self) -> &'static $crate::EventSpec {
                match self {
                    $( Self::$variant { .. } => {
                        const SPEC: $crate::EventSpec = $crate::EventSpec {
                            target: $target,
                            name: stringify!($variant),
                            level: $crate::Level::$level,
                            message: $msg,
                            class: $class,
                            max_per_sec: $rate,
                        };
                        &SPEC
                    } ),*
                }
            }
            #[allow(unused_variables)]
            fn fields(&self, w: &mut $crate::Fields<'_>) {
                match self {
                    $( Self::$variant { $($field),* } => {
                        $( w.put(stringify!($field), $field); )*
                    } ),*
                }
            }
        }
    };
}
