//! The router's reading of the hop as it stood before `head.rs` and `stream.rs`, transcribed from
//! its `attempt.rs` (revision 8e0f010, cited by line) with only the result types changed: the
//! flow's own are not in reach of this crate. The tests and the fuzz targets hold the new readers
//! to it.

use sn46_hop::format::{FormatError, GroupNow, Refused};
use sn46_hop::head::{Head, Meaning};
use sn46_hop::http::ProviderFault;
use sn46_types::error::{ClientFaultKind, Scrubbed};
use sn46_types::ids::Model;
use sn46_types::outcome::AttemptFailure;

/// What the router handed its flow for a head (`sn46-flow`'s `HeadResult` without `Accepted`),
/// the rejected request's message as the customer would see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Today {
    Full,
    Refused(AttemptFailure),
    Rejected { status: u16, kind: ClientFaultKind, message: String },
}

pub const MODEL: Model = Model::DeepSeekV41Flash;
pub const BUSY: Today = Today::Refused(AttemptFailure::Busy { retry_after_secs: None });
pub const UNAVAILABLE: Today = Today::Refused(AttemptFailure::Unavailable);
pub const TIMEOUT: Today = Today::Refused(AttemptFailure::Timeout);
pub const ACCOUNT: Today = Today::Refused(AttemptFailure::AccountRefused);

pub fn rejected(status: u16, kind: ClientFaultKind, message: &str) -> Today {
    let message = Scrubbed::from_provider(message, MODEL, "").as_str().to_owned();
    Today::Rejected { status, kind, message }
}

/// The router's `attempt.rs` `refusal` with `proxy_busy` and `proxy_refused`, as it stood before
/// `head.rs` (lines 137-143, 165-172 and 175-202), moved here unchanged but for the result type.
pub fn old_refusal(status: u16, body: &[u8]) -> Today {
    if let Ok(refused) = Refused::from_body(body) {
        return match refused {
            Refused::Busy { group } => {
                let no_group = group.id == 0 && group.capacity == 0;
                if no_group || group.in_flight >= group.capacity {
                    return Today::Full;
                }
                BUSY
            }
            Refused::Envelope { .. } => Today::Refused(AttemptFailure::ByRouter),
            Refused::TooLarge { .. } => Today::Refused(AttemptFailure::ClientFault { status: 413 }),
            Refused::NoKey { .. } => UNAVAILABLE,
        };
    }
    let Ok(fault) = ProviderFault::from_body(body) else {
        return UNAVAILABLE;
    };
    match fault.status {
        400 | 413 | 422 => {
            let kind = match fault.status {
                413 => ClientFaultKind::PayloadTooLarge,
                422 => ClientFaultKind::Unprocessable,
                _ if fault.message.contains("context") => ClientFaultKind::ContextLengthExceeded,
                _ => ClientFaultKind::InvalidParameter,
            };
            rejected(fault.status, kind, &fault.message)
        }
        429 => BUSY,
        401..=403 => ACCOUNT,
        0 | 408 | 504 => TIMEOUT,
        _ if status == 0 => UNAVAILABLE,
        _ => UNAVAILABLE,
    }
}

/// The router's `full_numbers` as it stood (lines 157-162).
pub const fn old_full_numbers(sent_to: u16, group: GroupNow) -> Option<(u32, u32)> {
    if group.id != sent_to || group.capacity == 0 {
        return None;
    }
    Some((group.capacity, group.in_flight.saturating_add(1)))
}

/// What a router hands its flow for a head now: the table of `head.rs`. (Whether the slot is
/// blamed is the router's to say beside it; the flow's result type has no place for it.)
pub fn reads(head: &Result<Head, FormatError>) -> Today {
    match head {
        Err(_) => UNAVAILABLE,
        Ok(Head::Full { .. }) => Today::Full,
        Ok(Head::ProviderBusy { .. }) => BUSY,
        Ok(Head::Envelope { .. }) => Today::Refused(AttemptFailure::ByRouter),
        Ok(Head::NoKey { .. }) => UNAVAILABLE,
        Ok(Head::TooLarge { .. }) => Today::Refused(AttemptFailure::ClientFault { status: 413 }),
        Ok(Head::Provider { meaning, status, message }) => match meaning {
            Meaning::Busy => BUSY,
            Meaning::KeyRefused | Meaning::Unpaid => ACCOUNT,
            Meaning::Timeout | Meaning::Unreachable => TIMEOUT,
            Meaning::Failed => UNAVAILABLE,
            Meaning::Request(kind) => match kind.fault() {
                Some(kind) => rejected(*status, kind, message),
                None => UNAVAILABLE,
            },
        },
        // Only a proxy with `head.rs` writes these: never the customer's fault.
        Ok(Head::UploadUnfinished { .. } | Head::ProxyFault { .. }) => UNAVAILABLE,
    }
}
