//! How the hop's messages travel over HTTP/2 between a router and a proxy: the paths, the two
//! headers an attempt carries, the delegation chain a connection presents, the attestation
//! document and the hotkey binding inside its quote (P0 §1, §3, §6, §8), and the body a proxy
//! answers with when the provider failed before any answer byte. Both ends build and read these
//! with the same functions, so the bytes cannot drift apart.

use serde::{Deserialize, Serialize};
use sn46_types::ids::Hotkey;
use sn46_types::trust::{DELEGATION_LEN, Delegation, SignedDelegation};

use crate::crypto::sha256;
use crate::format::{BODY_BYTES_MAX, FormatError};

/// `POST`: one attempt (P0 §1, §2).
pub const PATH_CHAT: &str = "/v1/chat/completions";
/// `POST`: the delegation chain this connection's envelopes are signed under (P0 §6).
pub const PATH_DELEGATION: &str = "/v1/delegation";
/// `POST`: a control-signed snapshot, forwarded by a router: the proxy learns its payee and the
/// newest revocation list from it, and needs no egress to the control plane (P0 §6).
pub const PATH_SNAPSHOT: &str = "/v1/snapshot";
/// `GET`: groups and identity, the heartbeat (P0 §3).
pub const PATH_STATE: &str = "/v1/state";
/// `POST`: the completion memory (P0 §3).
pub const PATH_COMPLETIONS: &str = "/v1/completions";
/// `GET ?nonce=<64 hex>`: the attestation document (P0 §8).
pub const PATH_ATTESTATION: &str = "/attestation";

/// The envelope's bytes, lower-case hex.
pub const ENVELOPE_HEADER: &str = "x-sn46-envelope";
/// The router's signature over the envelope's bytes (or over a completions query), hex.
pub const SIGNATURE_HEADER: &str = "x-sn46-signature";

/// The conversation's key on a chat attempt, 16 lower-case hex digits (ADR 0031): the proxy keeps
/// a conversation on one provider key of its group. Outside the envelope and unsigned: it moves
/// no money and names no slot, and a proxy that does not know it ignores it.
pub const CONVERSATION_HEADER: &str = "x-sn46-conversation";

/// The value of [`CONVERSATION_HEADER`] for `key`.
pub fn conversation_value(key: u64) -> String {
    hex(&key.to_be_bytes())
}

/// The key a [`CONVERSATION_HEADER`] value names; `None` for anything but 16 hex digits.
pub fn conversation_of(value: &[u8]) -> Option<u64> {
    unhex::<8>(value).map(u64::from_be_bytes)
}

/// The HTTP status of a [`ProviderFault`].
pub const PROVIDER_FAULT_STATUS: u16 = 502;

/// The bytes of a presented chain: issuer and instance, each a delegation and its signature.
pub const CHAIN_LEN: usize = 2 * (DELEGATION_LEN + 64);

/// What the attestation binds besides the TLS key, so a proxy cannot be registered by anyone but
/// the holder of its `SN46_HOTKEY` (C10).
pub const ATTEST_DOMAIN: &[u8] = b"sn46/proxy-attest/v1";

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.push(char::from(DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0')));
        }
    }
    debug_assert_eq!(out.len(), bytes.len().saturating_mul(2));
    out
}

/// Exactly `N` bytes from `2 * N` hex digits (either case), or `None`.
pub fn unhex<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = text.as_chunks::<2>();
    for (slot, &[high, low]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(out)
}

const fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => digit.checked_sub(b'0'),
        b'a'..=b'f' => digit.checked_sub(b'a' - 10),
        b'A'..=b'F' => digit.checked_sub(b'A' - 10),
        _ => None,
    }
}

/// A presented chain as bytes: what `POST /v1/delegation` carries.
pub fn chain_to_bytes(issuer: &SignedDelegation, instance: &SignedDelegation) -> [u8; CHAIN_LEN] {
    let mut out = [0u8; CHAIN_LEN];
    let mut at = 0usize;
    for link in [issuer, instance] {
        for part in [&link.delegation.to_bytes()[..], &link.signature[..]] {
            let end = at.saturating_add(part.len());
            if let Some(dst) = out.get_mut(at..end) {
                dst.copy_from_slice(part);
            }
            at = end;
        }
    }
    debug_assert_eq!(at, CHAIN_LEN);
    out
}

/// The issuer and instance links of a presented chain. Only the shape is checked here: the
/// acceptor checks the chain itself on every envelope.
pub fn chain_from_bytes(b: &[u8]) -> Result<(SignedDelegation, SignedDelegation), FormatError> {
    if b.len() != CHAIN_LEN {
        return Err(FormatError::Malformed);
    }
    let (first, second) = b.split_at(DELEGATION_LEN.saturating_add(64));
    Ok((link(first)?, link(second)?))
}

fn link(b: &[u8]) -> Result<SignedDelegation, FormatError> {
    let (d, s) = b.split_at_checked(DELEGATION_LEN).ok_or(FormatError::Malformed)?;
    let d: &[u8; DELEGATION_LEN] = d.try_into().map_err(|_| FormatError::Malformed)?;
    let delegation = Delegation::from_bytes(d).map_err(|_| FormatError::Malformed)?;
    let signature: [u8; 64] = s.try_into().map_err(|_| FormatError::Malformed)?;
    Ok(SignedDelegation { delegation, signature })
}

/// The 64 bytes a proxy's quote carries: `SHA-256(SPKI) || SHA-256(domain || nonce || hotkey)`
/// (P0 §8). The first half binds the TLS key of the live connection, the second the verifier's
/// nonce and the miner's hotkey.
pub fn report_data(spki_sha256: &[u8; 32], nonce: &[u8; 32], hotkey: &Hotkey) -> [u8; 64] {
    let mut bound = Vec::with_capacity(ATTEST_DOMAIN.len().saturating_add(64));
    bound.extend_from_slice(ATTEST_DOMAIN);
    bound.extend_from_slice(nonce);
    bound.extend_from_slice(hotkey.public_key());
    let second = sha256(&bound);
    let mut out = [0u8; 64];
    let (head, tail) = out.split_at_mut(32);
    head.copy_from_slice(spki_sha256);
    tail.copy_from_slice(&second);
    out
}

/// `GET /attestation?nonce=`: everything a verifier needs (P0 §8). The quote's report data is
/// [`report_data`] over the proxy's TLS key, the nonce and `hotkey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationDoc {
    /// The TDX quote, hex.
    pub quote: String,
    /// The runtime event log as the guest agent gives it (JSON text); replays to RTMR3.
    pub event_log: String,
    /// The VM configuration as the guest agent gives it (JSON text).
    pub vm_config: String,
    /// The exact app compose the enclave measured.
    pub compose: String,
    /// The miner's hotkey (`SN46_HOTKEY`), bound into the quote.
    pub hotkey: Hotkey,
}

impl AttestationDoc {
    pub fn to_body(&self) -> Result<Vec<u8>, FormatError> {
        let body = serde_json::to_vec(self).map_err(|_| FormatError::Malformed)?;
        if body.len() > BODY_BYTES_MAX {
            return Err(FormatError::TooLong);
        }
        Ok(body)
    }
    pub fn from_body(body: &[u8]) -> Result<Self, FormatError> {
        if body.len() > BODY_BYTES_MAX {
            return Err(FormatError::TooLong);
        }
        serde_json::from_slice(body).map_err(|_| FormatError::Malformed)
    }
}

/// Most bytes of a provider's message the proxy passes on, already scrubbed.
pub const FAULT_MESSAGE_BYTES_MAX: usize = 512;

/// The provider answered with an error status before any answer byte: its status and its
/// message, scrubbed of provider names and keys. Sent with [`PROVIDER_FAULT_STATUS`]; the router
/// judges by `status` whether the customer's request was at fault (400, 413, 422) or the slot.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderFault {
    /// The provider's HTTP status; 0 when no answer came (connect failure, timeout).
    pub status: u16,
    pub message: String,
}

/// The message can echo a customer's text back (a provider quoting the prompt it refused), so Debug
/// shows only its length (AGENTS.md: customer text never in Debug).
impl std::fmt::Debug for ProviderFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderFault")
            .field("status", &self.status)
            .field("message_bytes", &self.message.len())
            .finish()
    }
}

impl ProviderFault {
    pub fn to_body(&self) -> Vec<u8> {
        debug_assert!(self.message.len() <= FAULT_MESSAGE_BYTES_MAX);
        serde_json::to_vec(self).unwrap_or_default()
    }
    pub fn from_body(body: &[u8]) -> Result<Self, FormatError> {
        if body.len() > FAULT_MESSAGE_BYTES_MAX.saturating_mul(8) {
            return Err(FormatError::TooLong);
        }
        let fault: Self = serde_json::from_slice(body).map_err(|_| FormatError::Malformed)?;
        if fault.message.len() > FAULT_MESSAGE_BYTES_MAX {
            return Err(FormatError::Range);
        }
        Ok(fault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kit::{Kit, Seeds};
    use sn46_types::ids::UnixSecs;

    #[test]
    fn a_conversation_key_round_trips_and_anything_else_is_no_key() {
        assert_eq!(conversation_value(0x0123_4567_89ab_cdef), "0123456789abcdef");
        for key in [0, 1, u64::MAX, 0x0123_4567_89ab_cdef] {
            assert_eq!(conversation_of(conversation_value(key).as_bytes()), Some(key));
        }
        for bad in
            ["", "0123456789abcde", "0123456789abcdef0", "0123456789abcdeg", "+123456789abcdef"]
        {
            assert_eq!(conversation_of(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn hex_round_trips_and_refuses_bad_digits_and_lengths() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(hex(&bytes), "0001abff");
        assert_eq!(unhex::<4>(b"0001ABff"), Some(bytes));
        assert_eq!(unhex::<4>(b"0001abf"), None);
        assert_eq!(unhex::<4>(b"0001abfg"), None);
        assert_eq!(unhex::<4>(b"0001abff00"), None);
    }

    #[test]
    fn a_chain_round_trips_and_a_short_one_is_refused() {
        let seeds = Seeds { root: [1; 32], issuer: [2; 32], router: [3; 32], control: [4; 32] };
        let kit = Kit::new(&seeds, UnixSecs::new(1_800_000_000)).unwrap();
        let bytes = chain_to_bytes(&kit.issuer, &kit.router);
        assert_eq!(chain_from_bytes(&bytes), Ok((kit.issuer, kit.router)));
        assert_eq!(chain_from_bytes(&bytes[1..]), Err(FormatError::Malformed));
    }

    #[test]
    fn report_data_binds_the_key_the_nonce_and_the_hotkey() {
        let hotkey = Hotkey::from_public_key([9; 32]);
        let other = Hotkey::from_public_key([8; 32]);
        let a = report_data(&[1; 32], &[2; 32], &hotkey);
        assert_eq!(&a[..32], &[1; 32]);
        assert_ne!(a, report_data(&[1; 32], &[3; 32], &hotkey));
        assert_ne!(a, report_data(&[1; 32], &[2; 32], &other));
    }

    #[test]
    fn a_provider_fault_shows_only_status_and_length_in_debug() {
        let fault = ProviderFault { status: 400, message: "your prompt: tell me a secret".into() };
        let shown = format!("{fault:?}");
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("400") && shown.contains("29"), "{shown}");
    }

    #[test]
    fn a_provider_fault_round_trips_and_an_unknown_field_is_refused() {
        let fault = ProviderFault { status: 400, message: "context too long".into() };
        assert_eq!(ProviderFault::from_body(&fault.to_body()), Ok(fault));
        let extra = br#"{"status":400,"message":"x","provider":"y"}"#;
        assert_eq!(ProviderFault::from_body(extra), Err(FormatError::Malformed));
    }
}
