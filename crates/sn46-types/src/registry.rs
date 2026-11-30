//! Miners, their proxies and slots.

use serde::{Deserialize, Serialize};

use crate::attest::Attested;
use crate::ids::{Coldkey, Hotkey, Model, Provider, SlotNo, Uid, UnixMillis};
use crate::request::ServingMode;

/// Decision: a miner is one hotkey with any number of providers and up to 8 slots per provider.
pub const MAX_SLOTS_PER_PROVIDER: usize = 8;

/// What a miner signs with their hotkey to register a proxy (`btcli wallet sign --use-hotkey`; a
/// signature over the `<Bytes>`-wrapped text is accepted too). Domain-separated, single use, and it
/// binds the hotkey to the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationMessage<'a> {
    pub hotkey: Hotkey,
    pub proxy_url: &'a str,
    /// Issued by us, valid for minutes, consumed on first use whether or not registration
    /// succeeds.
    pub nonce: &'a str,
}

impl RegistrationMessage<'_> {
    pub const DOMAIN: &'static str = "sn46.v2.register/1";
    /// The exact text to sign.
    pub fn text(&self) -> String {
        format!(
            "{}\nhotkey={}\nproxy={}\nnonce={}",
            Self::DOMAIN,
            self.hotkey,
            self.proxy_url,
            self.nonce
        )
    }
}

/// What a miner signs to take its proxy off the subnet: the same shape as a registration, its own
/// domain, so one signature can never be replayed as the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeregistrationMessage<'a> {
    pub hotkey: Hotkey,
    pub nonce: &'a str,
}

impl DeregistrationMessage<'_> {
    pub const DOMAIN: &'static str = "sn46.v2.deregister/1";
    /// The exact text to sign.
    pub fn text(&self) -> String {
        format!("{}\nhotkey={}\nnonce={}", Self::DOMAIN, self.hotkey, self.nonce)
    }
}

/// `POST /v1/register/challenge` (P5): a single-use nonce for this hotkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    pub hotkey: Hotkey,
}

/// The answer to a [`ChallengeRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub nonce: String,
    pub expires_at_ms: u64,
}

/// `POST /v1/register`: the hotkey's sr25519 signature (hex) over [`RegistrationMessage::text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    pub hotkey: Hotkey,
    pub proxy: String,
    pub nonce: String,
    pub signature: String,
}

/// `POST /v1/deregister`: the hotkey's signature (hex) over [`DeregistrationMessage::text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeregisterRequest {
    pub hotkey: Hotkey,
    pub nonce: String,
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationError {
    #[error("unknown, used or expired challenge")]
    Challenge,
    #[error("signature does not verify for this hotkey")]
    Signature,
    #[error("hotkey is not registered on the subnet")]
    NotOnSubnet,
    #[error("hotkey belongs to the subnet owner's coldkey: the chain would burn its pay")]
    OwnerColdkey,
    #[error("proxy already registered to another hotkey")]
    ProxyTaken,
    #[error("proxy failed attestation")]
    Attestation,
    #[error("too many slots for provider {0:?}")]
    TooManySlots(Provider),
}

/// Why a slot is not live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotRejection {
    /// The provider refused the key.
    KeyRefused,
    /// The provider account has no credit.
    NoCredit,
    /// The probe answer was incomplete or carried no usage.
    BadAnswer,
    /// The provider ran the wrong serving mode.
    WrongMode,
    /// Taken out by us.
    DisabledByOperator,
    /// Taken out by the miner.
    DisabledByMiner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotState {
    /// Listed by the proxy, one real request pending. A slot goes live only if it answers
    /// completely, with usage, in the required serving mode.
    Probing,
    Live {
        since: UnixMillis,
    },
    Rejected(SlotRejection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot {
    pub no: SlotNo,
    pub provider: Provider,
    pub model: Model,
    pub state: SlotState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Miner {
    pub hotkey: Hotkey,
    pub uid: Uid,
    /// Read from the chain, never taken from the miner. Needed for the ownership check only
    /// (decision: refunds are on us, so nothing is ever clawed back from a miner).
    pub coldkey: Coldkey,
    pub proxy_url: String,
    /// `None` until attested, and again whenever the proxy restarts: its identity is new at every
    /// boot.
    pub attested: Option<Attested>,
    pub slots: Vec<Slot>,
}

/// A provider we allow, for one model in one serving mode. The whitelist is per provider AND mode,
/// not per model name (experiment E: the same model id answered differently by provider).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub provider: Provider,
    pub model: Model,
    pub mode: ServingMode,
    /// Set after the one-call checks pass: mode verified, usage reported, output limit respected.
    pub verified_at: Option<UnixMillis>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deregistration_text_is_never_a_registration_text() {
        let hotkey = Hotkey::from_public_key([4; 32]);
        let de = DeregistrationMessage { hotkey, nonce: "n1" }.text();
        let re = RegistrationMessage { hotkey, proxy_url: "https://p:8443", nonce: "n1" }.text();
        assert!(
            de.starts_with(DeregistrationMessage::DOMAIN)
                && re.starts_with(RegistrationMessage::DOMAIN)
        );
        assert_ne!(de.lines().next(), re.lines().next());
    }

    #[test]
    fn the_signed_text_is_fixed() {
        let m = RegistrationMessage {
            hotkey: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".parse().unwrap(),
            proxy_url: "https://abc-8443s.example",
            nonce: "00ff",
        };
        assert_eq!(
            m.text(),
            "sn46.v2.register/1\nhotkey=5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY\nproxy=https://abc-8443s.example\nnonce=00ff"
        );
    }
}
