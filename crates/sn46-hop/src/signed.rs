//! Signed documents as they travel: the control plane's snapshot with the delegation chain that
//! signed it, and the signer's epoch summary. Opening one checks everything a reader must check
//! before trusting a byte of it.

use sn46_types::epoch::EpochSummary;
use sn46_types::ids::UnixSecs;
use sn46_types::snapshot::{SNAPSHOT_BYTES_MAX, Snapshot, SnapshotError};
use sn46_types::trust::{
    Chain, DELEGATION_LEN, Delegation, DelegationError, DelegationKind, PublicKey, RevocationList,
    Signature, SignatureCheck, SignedDelegation, check_chain,
};

/// What a reader trusts: the compiled-in root and the newest revocation list it has seen.
#[derive(Debug, Clone, Copy)]
pub struct Trust<'a> {
    pub root: &'a PublicKey,
    pub revoked: &'a RevocationList,
}

/// The header before the snapshot's bytes: magic, issuer delegation and its signature, control's
/// delegation and its signature, control's signature over the snapshot bytes.
pub const SIGNED_SNAPSHOT_HEADER: usize = 4 + 2 * (DELEGATION_LEN + 64) + 64;
const SNAPSHOT_MAGIC: [u8; 4] = *b"SNP1";

/// A snapshot on the wire: `GET /v1/snapshot` answers with these bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSnapshot {
    pub issuer: SignedDelegation,
    pub control: SignedDelegation,
    pub signature: Signature,
    /// The snapshot's canonical bytes, exactly as signed.
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    #[error("not a signed snapshot")]
    Malformed,
    #[error("the signer's chain is not valid now: {0}")]
    Chain(DelegationError),
    #[error("the snapshot's signature does not check")]
    Signature,
    #[error("the snapshot does not parse: {0}")]
    Snapshot(SnapshotError),
    /// Not newer than the one in use: kept, not applied (a replay or a stale cache).
    #[error("version {found} is not newer than {held}")]
    Stale { found: u64, held: u64 },
}

impl SignedSnapshot {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNED_SNAPSHOT_HEADER.saturating_add(self.bytes.len()));
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        for link in [&self.issuer, &self.control] {
            out.extend_from_slice(&link.delegation.to_bytes());
            out.extend_from_slice(&link.signature);
        }
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.bytes);
        debug_assert_eq!(out.len(), SIGNED_SNAPSHOT_HEADER.saturating_add(self.bytes.len()));
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, OpenError> {
        let (head, bytes) =
            b.split_at_checked(SIGNED_SNAPSHOT_HEADER).ok_or(OpenError::Malformed)?;
        // The size bound comes before the copy and before any signature work over the bytes.
        if bytes.len() > SNAPSHOT_BYTES_MAX {
            return Err(OpenError::Snapshot(SnapshotError::TooLarge));
        }
        let (magic, rest) = head.split_at_checked(4).ok_or(OpenError::Malformed)?;
        if magic != SNAPSHOT_MAGIC {
            return Err(OpenError::Malformed);
        }
        let (issuer, rest) = link(rest)?;
        let (control, rest) = link(rest)?;
        let signature: Signature = rest.try_into().map_err(|_| OpenError::Malformed)?;
        let signed = Self { issuer, control, signature, bytes: bytes.to_vec() };
        debug_assert_eq!(signed.to_bytes(), b, "one spelling on the wire");
        Ok(signed)
    }

    /// Checks root → issuer → control at `now` against `revoked`, the signature over the bytes,
    /// the snapshot itself, and that it is newer than `held` (the version in use, 0 for none).
    pub fn open(
        &self,
        trust: Trust<'_>,
        now: UnixSecs,
        held: u64,
        verify: impl SignatureCheck + Copy,
    ) -> Result<Snapshot, OpenError> {
        if self.bytes.len() > SNAPSHOT_BYTES_MAX {
            return Err(OpenError::Snapshot(SnapshotError::TooLarge));
        }
        let chain = Chain { root: trust.root, issuer: &self.issuer, instance: &self.control };
        let valid = check_chain(chain, DelegationKind::Control, now, trust.revoked, verify)
            .map_err(OpenError::Chain)?;
        if !verify(&valid.key, &self.bytes, &self.signature) {
            return Err(OpenError::Signature);
        }
        let snapshot = Snapshot::parse(&self.bytes).map_err(OpenError::Snapshot)?;
        if snapshot.version() <= held {
            return Err(OpenError::Stale { found: snapshot.version(), held });
        }
        debug_assert_eq!(valid.kind, DelegationKind::Control);
        Ok(snapshot)
    }
}

fn link(b: &[u8]) -> Result<(SignedDelegation, &[u8]), OpenError> {
    let (d, rest) = b.split_at_checked(DELEGATION_LEN).ok_or(OpenError::Malformed)?;
    let (s, rest) = rest.split_at_checked(64).ok_or(OpenError::Malformed)?;
    let d: &[u8; DELEGATION_LEN] = d.try_into().map_err(|_| OpenError::Malformed)?;
    let delegation = Delegation::from_bytes(d).map_err(|_| OpenError::Malformed)?;
    let signature: Signature = s.try_into().map_err(|_| OpenError::Malformed)?;
    Ok((SignedDelegation { delegation, signature }, rest))
}

/// A summary's identity: SHA-256 of its canonical bytes. The next summary's `previous` holds it.
pub fn summary_hash(summary: &EpochSummary) -> [u8; 32] {
    crate::crypto::sha256(&summary.to_bytes())
}

/// The signer's signature over a summary's canonical bytes.
pub fn sign_summary(key: &crate::crypto::SigningKey, summary: &EpochSummary) -> Signature {
    let bytes = summary.to_bytes();
    let signature = key.sign(&bytes);
    debug_assert!(crate::crypto::ed25519_valid(&key.public_key(), &bytes, &signature));
    signature
}

/// Whether `signature` is `key`'s over the canonical summary in `bytes`, and the bytes are a
/// canonical summary. The auditor and the payout pages run this before reading anything.
pub fn open_summary(
    key: &PublicKey,
    bytes: &[u8],
    signature: &Signature,
    verify: impl SignatureCheck,
) -> Option<EpochSummary> {
    // The size first: no signature work over a payload the format refuses anyway (Codex pass 5).
    if bytes.len() > sn46_types::epoch::SUMMARY_BYTES_MAX {
        return None;
    }
    if !verify(key, bytes, signature) {
        return None;
    }
    EpochSummary::parse(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519_valid;
    use crate::kit::{House, Kit, Seeds, sample_os};
    use sn46_types::ids::Provider;

    const NOW: UnixSecs = UnixSecs::new(1_800_000_000);

    #[test]
    fn an_oversized_summary_is_refused_before_any_signature_work() {
        let key = crate::crypto::SigningKey::from_seed(&[9; 32]).unwrap().public_key();
        let big = vec![0u8; sn46_types::epoch::SUMMARY_BYTES_MAX + 1];
        let never = |_: &PublicKey, _: &[u8], _: &Signature| -> bool {
            panic!("a signature was checked over an oversized summary")
        };
        assert!(open_summary(&key, &big, &[0; 64], never).is_none());
    }

    fn kit() -> Kit {
        let seeds = Seeds { root: [1; 32], issuer: [2; 32], router: [3; 32], control: [4; 32] };
        Kit::new(&seeds, NOW).unwrap()
    }

    fn signed(kit: &Kit, version: u64) -> SignedSnapshot {
        kit.house_snapshot(&House {
            version,
            now: NOW,
            endpoint: "https://house.local:8443",
            providers: &[Provider::Surplus],
            os: sample_os(7),
            image: [5; 32],
        })
        .unwrap()
    }

    #[test]
    fn a_snapshot_opens_after_its_trip_over_the_wire() {
        let kit = kit();
        let wire = signed(&kit, 3).to_bytes();
        let back = SignedSnapshot::from_bytes(&wire).unwrap();
        let root = kit.root_public();
        let trust = Trust { root: &root, revoked: &kit.revocations.list };
        let snapshot = back.open(trust, NOW, 2, ed25519_valid).unwrap();
        assert_eq!(snapshot.version(), 3);
    }

    #[test]
    fn a_bent_byte_a_stale_version_or_another_root_is_refused() {
        let kit = kit();
        let root = kit.root_public();
        let trust = Trust { root: &root, revoked: &kit.revocations.list };
        let mut bent = signed(&kit, 3);
        if let Some(b) = bent.bytes.last_mut() {
            *b ^= 1;
        }
        assert_eq!(bent.open(trust, NOW, 0, ed25519_valid), Err(OpenError::Signature));
        assert_eq!(
            signed(&kit, 3).open(trust, NOW, 3, ed25519_valid),
            Err(OpenError::Stale { found: 3, held: 3 })
        );
        let other = [9; 32];
        let stranger = Trust { root: &other, revoked: &kit.revocations.list };
        assert!(matches!(
            signed(&kit, 3).open(stranger, NOW, 0, ed25519_valid),
            Err(OpenError::Chain(_))
        ));
        assert_eq!(SignedSnapshot::from_bytes(&[0; 10]), Err(OpenError::Malformed));
    }

    #[test]
    fn an_oversized_payload_is_refused_before_it_is_copied_or_verified() {
        let kit = kit();
        let root = kit.root_public();
        let trust = Trust { root: &root, revoked: &kit.revocations.list };
        let mut wire = signed(&kit, 3).to_bytes();
        wire.resize(SIGNED_SNAPSHOT_HEADER + SNAPSHOT_BYTES_MAX + 1, b' ');
        let too_large = OpenError::Snapshot(SnapshotError::TooLarge);
        assert_eq!(SignedSnapshot::from_bytes(&wire), Err(too_large));
        let mut built = signed(&kit, 3);
        built.bytes.resize(SNAPSHOT_BYTES_MAX + 1, b' ');
        let verified = std::cell::Cell::new(0u32);
        let counting = |k: &[u8; 32], m: &[u8], sig: &[u8; 64]| {
            verified.set(verified.get() + 1);
            ed25519_valid(k, m, sig)
        };
        assert_eq!(built.open(trust, NOW, 0, &counting), Err(too_large));
        assert_eq!(verified.get(), 0, "no signature was checked over an oversized payload");
    }

    #[test]
    fn a_revoked_control_key_cannot_publish() {
        let kit = kit();
        let root = kit.root_public();
        let revoked = RevocationList::new(2, vec![kit.control_key.public_key()]).unwrap();
        let trust = Trust { root: &root, revoked: &revoked };
        assert_eq!(
            signed(&kit, 3).open(trust, NOW, 0, ed25519_valid),
            Err(OpenError::Chain(DelegationError::Revoked))
        );
    }
}
