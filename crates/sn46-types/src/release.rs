//! Release records (ADR 0024): what the validator's updater and the miner's `autoupdate` may
//! install, signed by the fleet root (ADR 0016) and carried in control's snapshot.
//!
//! A record is fixed binary bytes with one spelling, so the root signs exactly what updaters
//! read. A `Release` names a version of one component; a `Revoke` record takes a version back
//! (updaters on it roll back to the newest version not revoked). Nothing unsigned is ever chosen:
//! [`choose`] skips any record whose signature does not check against the root.

use crate::ids::UnixSecs;
use crate::trust::{PublicKey, Signature, SignatureCheck};

const MAGIC: &[u8; 8] = b"SN46REL1";
/// Bytes before the URL: magic, kind, component, dev, version, git revision, not-before,
/// artifact, compose hash, URL length.
pub const RELEASE_FIXED_LEN: usize = 8 + 1 + 1 + 1 + 4 + 20 + 4 + 32 + 32 + 2;
pub const RELEASE_URL_BYTES_MAX: usize = 256;
pub const RELEASE_BYTES_MAX: usize = RELEASE_FIXED_LEN + RELEASE_URL_BYTES_MAX;
/// Most release records one snapshot carries.
pub const RELEASES_MAX: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Component {
    /// The validator's release: its signer, auditor and updater, one tarball per target.
    Validator,
    /// The miner proxy image in the Phala CVM.
    Proxy,
}

impl Component {
    const fn code(self) -> u8 {
        match self {
            Self::Validator => 1,
            Self::Proxy => 2,
        }
    }
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Validator),
            2 => Some(Self::Proxy),
            _ => None,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Proxy => "proxy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReleaseKind {
    Release,
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseError {
    #[error("not a release record")]
    Malformed,
    #[error("version 0 is not a version")]
    Version,
    #[error(
        "a validator release needs an https download base ending in /; a proxy release or a \
         revocation has no URL"
    )]
    Url,
    #[error("a release names the wrong digests for its component")]
    Digest,
    #[error("the root did not sign this record")]
    Signature,
}

/// One release or revocation. Fields are read-only; [`ReleaseRecord::new`] and
/// [`ReleaseRecord::from_bytes`] check every rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRecord {
    kind: ReleaseKind,
    component: Component,
    /// A dev release (dev images, dev signers). Release updaters never take one.
    dev: bool,
    version: u32,
    git_rev: [u8; 20],
    not_before: UnixSecs,
    /// Validator: sha256 of the release's `SHA256SUMS`, which names each target's tarball by its
    /// sha256, so one signature covers every target. Proxy: the image `@sha256` digest. Zero on a
    /// revocation.
    artifact: [u8; 32],
    /// Proxy: sha256 of the app compose the image runs under. Zero otherwise.
    compose: [u8; 32],
    /// Validator only: the release's download base, ending in `/`; `SHA256SUMS` and the tarballs
    /// are under it.
    url: String,
}

/// The parts of a record, checked by [`ReleaseRecord::new`].
#[derive(Debug, Clone)]
pub struct ReleaseParts {
    pub kind: ReleaseKind,
    pub component: Component,
    pub dev: bool,
    pub version: u32,
    pub git_rev: [u8; 20],
    pub not_before: UnixSecs,
    pub artifact: [u8; 32],
    pub compose: [u8; 32],
    pub url: String,
}

impl ReleaseRecord {
    pub fn new(p: ReleaseParts) -> Result<Self, ReleaseError> {
        let record = Self {
            kind: p.kind,
            component: p.component,
            dev: p.dev,
            version: p.version,
            git_rev: p.git_rev,
            not_before: p.not_before,
            artifact: p.artifact,
            compose: p.compose,
            url: p.url,
        };
        record.check()?;
        Ok(record)
    }

    fn check(&self) -> Result<(), ReleaseError> {
        if self.version == 0 {
            return Err(ReleaseError::Version);
        }
        let zero = [0u8; 32];
        let url_ok = match (self.kind, self.component) {
            (ReleaseKind::Release, Component::Validator) => {
                self.url.len() <= RELEASE_URL_BYTES_MAX
                    && self.url.starts_with("https://")
                    && self.url.len() > "https://".len()
                    && self.url.ends_with('/')
                    && self.url.bytes().all(|b| b.is_ascii_graphic())
            }
            _ => self.url.is_empty(),
        };
        if !url_ok {
            return Err(ReleaseError::Url);
        }
        let digests_ok = match (self.kind, self.component) {
            (ReleaseKind::Release, Component::Validator) => {
                self.artifact != zero && self.compose == zero
            }
            (ReleaseKind::Release, Component::Proxy) => {
                self.artifact != zero && self.compose != zero
            }
            (ReleaseKind::Revoke, _) => self.artifact == zero && self.compose == zero,
        };
        if !digests_ok {
            return Err(ReleaseError::Digest);
        }
        debug_assert!(self.url.len() <= RELEASE_URL_BYTES_MAX);
        Ok(())
    }

    pub const fn kind(&self) -> ReleaseKind {
        self.kind
    }
    pub const fn component(&self) -> Component {
        self.component
    }
    pub const fn dev(&self) -> bool {
        self.dev
    }
    pub const fn version(&self) -> u32 {
        self.version
    }
    pub const fn git_rev(&self) -> &[u8; 20] {
        &self.git_rev
    }
    pub const fn not_before(&self) -> UnixSecs {
        self.not_before
    }
    pub const fn artifact(&self) -> &[u8; 32] {
        &self.artifact
    }
    pub const fn compose(&self) -> &[u8; 32] {
        &self.compose
    }
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The bytes the root signs.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(RELEASE_FIXED_LEN.saturating_add(self.url.len()));
        b.extend_from_slice(MAGIC);
        b.push(match self.kind {
            ReleaseKind::Release => 1,
            ReleaseKind::Revoke => 2,
        });
        b.push(self.component.code());
        b.push(u8::from(self.dev));
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&self.git_rev);
        b.extend_from_slice(&self.not_before.get().to_be_bytes());
        b.extend_from_slice(&self.artifact);
        b.extend_from_slice(&self.compose);
        let url_len = u16::try_from(self.url.len()).unwrap_or(u16::MAX);
        b.extend_from_slice(&url_len.to_be_bytes());
        b.extend_from_slice(self.url.as_bytes());
        debug_assert_eq!(b.len(), RELEASE_FIXED_LEN.saturating_add(self.url.len()));
        b
    }

    /// Strict: exact length, known codes, the record's rules, and the one spelling.
    pub fn from_bytes(b: &[u8]) -> Result<Self, ReleaseError> {
        if b.len() < RELEASE_FIXED_LEN || b.len() > RELEASE_BYTES_MAX {
            return Err(ReleaseError::Malformed);
        }
        let take =
            |at: usize, n: usize| b.get(at..at.saturating_add(n)).ok_or(ReleaseError::Malformed);
        if take(0, 8)? != MAGIC {
            return Err(ReleaseError::Malformed);
        }
        let kind = match take(8, 1)? {
            [1] => ReleaseKind::Release,
            [2] => ReleaseKind::Revoke,
            _ => return Err(ReleaseError::Malformed),
        };
        let component = take(9, 1)?
            .first()
            .and_then(|&c| Component::from_code(c))
            .ok_or(ReleaseError::Malformed)?;
        let dev = match take(10, 1)? {
            [0] => false,
            [1] => true,
            _ => return Err(ReleaseError::Malformed),
        };
        let array = |at: usize| -> Result<[u8; 32], ReleaseError> {
            take(at, 32)?.try_into().map_err(|_| ReleaseError::Malformed)
        };
        let version =
            u32::from_be_bytes(take(11, 4)?.try_into().map_err(|_| ReleaseError::Malformed)?);
        let git_rev: [u8; 20] = take(15, 20)?.try_into().map_err(|_| ReleaseError::Malformed)?;
        let not_before =
            u32::from_be_bytes(take(35, 4)?.try_into().map_err(|_| ReleaseError::Malformed)?);
        let (artifact, compose) = (array(39)?, array(71)?);
        let url_len = usize::from(u16::from_be_bytes(
            take(103, 2)?.try_into().map_err(|_| ReleaseError::Malformed)?,
        ));
        if RELEASE_FIXED_LEN + url_len != b.len() {
            return Err(ReleaseError::Malformed);
        }
        let url = std::str::from_utf8(take(RELEASE_FIXED_LEN, url_len)?)
            .map_err(|_| ReleaseError::Malformed)?
            .to_owned();
        let record = Self::new(ReleaseParts {
            kind,
            component,
            dev,
            version,
            git_rev,
            not_before: UnixSecs::new(not_before),
            artifact,
            compose,
            url,
        })?;
        debug_assert_eq!(record.to_bytes(), b, "one spelling");
        Ok(record)
    }

    /// Sort key inside a snapshot: component, dev, version, then release before revocation.
    pub fn sort_key(&self) -> (Component, bool, u32, ReleaseKind) {
        (self.component, self.dev, self.version, self.kind)
    }
}

/// A record and the fleet root's signature over [`ReleaseRecord::to_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRelease {
    pub record: ReleaseRecord,
    pub signature: Signature,
}

impl SignedRelease {
    /// Only the root signs releases (ADR 0024); an issuer cannot.
    pub fn check(&self, root: &PublicKey, verify: impl SignatureCheck) -> Result<(), ReleaseError> {
        if verify(root, &self.record.to_bytes(), &self.signature) {
            Ok(())
        } else {
            Err(ReleaseError::Signature)
        }
    }
}

/// Which records an updater takes: its component, its build (dev or release) and the root key.
#[derive(Debug, Clone, Copy)]
pub struct Want<'a> {
    pub component: Component,
    /// A dev updater takes only dev records; a release updater never takes one (ADR 0024).
    pub dev: bool,
    pub root: &'a PublicKey,
}

impl Want<'_> {
    fn ours(&self, s: &SignedRelease, verify: impl SignatureCheck) -> bool {
        s.record.component == self.component
            && s.record.dev == self.dev
            && s.check(self.root, verify).is_ok()
    }

    /// The release to run at `now`: the newest root-signed `Release` of this component and
    /// build whose `not_before` has passed and that no root-signed `Revoke` names. Unsigned or
    /// forged records are skipped, never trusted.
    pub fn choose<'r>(
        &self,
        records: &'r [SignedRelease],
        now: UnixSecs,
        verify: impl SignatureCheck + Copy,
    ) -> Option<&'r ReleaseRecord> {
        debug_assert!(records.len() <= RELEASES_MAX, "a snapshot carries few records");
        let chosen = records
            .iter()
            .filter(|s| self.ours(s, verify))
            .map(|s| &s.record)
            .filter(|r| r.kind == ReleaseKind::Release)
            .filter(|r| r.not_before.get() <= now.get())
            .filter(|r| !self.is_revoked(records, r.version, verify))
            .max_by_key(|r| r.version);
        debug_assert!(chosen.is_none_or(|r| r.dev == self.dev && r.component == self.component));
        chosen
    }

    /// Whether a root-signed `Revoke` names `version` of this component and build.
    pub fn is_revoked(
        &self,
        records: &[SignedRelease],
        version: u32,
        verify: impl SignatureCheck + Copy,
    ) -> bool {
        records.iter().any(|s| {
            s.record.kind == ReleaseKind::Revoke
                && s.record.version == version
                && self.ours(s, verify)
        })
    }
}

/// When a release's time has come for an updater.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Whatever its `not_before` (an operator's `--now`).
    Any,
    /// Once `not_before` plus the updater's own delay has passed at `now`.
    At { now: UnixSecs, delay_secs: u64 },
}

impl Due {
    fn has_come(self, record: &ReleaseRecord) -> bool {
        match self {
            Self::Any => true,
            Self::At { now, delay_secs } => {
                u64::from(record.not_before.get()).saturating_add(delay_secs)
                    <= u64::from(now.get())
            }
        }
    }
}

/// The records of one component and build that the fleet root signed, releases and revocations:
/// what an updater chooses from and learns revocations by. Only [`Want::verified`] makes one, so
/// a record that is in it was checked. What an updater remembers between rounds (the versions it
/// saw revoked, the ones that failed on its host) is its own and comes in through `eligible`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verified(Vec<ReleaseRecord>);

impl Want<'_> {
    /// The records of `records` that are ours and that the root signed. The carrier they came in
    /// (control's snapshot, its delegation, its version) vouches for none of them and is not
    /// asked: an unsigned or forged record is left out, whatever carried it.
    ///
    /// More than [`RELEASES_MAX`] records are no snapshot's and none of them is taken: the first
    /// 64 alone could hold a release without the revocation that follows them.
    pub fn verified(
        &self,
        records: &[SignedRelease],
        verify: impl SignatureCheck + Copy,
    ) -> Verified {
        if records.len() > RELEASES_MAX {
            return Verified::default();
        }
        let ours: Vec<ReleaseRecord> =
            records.iter().filter(|s| self.ours(s, verify)).map(|s| s.record.clone()).collect();
        debug_assert!(ours.len() <= RELEASES_MAX);
        debug_assert!(ours.iter().all(|r| r.dev == self.dev && r.component == self.component));
        Verified(ours)
    }
}

impl Verified {
    pub fn records(&self) -> &[ReleaseRecord] {
        &self.0
    }

    /// The versions a revocation names.
    pub fn revoked(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.iter().filter(|r| r.kind == ReleaseKind::Revoke).map(|r| r.version)
    }

    /// The release of `version`, if these records carry it.
    pub fn release(&self, version: u32) -> Option<&ReleaseRecord> {
        self.0.iter().find(|r| r.kind == ReleaseKind::Release && r.version == version)
    }

    /// The newest release that is `due`, that no revocation here names and that `eligible` lets
    /// through (the updater's own memory: revocations seen before, versions that failed).
    pub fn newest(&self, due: Due, eligible: impl Fn(u32) -> bool) -> Option<&ReleaseRecord> {
        let chosen = self
            .0
            .iter()
            .filter(|r| r.kind == ReleaseKind::Release)
            .filter(|r| due.has_come(r))
            .filter(|r| !self.revoked().any(|v| v == r.version))
            .filter(|r| eligible(r.version))
            .max_by_key(|r| r.version);
        debug_assert!(chosen.is_none_or(|r| r.kind == ReleaseKind::Release));
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: PublicKey = [7; 32];
    /// A stand-in verifier: the "signature" is the first 64 bytes of the message xor the key.
    fn sign(bytes: &[u8]) -> Signature {
        let mut s = [0u8; 64];
        for (i, b) in bytes.iter().take(64).enumerate() {
            s[i] = b ^ ROOT[i % 32];
        }
        s
    }
    fn verify(key: &PublicKey, bytes: &[u8], sig: &Signature) -> bool {
        key == &ROOT && *sig == sign(bytes)
    }

    fn validator(version: u32, dev: bool) -> ReleaseRecord {
        ReleaseRecord::new(ReleaseParts {
            kind: ReleaseKind::Release,
            component: Component::Validator,
            dev,
            version,
            git_rev: [1; 20],
            not_before: UnixSecs::new(100),
            artifact: [2; 32],
            compose: [0; 32],
            url: format!("https://releases.example/v{version}/"),
        })
        .unwrap()
    }
    fn revoke(version: u32) -> ReleaseRecord {
        ReleaseRecord::new(ReleaseParts {
            kind: ReleaseKind::Revoke,
            component: Component::Validator,
            dev: false,
            version,
            git_rev: [0; 20],
            not_before: UnixSecs::new(0),
            artifact: [0; 32],
            compose: [0; 32],
            url: String::new(),
        })
        .unwrap()
    }
    fn signed(r: ReleaseRecord) -> SignedRelease {
        let signature = sign(&r.to_bytes());
        SignedRelease { record: r, signature }
    }

    #[test]
    fn bytes_round_trip_and_have_one_spelling() {
        let r = validator(3, false);
        let b = r.to_bytes();
        assert_eq!(ReleaseRecord::from_bytes(&b).unwrap(), r);
        let mut longer = b.clone();
        longer.push(0);
        assert_eq!(ReleaseRecord::from_bytes(&longer), Err(ReleaseError::Malformed));
        let mut bad_flag = b;
        bad_flag[10] = 2;
        assert_eq!(ReleaseRecord::from_bytes(&bad_flag), Err(ReleaseError::Malformed));
    }

    #[test]
    fn the_rules_per_kind_are_enforced() {
        let mut p = ReleaseParts {
            kind: ReleaseKind::Release,
            component: Component::Proxy,
            dev: false,
            version: 1,
            git_rev: [1; 20],
            not_before: UnixSecs::new(0),
            artifact: [2; 32],
            compose: [0; 32],
            url: String::new(),
        };
        assert_eq!(ReleaseRecord::new(p.clone()), Err(ReleaseError::Digest), "proxy needs compose");
        p.compose = [3; 32];
        assert!(ReleaseRecord::new(p.clone()).is_ok());
        p.url = "https://x".into();
        assert_eq!(ReleaseRecord::new(p.clone()), Err(ReleaseError::Url), "proxy has no URL");
        p.component = Component::Validator;
        p.compose = [0; 32];
        p.url = "http://insecure".into();
        assert_eq!(ReleaseRecord::new(p.clone()), Err(ReleaseError::Url));
        p.url = "https://releases.example/v1".into();
        assert_eq!(ReleaseRecord::new(p.clone()), Err(ReleaseError::Url), "a base ends in /");
        p.url = "https://releases.example/v1/".into();
        assert!(ReleaseRecord::new(p.clone()).is_ok());
        p.version = 0;
        assert_eq!(ReleaseRecord::new(p), Err(ReleaseError::Version));
    }

    /// The first validator record the fleet root signed and control published (release 108), as
    /// its bytes stand: a download base ending in `/`, as every one since. It must read for ever.
    #[test]
    fn a_published_validator_record_reads_under_the_download_base_rule() {
        let hex = "534e343652454c310101000000006c4f113e13d0fe97e29d040ed8866f2c4b2cba1a9a6b1425\
                   82212d9df7407d57f6f51a120720095275d61a1f24b2a64040c06486674587a8ee0000000000\
                   000000000000000000000000000000000000000000000000000000004768747470733a2f2f67\
                   69746875622e636f6d2f5375626e657434362f76322d736e34362d76616c696461746f722f72\
                   656c65617365732f646f776e6c6f61642f76302e312e382f";
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect();
        let record = ReleaseRecord::from_bytes(&bytes).unwrap();
        assert_eq!((record.component(), record.version()), (Component::Validator, 108));
        assert!(record.url().ends_with("/releases/download/v0.1.8/"));
        assert_eq!(record.to_bytes(), bytes);
    }

    #[test]
    fn choose_takes_the_newest_signed_current_unrevoked_release_of_its_own_build() {
        let mut forged = signed(validator(9, false));
        forged.signature[0] ^= 1;
        let records = vec![
            signed(validator(1, false)),
            signed(validator(2, false)),
            signed(validator(3, false)),
            signed(revoke(3)),
            forged,
            signed(validator(7, true)),
        ];
        let want = Want { component: Component::Validator, dev: false, root: &ROOT };
        let now = UnixSecs::new(200);
        let c = want.choose(&records, now, verify);
        assert_eq!(c.map(ReleaseRecord::version), Some(2), "3 revoked, 9 forged, 7 dev");
        assert!(want.is_revoked(&records, 3, verify));
        let dev = Want { dev: true, ..want };
        assert_eq!(dev.choose(&records, now, verify).map(ReleaseRecord::version), Some(7));
        assert_eq!(want.choose(&records, UnixSecs::new(50), verify), None, "not before its time");
        let proxy = Want { component: Component::Proxy, ..want };
        assert_eq!(proxy.choose(&records, now, verify), None);
    }

    #[test]
    fn verified_keeps_only_what_the_root_signed_for_this_build_and_chooses_among_it() {
        let mut forged = signed(validator(9, false));
        forged.signature[0] ^= 1;
        let records = vec![
            signed(validator(1, false)),
            signed(validator(2, false)),
            signed(validator(3, false)),
            signed(revoke(3)),
            forged,
            signed(validator(7, true)),
        ];
        let want = Want { component: Component::Validator, dev: false, root: &ROOT };
        let ours = want.verified(&records, verify);
        assert_eq!(ours.records().len(), 4, "9 forged and 7 dev are left out");
        assert_eq!(ours.revoked().collect::<Vec<_>>(), vec![3]);
        assert!(ours.release(9).is_none() && ours.release(2).is_some());
        let at = |now, delay_secs| Due::At { now: UnixSecs::new(now), delay_secs };
        let newest = |due, floor: u32| ours.newest(due, |v| v > floor).map(ReleaseRecord::version);
        assert_eq!(newest(at(200, 0), 0), Some(2), "3 is revoked here");
        assert_eq!(newest(at(200, 0), 2), None, "the updater's own memory rules 2 out");
        assert_eq!(newest(at(150, 60), 0), None, "not before its time plus the delay");
        assert_eq!(newest(at(160, 60), 0), Some(2));
        assert_eq!(newest(Due::Any, 0), Some(2), "an operator's --now skips the time only");
        let proxy = Want { component: Component::Proxy, ..want };
        assert!(proxy.verified(&records, verify).records().is_empty());
    }

    #[test]
    fn more_records_than_a_snapshot_carries_are_refused_whole_not_cut_before_a_revocation() {
        let want = Want { component: Component::Validator, dev: false, root: &ROOT };
        let releases = |n: u32| (1..=n).map(|v| signed(validator(v, false))).collect::<Vec<_>>();
        // At the bound: 63 releases and the revocation of the first, which is so never chosen.
        let mut records = releases(63);
        records.push(signed(revoke(63)));
        assert_eq!(records.len(), RELEASES_MAX);
        let ours = want.verified(&records, verify);
        assert_eq!(ours.records().len(), RELEASES_MAX);
        assert_eq!(ours.newest(Due::Any, |_| true).map(ReleaseRecord::version), Some(62));
        // One over, the revocation last: cut at the bound, release 64 would be installable.
        let mut records = releases(64);
        records.push(signed(revoke(64)));
        let ours = want.verified(&records, verify);
        assert!(ours.records().is_empty(), "none is taken");
        assert_eq!(ours.newest(Due::Any, |_| true), None);
    }

    #[test]
    fn a_wrong_or_unsigned_record_is_refused() {
        let s = signed(validator(1, false));
        assert_eq!(s.check(&ROOT, verify), Ok(()));
        assert_eq!(s.check(&[8; 32], verify), Err(ReleaseError::Signature));
        let unsigned = SignedRelease { record: validator(1, false), signature: [0; 64] };
        assert_eq!(unsigned.check(&ROOT, verify), Err(ReleaseError::Signature));
    }
}
