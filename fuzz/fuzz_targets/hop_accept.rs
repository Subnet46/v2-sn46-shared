//! The proxy's whole acceptance path on any envelope bytes and signature, under a real chain from
//! the dev kit: never a panic, never an accepted envelope the router did not sign, and a signed
//! one accepted at most once.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sn46_hop::accept::{Acceptor, Arrival};
use sn46_hop::crypto::{Ed25519, sha256};
use sn46_hop::kit::{Kit, Seeds};
use sn46_hop::replay::{ReplayCache, ReplayConfig};
use sn46_types::attest::{ENVELOPE_LEN, Envelope};
use sn46_types::ids::{Payee, ProxyIdentity, Uid, UnixSecs};

const NOW: UnixSecs = UnixSecs::new(1_800_000_000);

fn kit() -> &'static Kit {
    static KIT: OnceLock<Kit> = OnceLock::new();
    KIT.get_or_init(|| {
        let seeds = Seeds { root: [1; 32], issuer: [2; 32], router: [3; 32], control: [4; 32] };
        Kit::new(&seeds, NOW).expect("kit")
    })
}

fuzz_target!(|input: ([u8; ENVELOPE_LEN], [u8; 64], bool)| {
    let (mut bytes, forged, sign) = input;
    let kit = kit();
    let cache =
        ReplayCache::new(ReplayConfig { memory_bytes: 1 << 14, lifetime_max_secs: 60, seed: 1 })
            .expect("cache");
    let mut acceptor = Acceptor::new(
        ProxyIdentity([1; 32]),
        Some(Payee::Uid(Uid::new(4))),
        kit.root_public(),
        cache,
    );
    // Patch a valid header in half the time, so the later checks are reached.
    if sign {
        bytes[0..3].copy_from_slice(b"E2\x01");
    }
    let body = sha256(b"{}");
    let signature = if sign { kit.router_key.sign(&bytes) } else { forged };
    let arrival = Arrival {
        bytes: &bytes,
        signature: &signature,
        body_sha256: &body,
        issuer: &kit.issuer,
        instance: &kit.router,
    };
    let first = acceptor.accept_arrival(arrival, NOW, &Ed25519);
    if first.is_ok() {
        assert!(sign, "only what the router signed is accepted");
        assert_eq!(Envelope::from_bytes(&bytes).map(|e| e.destination), Ok(ProxyIdentity([1; 32])));
        assert!(acceptor.accept_arrival(arrival, NOW, &Ed25519).is_err(), "once");
    }
});
