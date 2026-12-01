//! DRAFT for review: the vocabulary of SN46 v2 as Rust types and traits.
//!
//! Two rules shape every type here.
//!
//! **Strong.** A value that exists is valid. Fields are private and constructors validate, so the
//! checks happen once at the edge and never again. Things that must not be mixed up have different
//! types: a hotkey is not a coldkey, a customer price is not a miner payout, a provider is one of a
//! closed list. Things that must happen exactly once are values that get consumed:
//! a hold (`sn46_wallet::book::Hold`) can only be settled or released, once.
//!
//! **Zero-copy where it is free.** Identifiers are small `Copy` values, never `String`. A request
//! body is one [`bytes::Bytes`] from the socket to the proxy: the router reads the few fields it
//! needs through a borrowed view ([`request::ChatView`]) and never rewrites the body; the proxy
//! does the single rewrite it has to do anyway. Stream chunks pass through as `Bytes`. The request
//! envelope is a fixed-size binary record, so signing needs no canonical JSON.
//!
//! Nothing here does I/O. Each trait is a seam whose implementation is still to be chosen or that
//! the prototype showed must be swappable. Doc comments cite the decision or experiment behind a
//! type (campaign `v2-prototype-20261126`, experiments A to L).
//!
//! Reading order: [`ids`], [`units`], [`request`], [`money`], [`outcome`] (the money rulebook),
//! [`error`] (what a customer may be told), [`upstream`], [`routing`], [`attest`], [`registry`],
//! [`epoch`], [`count`].
#![forbid(unsafe_code)]

// The `dev` feature (here the fake provider; in sn46-hop, which turns this one on, the trust kit
// and the test-only accept path) must never be in a release build. Dev builds keep debug
// assertions on, so a `dev` build without them is a release build by mistake. A canary build
// also keeps assertions on and cannot be told apart from a dev build here: whatever builds the
// canary image must refuse `dev` itself.
#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("the `dev` feature is for builds with debug assertions only, never a release build");

/// A check the compiler makes: the relationships between constants, and type sizes. It cannot fail
/// at run time, so it is the one place a panic is written out (the house rule is `debug_assert!`
/// for everything that runs).
#[macro_export]
macro_rules! static_check {
    ($cond:expr, $why:literal) => {
        const _: () = {
            #[allow(clippy::panic, clippy::manual_assert)]
            if !$cond {
                panic!($why);
            }
        };
    };
}

pub mod attest;
pub mod count;
pub mod epoch;
pub mod error;
mod hex;
pub mod ids;
pub mod json;
pub mod money;
pub mod outcome;
pub mod record;
pub mod registry;
pub mod release;
pub mod request;
pub mod routing;
pub mod snapshot;
pub mod trust;
pub mod units;
pub mod upstream;
