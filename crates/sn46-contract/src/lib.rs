//! Test-only crate: everything is in `tests/`. The fake proxy and fake router there may use only
//! `sn46-types`, `sn46-log` and `sn46-hop`, so they hold the services to the contract (P0) and
//! nothing else.
#![forbid(unsafe_code)]
