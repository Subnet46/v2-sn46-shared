# sn46-shared

The vocabulary every SN46 v2 service shares, and the house style they all follow. The other repos
pin these crates by git revision.

- `crates/sn46-types`: ids, money (`Units`, charge and owed), the request view, holds, settlement
  records, public errors, the envelope, leases, snapshot, rate cards, epoch summaries and weight
  rows. Fields are private and constructors validate: a value that exists is valid.
- `crates/sn46-hop`: what both ends of the router-proxy hop agree on: the envelope check, the
  replay cache, the SSE splitter and event classifier, `sn46-first` / `sn46-meta`, refusal bodies,
  the attestation document, signed snapshots and delegations, and the one crypto provider.
- `crates/sn46-log`: typed, closed-catalogue log events in the line format `sn46-watcher` reads;
  the watcher's catalogue in `catalogue/` is generated from them.
- `crates/sn46-contract`: test only; a fake proxy and fake router built from these crates alone,
  so a change to either side that breaks the hop fails here first.
- `fuzz/`: fuzz targets for the parsers, the hop and the money rules.
- `STYLE.md`: the house style (TigerStyle for Rust). `clippy.toml` and `rustfmt.toml` here are the
  originals the other repos copy.

The `dev` feature (`sn46-types`, `sn46-hop`) adds the fake provider and the throwaway trust kit
(`sn46-devkeys`) for local stacks; release builds refuse it.

## Build and test

```sh
cargo test --workspace
UPDATE_CATALOGUE=1 cargo test -p sn46-log --test watcher   # after changing log events
cargo +nightly fuzz run envelope                          # list: cargo +nightly fuzz list
```

Full house checks: `scripts/check-rust-quality.py --repos sn46-shared` from the v2 workspace.

Used by every v2 repo. Decisions: ADR 0004 (strict inside, easy for customers), 0010 (TigerStyle),
0011 (relay-compatible errors), 0012 (typed logging), 0013 (hop crate and stream), 0020 (one crypto
provider, aws-lc-rs).
