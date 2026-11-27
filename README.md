# sn46-shared

The vocabulary every SN46 v2 service shares, and the house style they all follow.

- `crates/sn46-types`: identifiers, money, the request view, holds, settlement rules, public errors,
  the request envelope, weight rows, leases. A value that exists is valid.
- `crates/sn46-log`: typed log events in the line format `sn46-watcher` reads; the watcher's
  catalogue is generated into `catalogue/` (`UPDATE_CATALOGUE=1 cargo test -p sn46-log`).
- `fuzz/`: fuzz targets for the parsers and the money rules (`cargo +nightly fuzz run <target>`).
- `STYLE.md`: TigerStyle as applied in every v2 repo. `clippy.toml` and `rustfmt.toml` here are the
  originals the other repos copy.

Checks: `../scripts/check-rust-quality.py --repos sn46-shared`. Plan and evidence: `../PLAN.md`.
