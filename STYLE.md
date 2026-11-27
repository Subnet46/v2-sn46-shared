# House style: TigerStyle, adapted to Rust

Source: TigerBeetle's `TIGER_STYLE.md` (copy in `../campaigns/v2-prototype-20261126/reference-tigerstyle/`).
Applies to every v2 repo; each copies `clippy.toml`, `rustfmt.toml` and the workspace lints from here.
This file says how each rule is applied here and what enforces it. Rules without an enforcer are reviewed by
hand.

## The one deliberate difference

TigerStyle crashes on a failed assertion in production. We do not: a customer request must never be able to
crash a router.

- **Real code uses `debug_assert!` only.** Never `assert!`, `unwrap`, `expect`, `panic!`, `unreachable!`,
  `todo!`. Assertions run in tests and under the fuzzers and are compiled out of release builds.
- **Operating errors are values.** Anything that can happen in production (bad input, a provider failing, a
  full queue) is a `Result` or an enum variant and is handled.
- **Programmer errors are assertions.** Anything that can only happen if our own code is wrong is a
  `debug_assert!`.
- **Tests and fuzz targets use `assert!` freely.**
- **Compile-time checks use `static_check!`** (relationships between constants, type sizes). They cannot fail
  at run time.

Enforced by: `clippy.toml` (`unwrap_used`, `expect_used`, `panic`, disallowed macros) and
`crates/sn46-types/tests/style.rs` (no plain `assert!` in `src/`).

## Safety

| TigerStyle | Here | Enforced by |
|---|---|---|
| Assert arguments, return values, invariants; two per function on average | `debug_assert!` at the top (what must be true coming in) and before returning (what we promise). A type with invariants has a `debug_check()` called where a value is made and where it is used. | `style.rs` reports density and fails if it falls. Today 1.06 over functions with a real body; target 2.0. |
| Pair assertions | Check the same property on two paths: `to_bytes` asserts it decodes back, `from_bytes` asserts it encodes back; settlement is checked where computed and where written. | Review; fuzzing finds a missing half. |
| Split compound assertions | One condition per `debug_assert!`. One condition per `if` when validating input. | Review. |
| Positive and negative space | Tests and fuzz targets feed invalid input and input that turns invalid; every `Err` path has a test. | Fuzz targets. |
| Put a limit on everything | Every loop, queue, buffer, retry and input has a named constant (`BODY_BYTES_MAX`, `MESSAGES_MAX`, `MAX_DEPTH`, `SLOTS_MAX`, `QUEUE_LINES_MAX`). A loop that could run away has an explicit bound and a `debug_assert!` that it was not hit. | Review; fuzzers run with timeouts. |
| No recursion | None. Depth of customer JSON is checked by a flat scan before parsing. | Review. |
| Explicitly sized types | `u32`/`u64` in every domain type and on the wire. `usize` only for indexing and lengths of in-memory collections. | Review. |
| No allocation after start-up | Rust and async make "none" impractical. The rule here: **no allocation per stream event, and a fixed number per request.** Buffers are reused; per-request state is fixed-size (`Trace` is `Copy`). | Counting-allocator benchmarks (experiment M reached 0 per event). |
| Functions of at most 70 lines | Same. | `clippy::too_many_lines` at 70, denied. |
| Strictest warnings | `clippy::all` denied, plus arithmetic, indexing and cast lints as warnings to be worked to zero. Arithmetic on money and counts is `checked_`, `saturating_` or widened. | Workspace lints in `Cargo.toml`. |
| Do not react directly to external events | Settlements, log lines and ledger writes are queued and written in batches by one writer. | Design. |
| Split compound conditions; state invariants positively | `if index < count` not `if !(index >= count)`. | Review. |
| All errors handled | `unused_must_use` denied. No `let _ =` on a fallible call without a comment saying why. | Lint + review. |
| Always say why | Comments explain the reason, and cite the experiment or decision when there is one. | Review. |
| Pass options explicitly | No reliance on library defaults for anything that matters. Three defaults bit us in the experiments: hyper's 200-stream limit, Envoy's 15 s route timeout, a 1,024 listen backlog. | Review. |

## Performance

- Sketch the cost before writing: network, disk, memory, CPU, in that order.
- Batch across the boundary between request handling and bookkeeping.
- Hot loops are stand-alone functions over primitive arguments.

## Naming and layout

| TigerStyle | Here | Enforced by |
|---|---|---|
| Units and qualifiers last | `retry_after_secs`, `first_token_micros`, `depth_max`, `BODY_BYTES_MAX`. | Review. |
| No abbreviations | Except log field keys kept short for compatibility with the v1 relay line. | Review. |
| Named arguments when values can be mixed up | A function taking two or more values of the same type takes a struct: `Tokens::new(TokenCounts { .. })`, `Rate::new(PerToken { .. })`. | `clippy::too_many_arguments` at 5; review. |
| 100 columns, 4 spaces | Same, comments included. | `rustfmt.toml` (run `cargo +nightly fmt`); `style.rs` fails on a longer line in `src/`. |
| Smallest scope, no aliases | Same. | Review. |
| Show intent in division | `checked_div`, `div_ceil`, or a comment saying which way it rounds and why. | `clippy::arithmetic_side_effects`. |

## Dependencies

Few, each with a reason. Today: `bytes`, `serde`, `serde_json`, `thiserror`, `blake2` and `bs58` (SS58
addresses), `simdutf8` and `xxhash-rust` (measured wins, experiment M).

## Fuzzing

`fuzz/` holds the targets (`cargo +nightly fuzz run <target>`), built with `debug_assert!` and overflow
checks on. A target states its property in its first comment. Every crash input is kept in
`fuzz/artifacts/` and becomes a unit test. New code with an invariant gets a target in the same change.
