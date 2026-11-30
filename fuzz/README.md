# magnetite-fuzz — libFuzzer targets derived from the property strategies

The fuzz targets are the M4 row of `ARCHITECTURE.md` §9 made runnable:
*"fuzz targets derived from `tests/properties.rs` strategies"* + *"fuzzing
in CI (`cargo-fuzz`)"*. The derivation is structural, not aspirational:

- The generators (`arb_value`, `arb_peer_message`, `arb_pex_message`,
  `arb_ext_handshake`, `arb_utp_header`, the BEP 5 strategies in the
  `dht` module, …) live in the shared
  [`crates/magnetite-strategies`](../crates/magnetite-strategies) crate.
- The property suites (`crates/magnetite-core/tests/properties.rs`,
  `crates/magnetite-dht/tests/properties.rs`) import
  those same strategies.
- These targets import them too — plus a corpus-to-strategy bridge
  (`fuzz/src/lib.rs::draw`) that stretches the fuzzer's input bytes into a
  deterministic 32-byte `ChaCha` seed, so the corpus explores the exact
  legal shapes the suite generates, while raw input bytes still hit every
  parser directly for the never-panic invariants. (A pass-through RNG was
  tried first and rejected: once its stream runs out it emits a constant
  stream, and rand's rejection-based uniform samplers never converge on
  one — the targets hung. The bridge's regression tests pin termination.)

## Targets

| Target | Strategies / properties derived from | Invariants driven |
| --- | --- | --- |
| `bencode_codec` | `arb_value`; `round_trips_through_bencode`, `arbitrary_input_never_panics`, `truncated_input_never_panics` | decode/decode-with-spans never panic; `encode(decode(x)) == x` |
| `tracker_packets` | `tracker_packets_never_panic` | all four BEP 15 parsers answer values or typed errors |
| `peer_wire` | `arb_peer_message`, `arb_byte_array20`; `peer_wire_messages_round_trip`, `peer_wire_frames_never_panic`, `handshakes_round_trip`, `handshake_inputs_never_panic` | framing/handshakes never panic; messages and handshakes round-trip |
| `pex` | `arb_pex_message`, `arb_ext_handshake`; `ut_pex_messages_round_trip`, `extended_handshakes_round_trip`, `ut_pex_frames_never_panic` | BEP 10/11 frames never panic; legal shapes round-trip |
| `utp` | `arb_utp_header`; `utp_headers_round_trip`, `utp_datagrams_never_panic`, `utp_extension_runs_never_overrun` | header + extension chains never overrun; headers round-trip |
| `session_pump` | `arb_peer_message`; `session_routes_never_panic` | hostile message streams route without panics |
| `endgame_board` | the seeded operation tuples; `endgame_bookkeeping_never_panics` | ledger guards hold; queries stay total; the chase cap holds |
| `piece_verify` | the seeded (hashes, index, bytes) triples; `verification_never_panics` | verdicts or typed errors, never panics |
| `krpc_datagrams` | `dht::arb_krpc_message`, `dht::arb_compact_contacts_v4/v6`; `krpc_messages_round_trip`, `krpc_datagrams_never_panic`, `compact_nodes_round_trip`, `compact_nodes_v6_round_trip` | KRPC datagrams and compact contacts never panic; legal shapes round-trip |

## Running locally

`cargo-fuzz` needs the nightly toolchain (libFuzzer's coverage
instrumentation); the `fuzz/` directory is excluded from the root
workspace on purpose, so the stable CI gates never build it.

```console
$ rustup install nightly
$ cargo install cargo-fuzz --locked
$ cd fuzz
$ cargo fuzz build
$ cargo fuzz run bencode_codec -- -max_total_time=60
```

The CI workflow (`.github/workflows/fuzz.yml`) builds every target and
gives each one a short smoke run on a schedule and on `fuzz/`-touching PRs;
longer, corpus-accumulating runs stay a local or scheduled-job affair.
