//! Shared helpers for the magnetite fuzz targets.
//!
//! Every target drives the same two invariants the property suites pin —
//! *never panic on adversarial input*, and *round-trip legal shapes* —
//! from one of two input shapes:
//!
//! - **Raw bytes**: the fuzzer's input goes straight into a parser, the
//!   same bytes the never-panic properties feed. This is the primary
//!   libFuzzer surface: coverage feedback steers the byte stream.
//! - **Strategy draws**: the input bytes are stretched into a deterministic
//!   32-byte seed for a `ChaCha` [`proptest::test_runner::TestRng`], whose
//!   stream steers the shared strategy in `magnetite-strategies` instead of
//!   the fuzzer building structure by hand. The corpus therefore explores
//!   exactly the legal shapes the suite generates — the M4 row's *"fuzz
//!   targets derived from `tests/properties.rs` strategies"*.
//!
//! The bridge is deliberately lossless about failure: a strategy whose
//! filters reject a seed answers `None`, and the target simply skips the
//! structured section (the raw-bytes section still ran).

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

/// Draws one value from `strategy`, deterministically seeded by the
/// fuzzer's input bytes. Returns `None` when the strategy cannot produce a
/// value from the seed (a filtered strategy that found no candidates) —
/// data, not an error.
///
/// The seed feeds a `ChaCha` RNG on purpose: its stream never runs out.
/// A pass-through RNG would replay the input bytes and then emit a
/// constant stream — and rand's uniform samplers use rejection loops that
/// never converge on a constant stream, so an exhausted pass-through RNG
/// hangs the target. With `ChaCha` every draw terminates.
pub fn draw<S: Strategy>(strategy: S, input: &[u8]) -> Option<S::Value> {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &chacha_seed(input));
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let tree = strategy.new_tree(&mut runner).ok()?;
    Some(tree.current())
}

/// Stretches the fuzzer's input bytes to the 32-byte seed the `ChaCha`
/// algorithm requires. Inputs of at least 32 bytes contribute their first
/// 32 bytes verbatim; shorter inputs ride a deterministic xorshift-style
/// mixing pass, so the same input always seeds the same stream.
fn chacha_seed(input: &[u8]) -> [u8; 32] {
    let mut seed = [0_u8; 32];
    if input.len() >= seed.len() {
        seed.copy_from_slice(&input[0..32]);
        return seed;
    }
    for (index, slot) in seed.iter_mut().enumerate() {
        *slot = input
            .get(index % input.len().max(1))
            .copied()
            .unwrap_or(0x9E_u8);
    }
    for index in 0..seed.len() {
        let neighbor = seed[(index + 7) % seed.len()];
        seed[index] = seed[index].rotate_left(3) ^ neighbor;
    }
    seed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_are_deterministic_per_seed() {
        let first = draw(proptest::num::u32::ANY, b"seed bytes 32 long.......");
        let second = draw(proptest::num::u32::ANY, b"seed bytes 32 long.......");
        assert_eq!(first, second, "the same seed draws the same value");
    }

    #[test]
    fn empty_seeds_draw_too() {
        // The fuzzer's first inputs are empty; the bridge must answer.
        let _ = draw(proptest::num::u32::ANY, b"");
        let _ = draw(magnetite_strategies::arb_value(), b"");
    }

    #[test]
    fn every_strategy_draws_for_empty_and_short_seeds() {
        // The fuzzer's first inputs are empty or tiny; every shared
        // strategy must draw from them, and quickly. (These pins caught a
        // real hang once: a pass-through RNG exhausts its stream and rand's
        // rejection samplers never converge on a constant stream — the
        // ChaCha bridge exists so this stays terminated.)
        let _ = draw(magnetite_strategies::arb_peer_message(), b"");
        let _ = draw(magnetite_strategies::arb_pex_message(), b"");
        let _ = draw(magnetite_strategies::arb_ext_handshake(), b"");
        let _ = draw(magnetite_strategies::arb_utp_header(), b"");
        let _ = draw(magnetite_strategies::arb_byte_array20(), b"");
        let _ = draw(magnetite_strategies::arb_bytes(), b"");
        let _ = draw(magnetite_strategies::dht::arb_krpc_message(), b"");
        let _ = draw(magnetite_strategies::dht::arb_compact_contacts_v4(), b"");
        let _ = draw(magnetite_strategies::dht::arb_compact_contacts_v6(), b"");
        let _ = draw(10_u8.., b"");
        let _ = draw(
            (
                1_u32..=6_u32,
                1_u32..=40_000_u32,
                proptest::collection::vec(
                    (proptest::num::u32::ANY, proptest::num::u32::ANY, proptest::num::u8::ANY),
                    0..16,
                ),
            ),
            b"\x09",
        );
    }

    #[test]
    fn filtered_strategies_terminate_for_arbitrary_seeds() {
        // `arb_peer_message`'s `Unknown` arm filters id 20; filtered
        // strategies must answer (or reject cleanly) for any seed the
        // fuzzer hands over — never spin.
        let seeds: [&[u8]; 4] = [b"", b"\x00", b"\x00\x00\x00\x00", b"\xff\xff\xff\xff"];
        for seed in seeds {
            for _ in 0..64 {
                let _ = draw(magnetite_strategies::arb_peer_message(), seed);
            }
        }
    }
}
