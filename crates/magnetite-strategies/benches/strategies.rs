//! Benchmarks for the shared strategies' corpus-generation cost: one draw
//! from the DHT strategies, and the same draw driven through the KRPC
//! codec's encode/parse round-trip — the exact per-input work the
//! `krpc_datagrams` fuzz target does. The gap between the rows is the
//! codec round-trip; the draw row itself is the proptest generation the
//! fuzz smoke pays per input.
//!
//! The bench stays runtime-free: the strategies generate legal shapes and
//! the codec judges them with no executor in sight.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use magnetite_dht::krpc::{self, Message};
use magnetite_strategies::dht::arb_krpc_message;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

/// Draws one legal KRPC message with the ChaCha-seeded runner the fuzz
/// bridge uses: the same generation cost per fuzzer input, deterministic
/// per seed.
fn draw_message(seed: u64) -> Option<Message<'static>> {
    let mut seed32 = [0_u8; 32];
    seed32[..8].copy_from_slice(&seed.to_be_bytes());
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed32);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let tree = arb_krpc_message().new_tree(&mut runner).ok()?;
    Some(tree.current())
}

/// One draw from the shared DHT strategy: the corpus generation the fuzz
/// smoke pays before the target touches the codec.
fn bench_draw(c: &mut Criterion) {
    let mut group = c.benchmark_group("strategies");
    group.bench_function("draw-krpc-message", |b| {
        b.iter(|| {
            black_box(draw_message(black_box(0x5EED_u64)));
        });
    });
    group.finish();
}

/// The full per-input corpus work: draw, canonical encode, parse back.
/// The round-trip must hold — the same assert the fuzz target carries —
/// so a strategy drift that breaks the codec fails the bench loudly.
fn bench_corpus_round_trip(c: &mut Criterion) {
    let mut group = c.benchmark_group("strategies");
    group.bench_function("corpus-draw-encode-parse", |b| {
        b.iter(|| {
            let message = draw_message(black_box(0x5EED_u64))
                .expect("the shared strategy draws for every seed");
            let wire = message
                .encode_to_vec()
                .expect("a legal shape always encodes");
            let parsed =
                krpc::parse(black_box(&wire)).expect("the canonical encoding always parses");
            black_box(parsed);
        });
    });
    group.finish();
}

criterion_group!(benches, bench_draw, bench_corpus_round_trip);
criterion_main!(benches);
