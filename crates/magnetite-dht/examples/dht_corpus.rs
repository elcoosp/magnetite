//! Consumer demo: the shared DHT strategies driving a deterministic KRPC
//! corpus — the seam this drop closed between the property suite and the
//! fuzzer.
//!
//! `ARCHITECTURE.md` §9, the **M4** row, pins *"fuzz targets derived from
//! `tests/properties.rs` strategies"*. The `krpc_datagrams` fuzz target
//! draws its legal BEP 5 shapes from
//! `magnetite_strategies::dht::arb_krpc_message` — the exact definition
//! `magnetite-dht`'s property suite imports. This demo is the third
//! consumer of the same seam: it seeds the `ChaCha` bridge the fuzz target
//! uses, draws legal KRPC datagrams, drives each one through the codec's
//! encode/parse round-trip, and prints the wire shapes — the recipe a
//! corpus builder for the target follows, runnable without any feature:
//!
//! ```console
//! $ cargo run -p magnetite-dht --example dht_corpus
//! $ cargo run -p magnetite-dht --example dht_corpus -- --seed 7 --count 16
//! ```

use magnetite_dht::krpc::{self, Message};
use magnetite_strategies::dht::arb_krpc_message;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

/// Draws one legal KRPC message with the ChaCha-seeded runner the fuzz
/// bridge uses: the same input-to-value stretch, deterministic per seed
/// and salt. The salt varies the stream across draws the way the
/// fuzzer's varying input bytes do — one runner per draw, exactly the
/// per-input generation the target pays.
fn draw_message(seed: &[u8], salt: usize) -> Message<'static> {
    let mut seed32 = [0_u8; 32];
    for (index, slot) in seed32.iter_mut().enumerate() {
        *slot = seed.get(index).copied().unwrap_or(0x9E_u8);
    }
    let salt_bytes = salt.to_le_bytes();
    for (index, slot) in seed32.iter_mut().enumerate() {
        *slot ^= salt_bytes[index % salt_bytes.len()];
    }
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed32);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let tree = arb_krpc_message()
        .new_tree(&mut runner)
        .expect("the shared strategy draws for every seed");
    tree.current()
}
/// One line per datagram: the kind, the method or error code, and the
/// canonical wire length the codec produced.
fn describe(message: &Message<'_>, wire_len: usize) -> String {
    match message {
        Message::Query { method, args, .. } => {
            format!("query {} ({args:?}), {wire_len} B", method.as_str())
        }
        Message::Response(_) => format!("response, {wire_len} B"),
        Message::Error { code, .. } => format!("error {code}, {wire_len} B"),
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut seed = 0x5EED_u64.to_be_bytes().to_vec();
    let mut count = 8_usize;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--seed" => {
                let raw = args.next().unwrap_or_else(|| "0".to_owned());
                seed = raw.parse::<u64>().unwrap_or(0).to_be_bytes().to_vec();
            }
            "--count" => {
                count = args
                    .next()
                    .and_then(|raw| raw.parse::<usize>().ok())
                    .unwrap_or(8)
                    .max(1);
            }
            other => eprintln!("unknown flag {other}; try --seed N --count N"),
        }
    }

    println!("drawing {count} legal KRPC datagrams (shared strategies, seed {seed:?}):");
    for index in 0..count {
        let message = draw_message(&seed, index);
        let wire = message
            .encode_to_vec()
            .expect("a legal shape always encodes");
        let parsed = krpc::parse(&wire).expect("the canonical encoding always parses");
        assert_eq!(
            parsed, message,
            "the corpus stays round-trip-clean like the fuzz target's assert"
        );
        println!("  [{index:2}] {}", describe(&message, wire.len()));
    }

    println!("every drawn datagram encoded, parsed, and matched — corpus shape looks healthy");
}
