//! The bencode codec under adversarial input: arbitrary bytes answer with
//! a value or a typed error (never a panic), and a strategy-drawn value
//! re-encodes to bytes that decode back to it — the same two invariants
//! `tests/properties.rs` pins, now driven by libFuzzer's coverage feedback.

#![no_main]

use libfuzzer_sys::fuzz_target;

use magnetite_fuzz::draw;

fuzz_target!(|input: &[u8]| {
    // The never-panic surface, exactly as the suite pins it.
    let _ = magnetite_core::bencode::decode(input);
    let _ = magnetite_core::bencode::decode_with_entry_spans(input);

    // The round-trip invariant over a strategy draw seeded by the corpus.
    if let Some(value) = draw(magnetite_strategies::arb_value(), input) {
        if let Ok(encoded) = magnetite_core::bencode::encode_to_vec(&value) {
            let decoded =
                magnetite_core::bencode::decode(&encoded).expect("an encoded value redecodes");
            assert_eq!(decoded, value, "encode(decode(x)) == x");
        }
    }
});
