//! The piece verifier under adversarial (hash-slice, index, bytes)
//! triples: every call answers with a verdict or a typed error, never a
//! panic — the `verification_never_panics` property with the corpus
//! steering the shapes.

#![no_main]

use libfuzzer_sys::fuzz_target;

use magnetite_fuzz::draw;

fuzz_target!(|input: &[u8]| {
    use magnetite_core::verify::PieceVerifier;

    let Some((hashes, piece_count, index, bytes)) = draw(
        (
            proptest::collection::vec(proptest::num::u8::ANY, 0..80),
            proptest::num::u32::ANY,
            proptest::num::u32::ANY,
            proptest::collection::vec(proptest::num::u8::ANY, 0..64),
        ),
        input,
    ) else {
        return;
    };
    if let Ok(mut verifier) = PieceVerifier::new(&hashes, piece_count) {
        let _ = verifier.verify_piece(index, &bytes);
        let _ = verifier.expected_hash(index);
        let _ = verifier.piece_count();
        let _ = verifier.verified_count();
        let _ = verifier.is_complete();
    }
});
