//! The peer wire codec under adversarial input: hostile framing and
//! handshakes answer with typed errors, and a strategy-drawn message
//! re-encodes to the same message — the `peer_wire_*` properties, now
//! steered by coverage feedback.

#![no_main]

use libfuzzer_sys::fuzz_target;

use magnetite_fuzz::draw;

fuzz_target!(|input: &[u8]| {
    use magnetite_core::peer_wire::Handshake;

    // The never-panic surface: hostile length prefixes are rejected
    // before any slicing.
    let _ = magnetite_core::peer_wire::next_message(input);
    let _ = magnetite_core::peer_wire::parse_message(input);
    let _ = Handshake::parse(input);
    let _ = Handshake::parse_prefix(input);

    // The round-trip invariant over strategy draws.
    if let Some(message) = draw(magnetite_strategies::arb_peer_message(), input) {
        let encoded = message.encode();
        let parsed =
            magnetite_core::peer_wire::parse_message(&encoded).expect("an encoded message reparses");
        assert_eq!(parsed.into_owned(), message, "encode(parse(x)) == x");
    }
    if let Some((info_bytes, peer_bytes, reserved)) = draw(
        (
            magnetite_strategies::arb_byte_array20(),
            magnetite_strategies::arb_byte_array20(),
            proptest::collection::vec(proptest::num::u8::ANY, 8),
        ),
        input,
    ) {
        let mut handshake = Handshake::new(magnetite_core::infohash::InfoHash::from_bytes(info_bytes), peer_bytes);
        handshake.reserved.copy_from_slice(&reserved);
        let encoded = handshake.encode();
        assert_eq!(
            Handshake::parse(&encoded).expect("an encoded handshake reparses"),
            handshake,
            "handshakes round-trip"
        );
    }
});
