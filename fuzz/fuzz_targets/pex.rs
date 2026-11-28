//! The BEP 10 extended handshake and BEP 11 `ut_pex` codecs under
//! adversarial input: hostile frames are typed errors, and legal shapes
//! round-trip byte-for-byte — the `ut_pex_*` properties with coverage
//! feedback steering both the raw bytes and the strategy draws.

#![no_main]

use libfuzzer_sys::fuzz_target;

use magnetite_fuzz::draw;

fuzz_target!(|input: &[u8]| {
    use magnetite_core::pex::{ExtHandshake, PexMessage};

    // The never-panic surface: contact strides and flag counts are
    // checked against the input before any slicing.
    let _ = PexMessage::parse(input);
    let _ = ExtHandshake::parse(input);

    // Legal shapes round-trip: an encoded pex message reparses to the
    // same roster, an encoded handshake to the same fields.
    if let Some(message) = draw(magnetite_strategies::arb_pex_message(), input) {
        let wire = message.encode();
        assert_eq!(
            PexMessage::parse(&wire).expect("an encoded roster reparses"),
            message,
            "ut_pex messages round-trip"
        );
    }
    if let Some(handshake) = draw(magnetite_strategies::arb_ext_handshake(), input) {
        let wire = handshake.encode();
        assert_eq!(
            ExtHandshake::parse(&wire).expect("an encoded handshake reparses"),
            handshake,
            "extended handshakes round-trip"
        );
    }
});
