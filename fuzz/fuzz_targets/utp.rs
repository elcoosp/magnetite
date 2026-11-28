//! The BEP 29 uTP codec under adversarial input: arbitrary datagrams,
//! truncated headers, and overrun extension chains answer with typed
//! errors, and a strategy-drawn header round-trips — the `utp_*`
//! properties with coverage feedback.

#![no_main]

use libfuzzer_sys::fuzz_target;

use magnetite_fuzz::draw;

fuzz_target!(|input: &[u8]| {
    use magnetite_core::utp::{Header, Packet};

    // The never-panic surface: the 20-byte header slice is length-checked
    // and extension links are bounds-checked before any read.
    let _ = Packet::parse(input);

    // An arbitrary extension link (id, length, contents) either parses or
    // answers a typed error — never a runaway read.
    if let Some(header) = draw(magnetite_strategies::arb_utp_header(), input) {
        let mut wire = header.encode().to_vec();
        if let Some((&next, tail)) = input.split_first() {
            wire[1] = next;
            wire.push(next);
            if let Some((&len, tail)) = tail.split_first() {
                wire.push(len);
                wire.extend_from_slice(tail);
            }
        }
        let _ = Packet::parse(&wire);

        // The header round-trip invariant.
        let encoded = header.encode();
        assert_eq!(
            Header::parse(&encoded).expect("an encoded header reparses"),
            header,
            "uTP headers round-trip"
        );
    }
});
