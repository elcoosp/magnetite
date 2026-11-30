//! The BEP 5 KRPC codec under adversarial input: hostile datagrams are
//! typed errors, and legal shapes round-trip byte-for-byte — the
//! `krpc_messages_round_trip` and `krpc_datagrams_never_panic` properties
//! with coverage feedback steering both the raw bytes and the strategy
//! draws. The strategies are the shared `magnetite_strategies::dht`
//! definitions the `magnetite-dht` property suite imports (the M4 row's
//! "fuzz targets derived from `tests/properties.rs` strategies").

#![no_main]

use libfuzzer_sys::fuzz_target;

use magnetite_fuzz::draw;

fuzz_target!(|input: &[u8]| {
    // The never-panic surface: datagram size caps, dict shapes, and
    // compact strides are checked against the input before any slicing.
    let _ = magnetite_dht::krpc::parse(input);
    let _ = magnetite_dht::contact::parse_compact_nodes_v4(input);
    let _ = magnetite_dht::contact::parse_compact_nodes_v6(input);

    // Legal shapes round-trip: an encoded KRPC datagram reparses to the
    // same message, and the compact contact strings reparse to the same
    // contacts — the exact invariants the property suite pins.
    if let Some(message) = draw(magnetite_strategies::dht::arb_krpc_message(), input) {
        let wire = message
            .encode_to_vec()
            .expect("a legal shape always encodes");
        assert_eq!(
            magnetite_dht::krpc::parse(&wire).expect("an encoded datagram reparses"),
            message,
            "KRPC datagrams round-trip"
        );
    }
    if let Some(contacts) = draw(magnetite_strategies::dht::arb_compact_contacts_v4(), input) {
        let mut wire = Vec::new();
        for contact in &contacts {
            wire.extend_from_slice(
                &magnetite_dht::contact::encode_compact_node(contact)
                    .expect("v4 contacts encode"),
            );
        }
        assert_eq!(
            magnetite_dht::contact::parse_compact_nodes_v4(&wire)
                .expect("26-byte entries parse"),
            contacts,
            "compact IPv4 contacts round-trip"
        );
    }
    if let Some(contacts) = draw(magnetite_strategies::dht::arb_compact_contacts_v6(), input) {
        let mut wire = Vec::new();
        for contact in &contacts {
            wire.extend_from_slice(
                &magnetite_dht::contact::encode_compact_node(contact)
                    .expect("v6 contacts encode"),
            );
        }
        assert_eq!(
            magnetite_dht::contact::parse_compact_nodes_v6(&wire)
                .expect("38-byte entries parse"),
            contacts,
            "compact IPv6 contacts round-trip"
        );
    }
});
