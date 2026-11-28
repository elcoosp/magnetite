//! The BEP 15 tracker parsers under adversarial input: arbitrary datagrams
//! answer with a value or a typed error, never a panic — the same surface
//! the `tracker_packets_never_panic` property covers.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let transaction_id = 0x1234_5678_u32;
    let _ = magnetite_core::tracker::parse_connect_response(transaction_id, input);
    let _ = magnetite_core::tracker::parse_announce_response(transaction_id, input);
    let _ = magnetite_core::tracker::parse_compact_peers_v4(input);
    let _ = magnetite_core::tracker::parse_compact_peers_v6(input);
});
