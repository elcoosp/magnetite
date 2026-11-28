//! The per-connection session pump under adversarial message streams: a
//! strategy-drawn sequence of wire messages (hostile bitfields,
//! out-of-range haves, malformed blocks, spurious cancels) is routed
//! without a panic — the `session_routes_never_panic` property, with the
//! corpus steering which messages the stream carries.

#![no_main]

use libfuzzer_sys::fuzz_target;

use magnetite_fuzz::draw;

fuzz_target!(|input: &[u8]| {
    use magnetite_core::downloader::PieceStrategy;
    use magnetite_core::session::SessionPump;

    let Some(messages) = draw(
        proptest::collection::vec(magnetite_strategies::arb_peer_message(), 0..48),
        input,
    ) else {
        return;
    };
    let hashes: Vec<u8> = (0..4 * 20)
        .map(|position| u8::try_from(position).unwrap_or(0))
        .collect();
    let mut pump = SessionPump::new(&hashes, 4, 33_000, 132_000, 4, 8, PieceStrategy::RarestFirst)
        .expect("the fixed 4-piece layout is well-formed");
    for message in &messages {
        let _ = pump.handle_message(message);
        let _ = pump.next_request();
    }
});
