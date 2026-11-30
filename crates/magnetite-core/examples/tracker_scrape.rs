//! Consumer demo: the BEP 15 scrape exchange against a fake tracker on
//! loopback, end to end.
//!
//! Scrape is the cheap swarm-count probe BEP 15 layers on top of the
//! connect handshake: one request carries up to 74 infohashes, and the
//! reply answers one `(seeders, completed, leechers)` tuple per infohash,
//! in request order — no peer lists, no announce side effects. That makes
//! it the natural "which of these swarms is worth joining" query, and this
//! example drives exactly that: a thread plays the tracker on `127.0.0.1`
//! (a real [`std::net::UdpSocket`], the BEP 15 connect handshake answered
//! with a connection id, then scrape requests answered with per-infohash
//! counts), and [`UdpTrackerClient::scrape`] probes two swarms in one
//! datagram. The parser side stays the shipped BEP 15 codec; nothing here
//! is a mock of the crate's own code.
//!
//! Run it:
//!
//! ```console
//! $ cargo run -p magnetite-core --example tracker_scrape
//! $ RUST_LOG=debug cargo run -p magnetite-core --example tracker_scrape
//! ```

use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use magnetite_core::infohash::InfoHash;
use magnetite_core::tracker::{MAX_SCRAPE_INFOHASHES, UdpTrackerClient};

/// The swarms the demo probes: two well-known-looking infohashes, the
/// shape a magnet URI's `xt` parameter carries.
const SWARMS: [&str; 2] = [
    "c12fe1c06bba254a9dc9f519b335aa7c1367a88a",
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
];

/// Answers BEP 15 on the socket the way a scrape-capable tracker does:
/// action 0 (connect, echoing the transaction id, minting a connection
/// id), then action 2 (scrape, one 12-byte `(seeders, completed,
/// leechers)` tuple per requested infohash — the counts derive from the
/// infohash bytes so every swarm reports its own numbers). Errors never
/// kill the thread — a datagram the demo's client never sent is ignored,
/// mirroring how trackers stay alive.
fn serve_tracker(socket: &UdpSocket) {
    loop {
        // A full-capacity scrape request is 16 + 20 * 74 bytes.
        let mut datagram = [0_u8; 16 + 20 * MAX_SCRAPE_INFOHASHES];
        let Ok((len, from)) = socket.recv_from(&mut datagram) else {
            continue;
        };
        let wire = &datagram[..len];
        if wire.len() < 16 {
            continue;
        }
        let action = u32::from_be_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let transaction_id = u32::from_be_bytes([wire[12], wire[13], wire[14], wire[15]]);
        let reply: Vec<u8> = match action {
            // Connect: magic checked implicitly by the client's parser; the
            // reply carries the transaction id and a connection id.
            0 => {
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(&0_u32.to_be_bytes());
                out.extend_from_slice(&transaction_id.to_be_bytes());
                out.extend_from_slice(&0x4A4D_454E_5450_4F52_i64.to_be_bytes());
                out
            }
            // Scrape: one tuple per requested infohash, in request order,
            // the wire shape [`parse_scrape_response`] pins.
            2 => {
                let hashes = wire.len().saturating_sub(16) / 20;
                let mut out = Vec::with_capacity(8 + hashes * 12);
                out.extend_from_slice(&2_u32.to_be_bytes());
                out.extend_from_slice(&transaction_id.to_be_bytes());
                for n in 0..hashes {
                    let seed = u32::from(wire[16 + n * 20]);
                    out.extend_from_slice(&seed.wrapping_add(9).to_be_bytes());
                    out.extend_from_slice(&seed.to_be_bytes());
                    out.extend_from_slice(&seed.wrapping_add(3).to_be_bytes());
                }
                out
            }
            _ => continue,
        };
        let _ = socket.send_to(&reply, from);
    }
}

fn main() -> Result<(), magnetite_core::Error> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // 1. The fake tracker binds an ephemeral loopback port; the client
    //    discovers it through the same `udp://` URL shape a real magnet
    //    URI carries.
    let socket = UdpSocket::bind("127.0.0.1:0").expect("an ephemeral loopback port");
    let addr = socket.local_addr().expect("the bound port is known");
    thread::spawn(move || serve_tracker(&socket));
    println!("tracker   : fake BEP 15 peer listening on {addr}");

    // 2. Connect: the BEP 15 handshake — magic, action 0, transaction id —
    //    negotiated with read/write timeouts, connection id minted.
    let client =
        UdpTrackerClient::connect(&format!("udp://{addr}/announce"), Duration::from_secs(2))?;
    println!(
        "connect   : connection id {:#x} from {}",
        client.connection_id(),
        client.server_addr()
    );

    // 3. Scrape both swarms in one datagram: up to 74 infohashes fit per
    //    request, and the reply keeps the request order.
    let hashes: Vec<InfoHash> = SWARMS
        .iter()
        .map(|hex| InfoHash::from_hex(hex))
        .collect::<Result<_, magnetite_core::Error>>()?;
    let response = client.scrape(&hashes)?;
    for (hex, stats) in SWARMS.iter().zip(&response.stats) {
        println!(
            "scrape    : {hex} — {} seeder(s), {} completed, {} leecher(s)",
            stats.seeders, stats.completed, stats.leechers
        );
    }

    println!("done      : connect + one 74-cap scrape, no network beyond loopback");
    Ok(())
}
