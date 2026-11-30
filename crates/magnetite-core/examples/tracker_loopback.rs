//! Consumer demo: the BEP 15 UDP tracker client against a fake tracker on
//! loopback, end to end.
//!
//! The tracker edge is the one public surface without a runnable demo of
//! its own — every other module of the crate ships one. This example
//! fills that gap with no network at all: a thread plays the tracker on
//! `127.0.0.1` (a real [`std::net::UdpSocket`], BEP 15's connect
//! handshake answered with a connection id, then announce requests
//! answered with an interval, swarm counts, and two compact peers), and
//! [`UdpTrackerClient`] drives it — connect once, announce twice, the
//! way a real client re-announces. The parser side stays the shipped
//! BEP 15/BEP 23 codec; nothing here is a mock of the crate's own code.
//!
//! Run it:
//!
//! ```console
//! $ cargo run -p magnetite-core --example tracker_loopback
//! $ RUST_LOG=debug cargo run -p magnetite-core --example tracker_loopback
//! ```

use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use magnetite_core::infohash::InfoHash;
use magnetite_core::tracker::{AnnounceParams, Event, UdpTrackerClient};

/// Answers BEP 15 on the socket the way a tracker does: action 0 (connect,
/// echoing the transaction id, minting a connection id), then action 1
/// (announce, with an interval, leecher/seed counts, and two compact
/// peers). The peer entries follow the socket's address family — 6-byte
/// `IPv4:port` pairs (BEP 23) on an `IPv4` socket, 18-byte pairs (BEP 7)
/// on an `IPv6` socket, exactly the family rule BEP 15 §IPv6 pins. Errors
/// never kill the thread — a datagram the demo's client never sent is
/// ignored, mirroring how trackers stay alive.
fn serve_tracker(socket: &UdpSocket) {
    let is_v6 = socket.local_addr().is_ok_and(|addr| addr.is_ipv6());
    loop {
        let mut datagram = [0_u8; 98];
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
            // Announce: interval 30 s, 1 leecher, 2 seeders, and two
            // compact peers in the socket family's stride — the wire shape
            // the client parses.
            1 => {
                let entry_len = usize::from(is_v6) * 12 + 6;
                let mut out = Vec::with_capacity(20 + 2 * entry_len);
                out.extend_from_slice(&1_u32.to_be_bytes());
                out.extend_from_slice(&transaction_id.to_be_bytes());
                out.extend_from_slice(&30_u32.to_be_bytes());
                out.extend_from_slice(&1_u32.to_be_bytes());
                out.extend_from_slice(&2_u32.to_be_bytes());
                // 2001:0db8::2 and 2001:0db8::3 under `IPv6`, or
                // 198.51.100.2 and 198.51.100.3 under `IPv4` (RFC 5737
                // documentation addresses either way), ports 6881/6882.
                if is_v6 {
                    for host in 2..4_u16 {
                        out.extend_from_slice(&[
                            0x20,
                            0x01,
                            0x0d,
                            0xb8,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            u8::try_from(host).unwrap_or(0),
                        ]);
                        out.extend_from_slice(&(6_879_u16 + host).to_be_bytes());
                    }
                } else {
                    out.extend_from_slice(&[198, 51, 100, 2]);
                    out.extend_from_slice(&6_881_u16.to_be_bytes());
                    out.extend_from_slice(&[198, 51, 100, 3]);
                    out.extend_from_slice(&6_882_u16.to_be_bytes());
                }
                out
            }
            // Tracker-side error (action 3) is what the client surfaces as
            // `Error::Tracker`; the demo tracker never sends one.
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

    // 3. Announce as a leecher that just started: the reply carries the
    //    re-announce interval, swarm counts, and the compact peer roster.
    let info_hash = InfoHash::from_hex("c12fe1c06bba254a9dc9f519b335aa7c1367a88a")?;
    let params = AnnounceParams::new(info_hash, *b"-qB4550-magnetite-x!", 6_881);
    let reply = client.announce(&params)?;
    println!(
        "announce  : started — re-announce in {} s, {} leecher(s), {} seeder(s)",
        reply.interval, reply.leechers, reply.seeders
    );
    for peer in &reply.peers {
        println!("  peer     : {peer}");
    }

    // 4. Re-announce as `Completed`, the way a real client does when the
    //    download finishes — same connection id, fresh transaction id.
    let mut completed = AnnounceParams::new(info_hash, *b"-qB4550-magnetite-x!", 6_881);
    completed.event = Event::Completed;
    let reply = client.announce(&completed)?;
    println!(
        "announce  : completed — the roster still answers ({})",
        reply.peers.len()
    );

    // 5. Announce over `IPv6` when the host has a loopback: BEP 15 §IPv6
    //    keeps the request layout (the 32-bit IP field stays 0) and strides
    //    the reply's peer entries at 18 bytes (BEP 7) — the client parses
    //    those into `peers6`. Sandboxes without an `IPv6` loopback skip
    //    this leg.
    match UdpSocket::bind("[::1]:0") {
        Ok(socket6) => {
            let addr6 = socket6.local_addr().expect("the bound port is known");
            thread::spawn(move || serve_tracker(&socket6));
            println!("tracker   : fake BEP 15 peer listening on {addr6}");
            let client6 = UdpTrackerClient::connect(
                &format!("udp://{addr6}/announce"),
                Duration::from_secs(2),
            )?;
            let reply6 = client6.announce(&params)?;
            println!(
                "announce  : over `IPv6` — re-announce in {} s, {} `IPv6` peer(s)",
                reply6.interval,
                reply6.peers6.len()
            );
            for peer in &reply6.peers6 {
                println!("  peer     : {peer}");
            }
        }
        Err(_) => println!("announce  : over `IPv6` — skipped (no `IPv6` loopback on this host)"),
    }

    println!("done      : connect + two announces, no network beyond loopback");
    Ok(())
}
