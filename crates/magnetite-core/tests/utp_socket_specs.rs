//! Integration specs for the uTP socket edge: the `tokio` UDP seam that
//! drives the runtime-free [`magnetite_core::utp::Connection`] over a real
//! datagram socket.
//!
//! Plan fidelity: `crates/magnetite-core/src/utp.rs` module docs pin the
//! acceptance criterion this module lands —
//!
//! > The UDP socket edge that drives it stays future work, exactly like
//! > every other groundwork edge in this crate.
//!
//! and `ARCHITECTURE.md` §9 pins the **M2** row's "uTP (BEP 29)" leg this
//! completes: after these specs, every groundwork edge of the stack has
//! its I/O edge (tracker client, TCP stream session, DHT node + session,
//! and now the uTP transport).
//!
//! The specs run over real `127.0.0.1` UDP sockets, in real time — the
//! retransmission spec's silence is 600 ms of wall clock, which keeps the
//! paused-clock/real-I/O interaction of `tokio::test(start_paused)` out
//! of the suite.

#![cfg(feature = "utp-socket")]

use std::time::Duration;

use magnetite_core::utp::ConnectionState;
use magnetite_core::utp_socket::UtpSocket;

/// A loopback `SocketAddr` factory: distinct ports per spec, so the tests
/// never share sockets.
fn loopback(port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], port))
}

/// Spawns the listener end on a free port and returns the port it bound,
/// so the initiator can connect to whatever the OS picked.
async fn spawn_listener() -> (
    u16,
    tokio::task::JoinHandle<magnetite_core::Result<UtpSocket>>,
) {
    let listener = tokio::net::UdpSocket::bind(loopback(0))
        .await
        .expect("bind listener");
    let port = listener.local_addr().expect("local addr").port();
    let handle = tokio::spawn(async move { UtpSocket::accept_from(listener).await });
    (port, handle)
}

/// ARCHITECTURE.md §9 pins the M2 row's "uTP (BEP 29)" leg; `utp.rs`
/// module docs pin the socket edge as the missing half. This spec is the
/// first pin of the red→green cycle: a real BEP 29 handshake over real
/// UDP datagrams, initiator `ST_SYN` → listener `ST_STATE`, both ends
/// `Connected` afterwards.
#[tokio::test]
async fn the_socket_edge_completes_the_bep_29_handshake_over_loopback() {
    let (port, listener) = spawn_listener().await;
    let initiator = UtpSocket::connect(loopback(0), loopback(port), 0x4241)
        .await
        .expect("the handshake completes");
    let accepted = listener.await.expect("the listener task").expect("accept");
    assert_eq!(initiator.state(), ConnectionState::Connected);
    assert_eq!(accepted.state(), ConnectionState::Connected);
    assert_eq!(
        accepted.peer_addr(),
        initiator.local_addr().expect("local addr")
    );
    assert_eq!(
        initiator.peer_addr(),
        accepted.local_addr().expect("local addr")
    );
}

/// The socket edge delivers the sender's bytes in order across many
/// `ST_DATA` packets: a 100 KiB payload tiles into `DEFAULT_MSS` packets,
/// the listener's usable window paces the sends, and every byte arrives
/// exactly once, in sequence.
#[tokio::test]
async fn data_flows_end_to_end_in_order_across_many_packets() {
    let (port, listener) = spawn_listener().await;
    let mut initiator = UtpSocket::connect(loopback(0), loopback(port), 0x600C)
        .await
        .expect("handshake");
    let mut accepted = listener.await.expect("listener task").expect("accept");

    let payload: Vec<u8> = (0..100 * 1024)
        .map(|byte| u8::try_from(byte % 251).unwrap_or(0))
        .collect();
    let expected_len = payload.len();
    let mut received = Vec::new();
    let reader = tokio::spawn(async move {
        while received.len() < expected_len {
            let chunk = accepted.recv().await.expect("in-order data");
            received.extend_from_slice(&chunk);
        }
        received
    });
    let written = initiator
        .send_all(&payload)
        .await
        .expect("the whole payload paces through");
    assert_eq!(written, payload.len());
    let received = reader.await.expect("reader task");
    assert_eq!(received, payload);
}

/// The reverse direction works the same way: the listener writes and the
/// initiator reads, so the edge is a duplex, not a one-way pump.
#[tokio::test]
async fn data_flows_back_from_the_listener_too() {
    let (port, listener) = spawn_listener().await;
    let mut initiator = UtpSocket::connect(loopback(0), loopback(port), 0x0041)
        .await
        .expect("handshake");
    let mut accepted = listener.await.expect("listener task").expect("accept");

    let payload = vec![0xAB_u8; 24 * 1024];
    let expected_len = payload.len();
    let mut received = Vec::new();
    let reader = tokio::spawn(async move {
        while received.len() < expected_len {
            let chunk = initiator.recv().await.expect("in-order data");
            received.extend_from_slice(&chunk);
        }
        received
    });
    let written = accepted
        .send_all(&payload)
        .await
        .expect("the reply paces through");
    assert_eq!(written, payload.len());
    let received = reader.await.expect("reader task");
    assert_eq!(received, payload);
}

/// A silent peer gets retransmissions: after one RTO of silence the tick
/// pass re-sends the outstanding datagrams (the sender keeps the bytes —
/// the runtime-free `Connection` only tracks the bookkeeping), and the
/// congestion window backs off. The silence is real wall-clock time: the
/// listener keeps its socket open but never reads, so no `ST_STATE` acks
/// ever come back.
#[tokio::test]
async fn a_silent_peer_gets_retransmissions_after_the_rto() {
    let (port, listener) = spawn_listener().await;
    let mut initiator = UtpSocket::connect(loopback(0), loopback(port), 0x1112)
        .await
        .expect("handshake");
    let _accepted = listener.await.expect("listener task").expect("accept");
    let sent = initiator
        .send(&[7_u8; 4 * 1024])
        .await
        .expect("the first window fits");
    assert!(
        sent > 0,
        "the handshake's window admits at least one packet"
    );
    assert!(initiator.in_flight() > 0);
    assert_eq!(initiator.owed(), initiator.in_flight());

    // One RTO (500 ms) of silence, then a bit: the retransmit pass must
    // re-send the bytes and book the loss.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let resent = initiator.tick().await.expect("the tick pass");
    assert!(resent >= 1, "at least one datagram was retransmitted");
    assert_eq!(
        initiator.in_flight(),
        0,
        "the timed-out packets left the window"
    );
    assert!(
        initiator.usable_window() > 0,
        "the window re-armed after the backoff"
    );
    assert_eq!(
        initiator.owed(),
        3,
        "the bytes stay owed until the peer acks"
    );
}

/// `ST_FIN` closes the stream: the receiver drains every pending byte,
/// then reads a clean EOF, and both ends end up `Closed` (the FIN was
/// acked, so `close` returned without a lingering resend entry).
#[tokio::test]
async fn fin_closes_the_stream_and_drains_pending_bytes() {
    let (port, listener) = spawn_listener().await;
    let mut initiator = UtpSocket::connect(loopback(0), loopback(port), 0x0D0E)
        .await
        .expect("handshake");
    let mut accepted = listener.await.expect("listener task").expect("accept");

    let payload = b"goodbye, utp".to_vec();
    let mut received = Vec::new();
    let reader = tokio::spawn(async move {
        loop {
            match accepted.recv().await {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => received.extend_from_slice(&chunk),
                Err(_) => break,
            }
        }
        received
    });
    initiator
        .send_all(&payload)
        .await
        .expect("the payload paces through");
    initiator.close().await.expect("the FIN is acked");
    assert_eq!(initiator.state(), ConnectionState::FinSent);
    assert_eq!(reader.await.expect("reader task"), payload);
}

/// Hostile datagrams are silence, not errors: garbage bytes and a
/// well-formed packet for a foreign connection id neither kill the
/// connection nor disturb the in-order stream that follows.
#[tokio::test]
async fn hostile_datagrams_are_silence_not_errors() {
    let (port, listener) = spawn_listener().await;
    let mut initiator = UtpSocket::connect(loopback(0), loopback(port), 0x2BAC)
        .await
        .expect("handshake");
    let mut accepted = listener.await.expect("listener task").expect("accept");
    let target = accepted.local_addr().expect("local addr");

    // Garbage bytes, then a parseable packet addressed to a foreign
    // connection id, straight into the listener's socket.
    let trouble = tokio::net::UdpSocket::bind(loopback(0))
        .await
        .expect("bind thrower");
    trouble
        .send_to(b"\x00\x01garbage", target)
        .await
        .expect("throw garbage");
    let foreign = magnetite_core::utp::Header {
        packet_type: magnetite_core::utp::PacketType::Data,
        connection_id: 0xDEAD,
        timestamp_us: 1,
        timestamp_diff_us: 0,
        window_size: 65_535,
        seq_nr: 9,
        ack_nr: 8,
    };
    let mut wire = foreign.encode().to_vec();
    wire.extend_from_slice(b"not ours");
    trouble
        .send_to(&wire, target)
        .await
        .expect("throw foreign packet");

    // The real stream still flows, in order, from the true peer.
    let payload = vec![5_u8; 2 * 1024];
    let expected_len = payload.len();
    let mut received = Vec::new();
    let reader = tokio::spawn(async move {
        while received.len() < expected_len {
            let chunk = accepted.recv().await.expect("in-order data");
            received.extend_from_slice(&chunk);
        }
        received
    });
    initiator
        .send_all(&payload)
        .await
        .expect("the payload paces through");
    let received = reader.await.expect("reader task");
    assert_eq!(received, payload);
}
