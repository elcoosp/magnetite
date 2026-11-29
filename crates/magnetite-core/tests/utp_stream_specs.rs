//! Integration specs for the uTP stream shell: the `tokio::io`
//! `AsyncRead` + `AsyncWrite` adapter that wraps a [`UtpSocket`] so the
//! peer-wire stream session can ride the uTP transport directly.
//!
//! Plan fidelity: `crates/magnetite-core/src/utp.rs` module docs pin the
//! acceptance criterion this module lands —
//!
//! > and the `tokio::io` shell the peer wire session rides ships with it
//! > as `UtpStream`.
//!
//! and `crates/magnetite-core/src/utp_socket.rs` module docs narrow it to
//! the consumer: the shell is what "the `session_stream` reader accepts
//! directly". The specs therefore drive the real
//! [`magnetite_core::session_stream::StreamSession`] over a `UtpStream`
//! pair on real `127.0.0.1` UDP datagrams, in real time — the same
//! wall-clock discipline as the socket-edge specs.

#![cfg(feature = "utp-socket")]

use magnetite_core::downloader::{BLOCK_LEN, PieceField, PieceStrategy};
use magnetite_core::infohash::InfoHash;
use magnetite_core::peer_wire::{Handshake, Message};
use magnetite_core::session_stream::{StreamConfig, StreamSession};
use magnetite_core::utp::ConnectionState;
use magnetite_core::utp_socket::{UtpSocket, UtpStream};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Four 32 KiB pieces: small enough for a fast spec, large enough to
/// tile into many `DEFAULT_MSS` packets per piece.
const PIECE_COUNT: u32 = 4;
const PIECE_LEN: u32 = 32 * 1024;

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

/// Builds a `PIECE_COUNT`-piece torrent layout: distinct per-piece bytes
/// plus the concatenated SHA-1 digests the pump's verifier borrows.
fn download_layout() -> (Vec<Vec<u8>>, Vec<u8>) {
    let pieces: Vec<Vec<u8>> = (0..PIECE_COUNT)
        .map(|index| {
            let byte = u8::try_from((index * 7) % 251).unwrap_or(0);
            vec![byte; PIECE_LEN as usize]
        })
        .collect();
    let hashes = pieces
        .iter()
        .map(|piece| Sha1::digest(piece).to_vec())
        .collect::<Vec<_>>()
        .concat();
    (pieces, hashes)
}

/// Connects a `UtpStream` pair over loopback UDP: the initiator dials the
/// spawned listener and both ends wrap their socket in the stream shell.
async fn utp_stream_pair(send_id: u16) -> (UtpStream, UtpStream) {
    let (port, listener) = spawn_listener().await;
    let initiator = UtpSocket::connect(loopback(0), loopback(port), send_id)
        .await
        .expect("the uTP handshake completes");
    let accepted_socket = listener.await.expect("the listener task").expect("accept");
    assert_eq!(initiator.state(), ConnectionState::Connected);
    let initiator_stream = UtpStream::new(initiator);
    let accepted_stream = UtpStream::new(accepted_socket);
    (initiator_stream, accepted_stream)
}

/// The first pin of the red→green cycle, straight from `utp.rs`'s module
/// docs: "the `tokio::io` shell the peer wire session rides ships with it
/// as `UtpStream`". The shell must be an `AsyncRead` + `AsyncWrite` the
/// `session_stream` reader accepts directly — so a real
/// `StreamSession::handshake` completes over the pair, both sides
/// concurrently (each writes its 68 bytes and reads the peer's, full
/// duplex over the same UDP pair).
#[tokio::test]
async fn the_stream_session_handshakes_over_a_utp_stream_pair() {
    let (leech, seeder) = utp_stream_pair(0x5051).await;
    let hashes: &'static [u8] = Box::leak(vec![0_u8; 20 * PIECE_COUNT as usize].into_boxed_slice());
    let total = u64::from(PIECE_COUNT) * u64::from(PIECE_LEN);
    let config = StreamConfig::new(hashes, PIECE_COUNT, PIECE_LEN, total)
        .with_strategy(PieceStrategy::Sequential);
    let info_hash = InfoHash::from_bytes([0xAB; 20]);

    let seeder_side = tokio::spawn({
        let config = config.clone();
        async move {
            let (read, write) = tokio::io::split(seeder);
            StreamSession::handshake(read, write, info_hash, *b"-qB4550-magnetite-y!", &config)
                .await
        }
    });
    let (leech_read, leech_write) = tokio::io::split(leech);
    let _leech_session = StreamSession::handshake(
        leech_read,
        leech_write,
        info_hash,
        *b"-qB4550-magnetite-x!",
        &config,
    )
    .await
    .expect("the session handshakes over the uTP stream");
    seeder_side
        .await
        .expect("the seeder side task")
        .expect("the seeder handshakes over the uTP stream");
}

/// The end-to-end pin: a seeder half announces a full bitfield, the
/// leech's `StreamSession` plans Requests through its pump, the seeder
/// answers with true `Piece` frames, and the leech verifies every piece —
/// a whole download riding the uTP transport, both `AsyncRead` and
/// `AsyncWrite` exercised on both ends.
#[tokio::test]
async fn the_stream_session_downloads_a_torrent_over_the_utp_transport() {
    let (pieces, hashes) = download_layout();
    let hashes: &'static [u8] = Box::leak(hashes.into_boxed_slice());
    let payload: Vec<u8> = pieces.iter().flatten().copied().collect();
    let info_hash = InfoHash::from_bytes([0xAB; 20]);
    let total = u64::from(PIECE_COUNT) * u64::from(PIECE_LEN);
    let config = StreamConfig::new(hashes, PIECE_COUNT, PIECE_LEN, total)
        .with_strategy(PieceStrategy::Sequential);

    let (leech, seeder) = utp_stream_pair(0x600D).await;

    // The seeder half: raw wire driving, exactly the shape the stream
    // bench and the TCP example use. It reads the leech's handshake,
    // answers with its own plus a full bitfield, then serves every
    // `Request` with the true block.
    let seeder_task = tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(seeder);
        let mut their_hs = [0_u8; 68];
        read.read_exact(&mut their_hs)
            .await
            .expect("leech handshake");
        let hs = Handshake::new(info_hash, *b"-qB4550-magnetite-y!");
        write
            .write_all(&hs.encode())
            .await
            .expect("write handshake");
        let mut wire = PieceField::new(PIECE_COUNT).expect("layout fits");
        for index in 0..PIECE_COUNT {
            wire.set_have(index).expect("index in range");
        }
        let mut frame = Vec::new();
        Message::Bitfield(std::borrow::Cow::Owned(wire.to_bitfield())).encode_into(&mut frame);
        write.write_all(&frame).await.expect("write bitfield");
        let mut buf = vec![0_u8; 17];
        let requests = PIECE_COUNT * (PIECE_LEN / BLOCK_LEN);
        for _ in 0..requests {
            read.read_exact(&mut buf).await.expect("read request");
            let plan = match magnetite_core::peer_wire::parse_message(&buf).expect("request frame")
            {
                Message::Request {
                    index,
                    begin,
                    length,
                } => magnetite_core::downloader::BlockPlan {
                    index,
                    begin,
                    length,
                },
                _ => panic!("the session only writes Requests"),
            };
            let start = plan.index as usize * PIECE_LEN as usize + plan.begin as usize;
            let block = payload[start..start + plan.length as usize].to_vec();
            let mut reply = Vec::new();
            Message::Piece {
                index: plan.index,
                begin: plan.begin,
                block: std::borrow::Cow::Owned(block),
            }
            .encode_into(&mut reply);
            write.write_all(&reply).await.expect("write piece");
        }
    });

    let (leech_read, leech_write) = tokio::io::split(leech);
    let mut session = StreamSession::handshake(
        leech_read,
        leech_write,
        info_hash,
        *b"-qB4550-magnetite-x!",
        &config,
    )
    .await
    .expect("handshake over the uTP transport");

    while !session.is_complete() {
        session
            .step(|_, _, _| None)
            .await
            .expect("the download rides the uTP transport");
    }
    seeder_task.await.expect("the seeder half finishes");
}

/// The reassembly pin: `write_all` tiles a 100 KiB payload into
/// `DEFAULT_MSS` packets, and the reader reassembles it through small
/// (997-byte) `read` buffers — arbitrary read sizes never lose or
/// duplicate a byte. The reverse direction carries a probe and a reply
/// through the same halves, so the transport is duplex, not one-way.
#[tokio::test]
async fn reads_reassemble_write_all_across_mss_chunks_in_both_directions() {
    let (initiator, accepted) = utp_stream_pair(0x0042).await;

    let payload: Vec<u8> = (0..100 * 1024)
        .map(|byte| u8::try_from(byte % 251).unwrap_or(0))
        .collect();
    let expected_len = payload.len();
    let reply: Vec<u8> = (0..64 * 1024)
        .map(|byte| u8::try_from(byte % 241).unwrap_or(0))
        .collect();
    let expected_reply = reply.len();
    let probe: Vec<u8> = (0..2 * 1024)
        .map(|byte| u8::try_from(byte % 199).unwrap_or(0))
        .collect();
    let probe_copy = probe.clone();

    // The accepted side writes the big payload, reads the probe back,
    // and answers with the reply — one half-pair, sequential phases.
    let payload_copy = payload.clone();
    let reply_copy = reply.clone();
    let responder = tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(accepted);
        write
            .write_all(&payload_copy)
            .await
            .expect("the payload paces through");
        write.flush().await.expect("flush drains the backlog");
        let mut seen_probe = vec![0_u8; probe_copy.len()];
        read.read_exact(&mut seen_probe)
            .await
            .expect("responder reads");
        assert_eq!(seen_probe, probe_copy);
        write
            .write_all(&reply_copy)
            .await
            .expect("responder writes");
        write.flush().await.expect("responder flushes");
    });

    let (mut read, mut write) = tokio::io::split(initiator);
    let mut received = Vec::new();
    let mut small = [0_u8; 997];
    while received.len() < expected_len {
        let n = read.read(&mut small).await.expect("chunked read");
        assert!(n > 0, "no premature EOF mid-transfer");
        received.extend_from_slice(&small[..n]);
    }
    assert_eq!(received, payload);

    write.write_all(&probe).await.expect("probe write");
    write.flush().await.expect("probe flush");
    let mut got = vec![0_u8; expected_reply];
    read.read_exact(&mut got).await.expect("read the reply");
    assert_eq!(got, reply);
    responder.await.expect("the responder task");
}

/// The teardown pin: the writer half's `shutdown` sends the uTP `ST_FIN`,
/// the reader drains every queued byte and then sees EOF (`Ok(0)`), and
/// the reader's own `shutdown` completes too — both sides retire their
/// resends, so neither end hangs on an unacked FIN.
#[tokio::test]
async fn shutdown_yields_eof_after_the_queued_bytes_and_both_ends_retire() {
    let (initiator, accepted) = utp_stream_pair(0x0043).await;

    let payload = vec![0x5A_u8; 48 * 1024];
    let expected_len = payload.len();

    // The accepted side writes, flushes, shuts down (its FIN is acked),
    // and then parks on its own read until the initiator's FIN lands —
    // keeping its socket alive so the initiator's EOF is deterministic.
    let payload_copy = payload.clone();
    let writer = tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(accepted);
        write
            .write_all(&payload_copy)
            .await
            .expect("payload written");
        write.flush().await.expect("payload flushed");
        write.shutdown().await.expect("our FIN is acked");
        let mut eof = [0_u8; 1];
        let n = read
            .read(&mut eof)
            .await
            .expect("our read waits for the peer FIN");
        assert_eq!(n, 0, "the initiator's FIN reads as EOF on our side too");
    });

    let (mut read, mut write) = tokio::io::split(initiator);
    let mut seen = vec![0_u8; expected_len];
    read.read_exact(&mut seen).await.expect("drain the payload");
    assert_eq!(seen, payload);
    // Every byte queued before the FIN drains first; then EOF.
    let mut eof = [0_u8; 1];
    let n = read.read(&mut eof).await.expect("EOF reads cleanly");
    assert_eq!(n, 0, "the peer's FIN reads as EOF");
    // The initiator closes its own half; neither side hangs.
    write.shutdown().await.expect("our FIN is acked");
    writer.await.expect("the writer task");
}

/// The halves are the session reader's contract: `tokio::io::split` hands
/// out views over one driver core, both stay `Send` + `Unpin`, and both
/// implement the trait the `StreamSession::handshake` reader/writer
/// parameters demand — spawnable halves over one connection.
#[tokio::test]
async fn the_split_halves_are_send_unpin_read_write_views() {
    fn assert_send_read<T: Send + AsyncRead + Unpin>(_: &mut T) {}
    fn assert_send_write<T: Send + AsyncWrite + Unpin>(_: &mut T) {}
    let (initiator, _accepted) = utp_stream_pair(0x0044).await;
    let (mut read, mut write) = tokio::io::split(initiator);
    assert_send_read(&mut read);
    assert_send_write(&mut write);
}
