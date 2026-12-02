//! Consumer example: the multi-peer swarm download driver, end to end.
//!
//! This demonstrates the swarm milestone — the top-level orchestrator that
//! composes every shipped seam into one "download this torrent" call. Two
//! loopback "tracker peers" each hold half of a small torrent; neither alone
//! could finish it. A [`Swarm`] admits both over TCP, then drives
//! [`Swarm::step`] in a loop until [`Swarm::is_complete`], routing every
//! verified piece into one shared [`MemoryStorage`] and the endgame tail
//! through the shared [`EndgameBoard`].
//!
//! Run it with spans visible:
//!
//! ```console
//! $ cargo run -p magnetite-core --example swarm_download --features stream
//! $ RUST_LOG=debug cargo run -p magnetite-core --example swarm_download --features stream
//! ```

use std::borrow::Cow;

use magnetite_core::downloader::{PieceField, PieceStrategy};
use magnetite_core::infohash::InfoHash;
use magnetite_core::peer_wire::{Handshake, Message};
use magnetite_core::storage::MemoryStorage;
use magnetite_core::swarm::{Swarm, SwarmConfig, SwarmEvent};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Deterministic payload: byte `i` is `(i * 13) % 251`.
fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 13) % 251).unwrap_or(0))
        .collect()
}

/// A loopback peer that serves exactly the pieces in `have`: handshakes,
/// sends a bitfield advertising those pieces, then answers every `Request`
/// for a held piece with the true bytes from `payload`. A request for a
/// piece it does not hold is ignored, modeling a partial seed.
async fn serve_peer(listener: TcpListener, payload: Vec<u8>, piece_length: u32, have: Vec<u32>) {
    let (mut socket, _) = listener.accept().await.expect("the swarm connects");
    // Read the swarm's handshake.
    let mut buf = [0_u8; 68];
    socket.read_exact(&mut buf).await.unwrap();
    // Send ours.
    let info_hash = InfoHash::from_bytes([0xAB; 20]);
    let hs = Handshake::new(info_hash, *b"-qB4550-magnetite-y!");
    socket.write_all(&hs.encode()).await.unwrap();
    // Send a bitfield advertising only the held pieces.
    let piece_count = u32::try_from(payload.len() / piece_length as usize).unwrap_or(0);
    let mut wire = PieceField::new(piece_count).unwrap();
    for index in &have {
        wire.set_have(*index).unwrap();
    }
    let mut frame = Vec::new();
    Message::Bitfield(Cow::Owned(wire.to_bitfield())).encode_into(&mut frame);
    socket.write_all(&frame).await.unwrap();
    tracing::info!(?have, "peer sent handshake + bitfield");
    // Answer requests for held pieces; ignore the rest.
    let have_set: std::collections::BTreeSet<u32> = have.into_iter().collect();
    let mut read_buf: Vec<u8> = Vec::new();
    loop {
        if let Some((message, consumed)) = magnetite_core::peer_wire::next_message(&read_buf)
            .expect("the peer's wire bytes are framed")
        {
            let message = message.into_owned();
            read_buf.drain(..consumed);
            let plan = match message {
                Message::Request {
                    index,
                    begin,
                    length,
                } => magnetite_core::downloader::BlockPlan {
                    index,
                    begin,
                    length,
                },
                _ => continue,
            };
            if !have_set.contains(&plan.index) {
                continue;
            }
            let start = plan.index as usize * piece_length as usize + plan.begin as usize;
            let end = start + plan.length as usize;
            let mut frame = Vec::new();
            Message::Piece {
                index: plan.index,
                begin: plan.begin,
                block: Cow::Owned(payload[start..end].to_vec()),
            }
            .encode_into(&mut frame);
            socket.write_all(&frame).await.unwrap();
            continue;
        }
        let mut chunk = [0_u8; 4096];
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => read_buf.extend_from_slice(&chunk[..n]),
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // 1. Build a tiny torrent in memory.
    let (piece_count, piece_length) = (8_u32, 16_384_u32);
    let total = u64::from(piece_count) * u64::from(piece_length);
    let content = payload(usize::try_from(total).unwrap_or(usize::MAX));
    let pieces: Vec<Vec<u8>> = content
        .chunks(piece_length as usize)
        .map(<[u8]>::to_vec)
        .collect();
    let hashes = pieces
        .iter()
        .map(|piece| Sha1::digest(piece).to_vec())
        .collect::<Vec<_>>()
        .concat();
    let info_hash = InfoHash::from_bytes([0xAB; 20]);
    println!(
        "torrent: {piece_count} pieces \u{b7} {piece_length} bytes each \u{b7} {total} bytes total",
    );

    // 2. Start two partial seeds on loopback ports: peer A holds the first
    //    half, peer B the second. Neither alone can finish the download.
    let half = piece_count / 2;
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let payload_a = content.clone();
    let payload_b = content.clone();
    let have_a: Vec<u32> = (0..half).collect();
    let have_b: Vec<u32> = (half..piece_count).collect();
    let server_a = tokio::spawn(serve_peer(listener_a, payload_a, piece_length, have_a));
    let server_b = tokio::spawn(serve_peer(listener_b, payload_b, piece_length, have_b));

    // 3. Build the swarm and admit both peers.
    let config = SwarmConfig::new(&hashes, piece_count, piece_length, total)
        .with_strategy(PieceStrategy::Sequential);
    let mut swarm = Swarm::new(
        config,
        MemoryStorage::new(),
        info_hash,
        *b"-qB4550-magnetite-x!",
    )
    .expect("the swarm builds");

    let stream_a = tokio::net::TcpStream::connect(addr_a).await.unwrap();
    let (ra, wa) = stream_a.into_split();
    swarm.add_peer(ra, wa).await.expect("peer A admitted");
    println!("swarm  : admitted peer A at {addr_a}");

    let stream_b = tokio::net::TcpStream::connect(addr_b).await.unwrap();
    let (rb, wb) = stream_b.into_split();
    swarm.add_peer(rb, wb).await.expect("peer B admitted");
    println!("swarm  : admitted peer B at {addr_b}");

    // 4. Drive to completion, counting stored pieces.
    let mut stored = 0_u32;
    while !swarm.is_complete() {
        let event = swarm.step().await.expect("the swarm steps");
        if let SwarmEvent::PieceStored { index } = event {
            stored += 1;
            tracing::info!(index, stored, "piece verified and stored");
        }
    }
    println!("done   : {stored} pieces stored across 2 peers");

    // 5. Sanity: every stored piece matches the true bytes.
    for index in 0..piece_count {
        let bytes = swarm.storage().piece(index).expect("piece stored");
        assert_eq!(bytes, &pieces[index as usize]);
    }
    println!("verify : every piece matches its true bytes");

    drop(swarm);
    let _ = tokio::join!(server_a, server_b);
}
