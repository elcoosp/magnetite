//! Benchmarks for the multi-peer swarm download driver: the per-step
//! orchestration overhead the swarm adds on top of N [`StreamSession`]s
//! sharing one [`Storage`] backend and one [`EndgameBoard`], measured
//! against the same 1_024-piece, 32 MiB download the `session_stream` bench
//! routes over a single connection — so the gap is the swarm's multi-peer
//! coordination cost.
//!
//! Gated behind the `stream` feature: the swarm composes `StreamSession`s,
//! which need `tokio`.

#![cfg(feature = "stream")]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use magnetite_core::downloader::{PieceField, PieceStrategy};
use magnetite_core::infohash::InfoHash;
use magnetite_core::peer_wire::{Handshake, Message};
use magnetite_core::storage::MemoryStorage;
use magnetite_core::swarm::{Swarm, SwarmConfig};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DOWNLOAD_PIECES: u32 = 1_024;
const DOWNLOAD_PIECE_LEN: u32 = 32_768;

/// `DOWNLOAD_PIECES` distinct 32 KiB pieces, the same layout the
/// `session_stream` bench routes — so the two throughput numbers are
/// directly comparable.
fn download_layout() -> (Vec<Vec<u8>>, Vec<u8>) {
    let pieces: Vec<Vec<u8>> = (0..DOWNLOAD_PIECES)
        .map(|index| {
            let byte = u8::try_from((index * 7) % 251).unwrap_or(0);
            vec![byte; DOWNLOAD_PIECE_LEN as usize]
        })
        .collect();
    let hashes = pieces
        .iter()
        .map(|piece| Sha1::digest(piece).to_vec())
        .collect::<Vec<_>>()
        .concat();
    (pieces, hashes)
}

/// A fake peer on a `tokio::io::duplex` pair that holds exactly the pieces
/// in `have`: handshakes, sends a bitfield advertising those pieces, then
/// answers every `Request` for a held piece with the true block.
async fn drive_peer(
    mut rx: tokio::io::DuplexStream,
    mut tx: tokio::io::DuplexStream,
    info_hash: InfoHash,
    payload: Vec<u8>,
    piece_length: u32,
    have: Vec<u32>,
) {
    // Discard the swarm's handshake.
    let mut their_hs = [0_u8; 68];
    rx.read_exact(&mut their_hs).await.unwrap();
    // Send ours.
    let hs = Handshake::new(info_hash, *b"-qB4550-magnetite-y!");
    tx.write_all(&hs.encode()).await.unwrap();
    // Send a bitfield advertising the held pieces.
    let mut wire = PieceField::new(DOWNLOAD_PIECES).unwrap();
    for index in &have {
        wire.set_have(*index).unwrap();
    }
    let mut frame = Vec::new();
    Message::Bitfield(std::borrow::Cow::Owned(wire.to_bitfield())).encode_into(&mut frame);
    tx.write_all(&frame).await.unwrap();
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
                block: std::borrow::Cow::Owned(payload[start..end].to_vec()),
            }
            .encode_into(&mut frame);
            tx.write_all(&frame).await.unwrap();
            continue;
        }
        let mut chunk = [0_u8; 4096];
        match rx.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => read_buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Routes a whole 1_024-piece, 32 MiB download through a two-peer swarm:
/// each peer holds half the torrent, the swarm pools them into one shared
/// `MemoryStorage`, and the per-step cost is the multi-peer coordination
/// the swarm adds on top of the `StreamSession` I/O edge.
fn bench_swarm_download(c: &mut Criterion) {
    let (pieces, hashes) = download_layout();
    let hashes: &'static [u8] = Box::leak(hashes.into_boxed_slice());
    let payload: Vec<u8> = pieces.iter().flatten().copied().collect();
    let info_hash = InfoHash::from_bytes([0xAB; 20]);
    let total = u64::from(DOWNLOAD_PIECES) * u64::from(DOWNLOAD_PIECE_LEN);
    let half = DOWNLOAD_PIECES / 2;
    let have_a: Vec<u32> = (0..half).collect();
    let have_b: Vec<u32> = (half..DOWNLOAD_PIECES).collect();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let mut group = c.benchmark_group("swarm");
    group.throughput(Throughput::Bytes(total));
    group.bench_function("swarm/route-download-2-peers-1024-pieces-32mib", |b| {
        b.iter_batched(
            || {
                // Wire peer A (first half).
                let (a_peer_tx, a_session_rx) = tokio::io::duplex(64 * 1024);
                let (a_session_tx, a_peer_rx) = tokio::io::duplex(64 * 1024);
                let driver_a = rt.spawn(drive_peer(
                    a_peer_rx,
                    a_peer_tx,
                    info_hash,
                    payload.clone(),
                    DOWNLOAD_PIECE_LEN,
                    have_a.clone(),
                ));
                // Wire peer B (second half).
                let (b_peer_tx, b_session_rx) = tokio::io::duplex(64 * 1024);
                let (b_session_tx, b_peer_rx) = tokio::io::duplex(64 * 1024);
                let driver_b = rt.spawn(drive_peer(
                    b_peer_rx,
                    b_peer_tx,
                    info_hash,
                    payload.clone(),
                    DOWNLOAD_PIECE_LEN,
                    have_b.clone(),
                ));
                let config = SwarmConfig::new(hashes, DOWNLOAD_PIECES, DOWNLOAD_PIECE_LEN, total)
                    .with_strategy(PieceStrategy::Sequential);
                let swarm = rt.block_on(async {
                    let mut swarm = Swarm::new(
                        config,
                        MemoryStorage::new(),
                        info_hash,
                        *b"-qB4550-magnetite-x!",
                    )
                    .unwrap();
                    swarm.add_peer(a_session_rx, a_session_tx).await.unwrap();
                    swarm.add_peer(b_session_rx, b_session_tx).await.unwrap();
                    swarm
                });
                (swarm, driver_a, driver_b)
            },
            |(mut swarm, driver_a, driver_b)| {
                rt.block_on(async {
                    while !swarm.is_complete() {
                        swarm.step().await.unwrap();
                    }
                });
                rt.block_on(driver_a).unwrap();
                rt.block_on(driver_b).unwrap();
                black_box(swarm.held_count());
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

criterion_group!(benches, bench_swarm_download);
criterion_main!(benches);
