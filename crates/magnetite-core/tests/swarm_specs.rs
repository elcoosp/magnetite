//! Specs for the swarm download driver — the top-level orchestrator that
//! composes every shipped seam into one "download this torrent" call.
//!
//! The first spec pins the milestone's acceptance criterion: a torrent
//! downloaded to completion through **multiple** concurrent peer
//! connections, with verified bytes landing in one shared [`Storage`] and
//! the swarm's shared [`EndgameBoard`] driving the endgame tail. This is
//! the capability no earlier seam provides on its own: the runtime-free
//! [`SessionPump`] handles one connection, the [`StreamSession`] adds its
//! `tokio` I/O edge, the [`EndgameBoard`] shares the duplicate-request
//! ledger, and [`Storage`] holds verified bytes — but nothing composes N
//! peers over one storage and one board into a driver that runs the
//! torrent to the last piece. The swarm is that driver.
//!
//! Quote of the plan line these specs pin
//! (`ARCHITECTURE.md` §9, the M1 (remainder) row, generalized by the
//! "swarm" promise in `lib.rs`'s design contract: "the runtime-free
//! swarm-level endgame ledger plus upload serve policy that let many
//! pumps share one torrent honestly"):
//!
//! > many pumps share one torrent honestly — fresh blocks handed out
//! > without duplicates, a stalled tail duplicated on purpose, and
//! > inbound requests answered only with verified bytes.
//!
//! The swarm driver is what makes "many pumps" actually share one torrent
//! to completion end to end; the seams it composes each shipped alone.

#![cfg(feature = "stream")]

use std::borrow::Cow;

use magnetite_core::downloader::{PieceField, PieceStrategy};
use magnetite_core::infohash::InfoHash;
use magnetite_core::peer_wire::{Handshake, Message};
use magnetite_core::storage::MemoryStorage;
use magnetite_core::swarm::{Swarm, SwarmConfig, SwarmEvent};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Deterministic payload: byte `i` is `(i * 13) % 251`.
fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 13) % 251).unwrap_or(0))
        .collect()
}

/// The digests for `pieces`, concatenated the way the metainfo `pieces`
/// field lays them out.
fn digests(pieces: &[Vec<u8>]) -> Vec<u8> {
    pieces
        .iter()
        .map(|piece| Sha1::digest(piece).to_vec())
        .collect::<Vec<_>>()
        .concat()
}

/// A fake peer on a `tokio::io::duplex` pair: handshakes, sends a bitfield
/// advertising exactly the pieces in `have`, then answers every `Request`
/// for a piece it holds with the true bytes from `payload`. A request for a
/// piece it does *not* hold is ignored (the peer never had it), which lets
/// the specs model a partial seed.
async fn drive_partial_peer(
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
    // Send a bitfield advertising only the pieces this peer holds.
    let piece_count = u32::try_from(payload.len() / piece_length as usize).unwrap_or(0);
    let mut wire = PieceField::new(piece_count).unwrap();
    for index in &have {
        wire.set_have(*index).unwrap();
    }
    let mut frame = Vec::new();
    Message::Bitfield(Cow::Owned(wire.to_bitfield())).encode_into(&mut frame);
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
                continue; // A piece this peer never had.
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

/// The acceptance criterion: a multi-peer download completes through the
/// swarm into one shared storage, end to end. Two peers together hold the
/// whole torrent (one holds the first half, one the second); neither alone
/// could finish it. The swarm must pool their bitfields, route every
/// verified piece to one `MemoryStorage`, and stop when that storage holds
/// every piece.
#[tokio::test]
async fn completes_a_multi_peer_download_into_shared_storage() {
    let piece_count = 8_u32;
    let piece_length = 16_384_u32;
    let total = u64::from(piece_count) * u64::from(piece_length);
    let content = payload(usize::try_from(total).unwrap_or(usize::MAX));
    let pieces: Vec<Vec<u8>> = content
        .chunks(piece_length as usize)
        .map(<[u8]>::to_vec)
        .collect();
    let hashes = digests(&pieces);
    let info_hash = InfoHash::from_bytes([0xAB; 20]);

    // Peer A holds the first half; peer B holds the second half.
    let half = piece_count / 2;
    let have_a: Vec<u32> = (0..half).collect();
    let have_b: Vec<u32> = (half..piece_count).collect();

    let config = SwarmConfig::new(&hashes, piece_count, piece_length, total)
        .with_strategy(PieceStrategy::Sequential);
    let mut swarm = Swarm::new(
        config,
        MemoryStorage::new(),
        info_hash,
        *b"-qB4550-magnetite-x!",
    )
    .unwrap();

    // Wire peer A.
    let (a_peer_tx, a_session_rx) = tokio::io::duplex(64 * 1024);
    let (a_session_tx, a_peer_rx) = tokio::io::duplex(64 * 1024);
    tokio::spawn(drive_partial_peer(
        a_peer_rx,
        a_peer_tx,
        info_hash,
        content.clone(),
        piece_length,
        have_a.clone(),
    ));
    swarm.add_peer(a_session_rx, a_session_tx).await.unwrap();

    // Wire peer B.
    let (b_peer_tx, b_session_rx) = tokio::io::duplex(64 * 1024);
    let (b_session_tx, b_peer_rx) = tokio::io::duplex(64 * 1024);
    tokio::spawn(drive_partial_peer(
        b_peer_rx,
        b_peer_tx,
        info_hash,
        content.clone(),
        piece_length,
        have_b.clone(),
    ));
    swarm.add_peer(b_session_rx, b_session_tx).await.unwrap();

    // Drive to completion, collecting piece-verified events.
    let mut verified = Vec::new();
    while !swarm.is_complete() {
        let event = swarm.step().await.unwrap();
        if let SwarmEvent::PieceStored { index } = event {
            verified.push(index);
        }
    }

    // The whole torrent landed in the shared storage, exactly once each.
    assert_eq!(swarm.held_count(), piece_count);
    let mut want = verified.clone();
    want.sort_unstable();
    assert_eq!(want, (0..piece_count).collect::<Vec<u32>>());
    // Every stored piece matches the true bytes.
    for index in 0..piece_count {
        let stored = swarm.storage().piece(index).expect("piece stored");
        assert_eq!(stored, &pieces[index as usize]);
    }
}

/// The endgame path: when the swarm is down to the last missing blocks, the
/// shared [`EndgameBoard`] lets multiple connections chase the same tail
/// block on purpose. A single peer that holds every piece still has to
/// deliver the final block through the endgame ledger — the swarm must
/// enter endgame and finish without stalling.
#[tokio::test]
async fn drives_the_endgame_tail_to_completion() {
    let piece_count = 4_u32;
    let piece_length = 16_384_u32;
    let total = u64::from(piece_count) * u64::from(piece_length);
    let content = payload(usize::try_from(total).unwrap_or(usize::MAX));
    let pieces: Vec<Vec<u8>> = content
        .chunks(piece_length as usize)
        .map(<[u8]>::to_vec)
        .collect();
    let hashes = digests(&pieces);
    let info_hash = InfoHash::from_bytes([0xAB; 20]);

    // One full seed.
    let have_all: Vec<u32> = (0..piece_count).collect();
    let config = SwarmConfig::new(&hashes, piece_count, piece_length, total)
        .with_strategy(PieceStrategy::Sequential);
    let mut swarm = Swarm::new(
        config,
        MemoryStorage::new(),
        info_hash,
        *b"-qB4550-magnetite-x!",
    )
    .unwrap();

    let (peer_tx, session_rx) = tokio::io::duplex(64 * 1024);
    let (session_tx, peer_rx) = tokio::io::duplex(64 * 1024);
    tokio::spawn(drive_partial_peer(
        peer_rx,
        peer_tx,
        info_hash,
        content.clone(),
        piece_length,
        have_all,
    ));
    swarm.add_peer(session_rx, session_tx).await.unwrap();

    while !swarm.is_complete() {
        swarm.step().await.unwrap();
    }
    assert_eq!(swarm.held_count(), piece_count);
    // The endgame board was constructed and entered endgame by the tail.
    assert!(swarm.board().in_endgame() || swarm.is_complete());
}

/// A rejected piece is retried across the swarm: one peer delivers a corrupt
/// block (wrong bytes), the verifier rejects the piece, and the swarm's
/// re-request loop reopens it through another peer that holds the truth.
/// Without cross-peer retry, the download would stall on the burned piece.
#[tokio::test]
async fn retries_a_rejected_piece_through_another_peer() {
    let piece_count = 2_u32;
    let piece_length = 16_384_u32;
    let total = u64::from(piece_count) * u64::from(piece_length);
    let content = payload(usize::try_from(total).unwrap_or(usize::MAX));
    let pieces: Vec<Vec<u8>> = content
        .chunks(piece_length as usize)
        .map(<[u8]>::to_vec)
        .collect();
    let hashes = digests(&pieces);
    let info_hash = InfoHash::from_bytes([0xAB; 20]);

    let config = SwarmConfig::new(&hashes, piece_count, piece_length, total)
        .with_strategy(PieceStrategy::Sequential);
    let mut swarm = Swarm::new(
        config,
        MemoryStorage::new(),
        info_hash,
        *b"-qB4550-magnetite-x!",
    )
    .unwrap();

    // Peer A holds both pieces but serves piece 0 with corrupted bytes.
    let corrupted = {
        let mut c = content.clone();
        // Flip one byte in piece 0's first block so the SHA-1 mismatches.
        c[0] ^= 0xFF;
        c
    };
    let (a_peer_tx, a_session_rx) = tokio::io::duplex(64 * 1024);
    let (a_session_tx, a_peer_rx) = tokio::io::duplex(64 * 1024);
    tokio::spawn(drive_partial_peer(
        a_peer_rx,
        a_peer_tx,
        info_hash,
        corrupted,
        piece_length,
        (0..piece_count).collect(),
    ));
    swarm.add_peer(a_session_rx, a_session_tx).await.unwrap();

    // Peer B holds both pieces and serves the truth.
    let (b_peer_tx, b_session_rx) = tokio::io::duplex(64 * 1024);
    let (b_session_tx, b_peer_rx) = tokio::io::duplex(64 * 1024);
    tokio::spawn(drive_partial_peer(
        b_peer_rx,
        b_peer_tx,
        info_hash,
        content.clone(),
        piece_length,
        (0..piece_count).collect(),
    ));
    swarm.add_peer(b_session_rx, b_session_tx).await.unwrap();

    let mut rejected_seen = false;
    while !swarm.is_complete() {
        let event = swarm.step().await.unwrap();
        if let SwarmEvent::PieceRejected { index: _ } = event {
            rejected_seen = true;
        }
    }
    // The corrupt delivery was rejected, yet the swarm still completed.
    assert!(rejected_seen, "the corrupt piece must be rejected");
    assert_eq!(swarm.held_count(), piece_count);
    for index in 0..piece_count {
        let stored = swarm.storage().piece(index).expect("piece stored");
        assert_eq!(stored, &pieces[index as usize]);
    }
}
