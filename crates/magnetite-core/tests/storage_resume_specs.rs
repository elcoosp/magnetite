//! Specs for the storage resume scan (the M3 remainder, part two).
//!
//! The first spec pins the plan's acceptance criterion verbatim:
//! `ARCHITECTURE.md` §9, the **M3** row:
//!
//! > **M3** | Storage abstraction (multi-file, sparse, resume) | `Storage`
//! > trait so embedding apps can back it with anything; verify pipeline
//! > streams pieces without re-reading.
//!
//! The multi-file and sparse halves shipped in
//! `tests/storage_file_specs.rs`; this drop closes the row's **resume**
//! half: a long-lived client re-opens an interrupted download with
//! [`FileStorage::open`] (which never truncates) and re-derives the held
//! state from the disk with [`FileStorage::scan_verified`] — a single
//! sequential pass over the layout's byte stream that verifies each
//! piece's SHA-1 against the metainfo digests, streaming pieces through
//! one reused buffer without re-reading anything. The disk is the only
//! truth: no journal to drift, no piece trusted before its digest matches.

use std::fs;
use std::sync::Arc;

use magnetite_core::error::Error;
use magnetite_core::metainfo::{TorrentFile, TorrentInfo};
use magnetite_core::storage::{FileStorage, Storage};
use sha1::{Digest, Sha1};

/// The three-piece, 18-byte single-file layout the resume specs share:
/// `piece_length = 6`, pieces 6/6/6, one file, `solo.bin`.
fn layout() -> TorrentInfo {
    TorrentInfo::Single {
        name: "solo.bin".to_string(),
        length: 18,
        piece_length: 6,
        pieces: Arc::from(vec![0_u8; 60]),
        private: false,
    }
}

/// A multi-file variant (two files, the second one nested) the scan must
/// stream across file boundaries exactly like the write path fans out.
fn multi_layout() -> TorrentInfo {
    TorrentInfo::Multi {
        name: "bundle".to_string(),
        files: vec![
            TorrentFile {
                length: 7,
                path: vec!["a.bin".into()],
            },
            TorrentFile {
                length: 11,
                path: vec!["sub".into(), "b.bin".into()],
            },
        ],
        piece_length: 6,
        pieces: Arc::from(vec![0_u8; 60]),
        private: false,
    }
}

/// Deterministic payload: stream offset `o` holds `(3o + 11) % 251`, the
/// pattern the file-storage specs pin.
fn stream_bytes(start: u64, length: u64) -> Vec<u8> {
    (start..start + length)
        .map(|offset| u8::try_from((3 * offset + 11) % 251).unwrap_or(0))
        .collect()
}

/// SHA-1 over each piece of the layout, the way the metainfo carries them.
fn digest_table(pieces: &[Vec<u8>]) -> Vec<u8> {
    let mut hashes = Vec::new();
    for piece in pieces {
        let digest: [u8; 20] = Sha1::digest(piece).into();
        hashes.extend_from_slice(&digest);
    }
    hashes
}

/// Plan-fidelity pin: after a session dies, `open` re-opens the layout
/// without truncating anything, and one `scan_verified` pass rebuilds the
/// held state from the disk — every piece whose bytes hash to the
/// metainfo digest is held again, every partially-written or zero-filled
/// piece stays missing and retryable, and the scan's verdicts feed the
/// usual trait contract (held pieces refuse rewrites, missing ones accept
/// them).
#[test]
fn scan_verified_rebuilds_held_state_from_disk() {
    let info = layout();
    let pieces = vec![stream_bytes(0, 6), stream_bytes(6, 6), stream_bytes(12, 6)];
    let digests = digest_table(&pieces);
    let dir = tempfile::tempdir().expect("scratch dir");

    // Session one: pieces 0 and 2 arrive, piece 1 never does.
    {
        let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");
        storage.write_piece(0, &pieces[0]).expect("piece 0 stored");
        storage.write_piece(2, &pieces[2]).expect("piece 2 stored");
        assert_eq!(storage.held_count(), 2);
        // Dropping releases the handles: the "process died" moment.
    }

    // Session two: re-open (nothing truncated) and scan. The disk is the
    // only truth, and the scan's single pass finds exactly the pieces
    // whose bytes still hash to their digest.
    let mut storage = FileStorage::open(dir.path(), &info).expect("re-opened");
    assert_eq!(
        storage.held_count(),
        0,
        "no piece is trusted before it is scanned"
    );
    let found = storage
        .scan_verified(&digests)
        .expect("the scan streams the layout");
    assert_eq!(found, 2, "pieces 0 and 2 survived on disk");
    assert!(storage.has_piece(0));
    assert!(!storage.has_piece(1), "the zero-filled gap stays missing");
    assert!(storage.has_piece(2));
    assert_eq!(storage.held_count(), 2);

    // The usual trait contract holds over the resumed state: a held piece
    // refuses a rewrite, the missing one accepts it.
    let err = storage
        .write_piece(0, &pieces[0])
        .expect_err("a resumed piece is already held");
    assert!(err.to_string().contains("already held"), "got {err}");
    storage
        .write_piece(1, &pieces[1])
        .expect("the gap accepts its piece");
    assert_eq!(storage.held_count(), 3);

    // A second scan changes nothing: held pieces are not re-read, so an
    // idempotent scan costs a pass over the gaps only.
    let found = storage
        .scan_verified(&digests)
        .expect("the second scan is a no-op");
    assert_eq!(found, 0, "nothing new on disk");
    assert_eq!(storage.held_count(), 3);
}

/// The scan streams across a multi-file layout the same way the write path
/// fans out: piece 1 spans `a.bin`'s tail and `sub/b.bin`'s head, and a
/// single pass verifies pieces on both sides of the boundary.
#[test]
fn scan_verified_streams_across_a_multi_file_layout() {
    let info = multi_layout();
    let pieces = vec![stream_bytes(0, 6), stream_bytes(6, 6), stream_bytes(12, 6)];
    let digests = digest_table(&pieces);
    let dir = tempfile::tempdir().expect("scratch dir");

    {
        let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");
        storage.write_piece(0, &pieces[0]).expect("piece 0 stored");
        storage.write_piece(1, &pieces[1]).expect("piece 1 stored");
    }

    let mut storage = FileStorage::open(dir.path(), &info).expect("re-opened");
    let found = storage
        .scan_verified(&digests)
        .expect("the scan streams across file boundaries");
    assert_eq!(found, 2, "the boundary-spanning piece 1 is found too");
    assert!(storage.has_piece(1));
    assert!(!storage.has_piece(2));

    // The file bytes behind the scan are the payload spans: b.bin's head
    // holds piece 1's tail (stream 7..12), the rest stays zero-filled
    // (piece 2 never arrived in session one).
    let b_bin = fs::read(dir.path().join("bundle/sub/b.bin")).expect("b.bin readable");
    assert_eq!(
        b_bin[..5],
        stream_bytes(7, 5)[..],
        "b.bin's head holds stream bytes 7..12"
    );
    assert!(
        b_bin[5..].iter().all(|byte| *byte == 0),
        "b.bin's un-arrived tail stays zeros"
    );
}

/// A digest table that disagrees with the layout is a typed error before
/// any piece is judged — the same cross-check `PieceVerifier::new`
/// enforces at the verification edge.
#[test]
fn scan_verified_rejects_a_digest_table_that_disagrees() {
    let info = layout();
    let dir = tempfile::tempdir().expect("scratch dir");
    let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");

    let err = storage
        .scan_verified(&[0_u8; 40])
        .expect_err("two digests cannot judge three pieces");
    assert!(matches!(err, Error::Download(_)), "got {err}");
}

/// Hostile disk states are data, not crashes: a file an outside hand
/// truncated mid-piece reads as an incomplete piece (the scan skips it),
/// and a byte flipped under a held piece makes the piece's digest
/// mismatch — it stays missing and retryable instead of surfacing garbage.
#[test]
fn truncated_and_corrupted_pieces_stay_missing() {
    let info = layout();
    let pieces = vec![stream_bytes(0, 6), stream_bytes(6, 6), stream_bytes(12, 6)];
    let digests = digest_table(&pieces);
    let dir = tempfile::tempdir().expect("scratch dir");

    {
        let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");
        storage.write_piece(0, &pieces[0]).expect("piece 0 stored");
        storage.write_piece(1, &pieces[1]).expect("piece 1 stored");
    }

    // An outside hand truncates the file mid-piece-1.
    let path = dir.path().join("solo.bin");
    let mut truncated = fs::read(&path).expect("file readable");
    truncated.truncate(8);
    fs::write(&path, &truncated).expect("file truncated");

    let mut storage = FileStorage::open(dir.path(), &info).expect("re-opened");
    let found = storage
        .scan_verified(&digests)
        .expect("a truncated piece is data, not an error");
    assert_eq!(found, 1, "only piece 0 survived the truncation");
    assert!(storage.has_piece(0));
    assert!(!storage.has_piece(1), "the truncated piece stays missing");
    assert!(!storage.has_piece(2));

    // Flip a byte inside piece 0's region: the digest now disagrees, and
    // the piece is refused instead of trusted.
    let mut corrupted = fs::read(&path).expect("file readable");
    corrupted[2] ^= 0xFF;
    fs::write(&path, &corrupted).expect("byte flipped");
    let mut fresh = FileStorage::open(dir.path(), &info).expect("re-opened again");
    let found = fresh
        .scan_verified(&digests)
        .expect("a corrupted piece is data, not an error");
    assert_eq!(found, 0, "no piece matches its digest any more");
    assert_eq!(fresh.held_count(), 0);
}

/// Wire-level pin: a resumed download completes over the socket. The
/// storage re-opens holding piece 0 (found by the scan), the peer offers
/// only piece 1, the session downloads and verifies it through the pump,
/// the caller lands the bytes in the file backend, and the served block
/// comes back out of the files. Piece 0 itself is never delivered in this
/// session — it serves straight from the resumed files through the trait's
/// `read_block`, which is the storage row's resume query; seeding a fresh
/// pump's verified state from a resumed backend stays session-layer work
/// the M3 row does not name.
#[cfg(feature = "stream")]
#[tokio::test]
async fn resumed_download_completes_over_the_wire() {
    use magnetite_core::downloader::PieceStrategy;
    use magnetite_core::infohash::InfoHash;
    use magnetite_core::peer_wire::Message;
    use magnetite_core::session::SessionEvent;
    use magnetite_core::session_stream::{StepEvent, StreamConfig, StreamSession};

    const PIECES: u32 = 2;
    const PIECE_LEN: u32 = 16_384;
    let piece0 = stream_bytes(0, u64::from(PIECE_LEN));
    let piece1 = stream_bytes(u64::from(PIECE_LEN), u64::from(PIECE_LEN));
    let digests = digest_table(&[piece0.clone(), piece1.clone()]);
    let hashes: &'static [u8] = Box::leak(digests.clone().into_boxed_slice());
    let info_hash = InfoHash::from_bytes([0xAB; 20]);

    let dir = tempfile::tempdir().expect("scratch dir");
    let info = TorrentInfo::Single {
        name: "wire.bin".to_string(),
        length: u64::from(PIECES * PIECE_LEN),
        piece_length: u64::from(PIECE_LEN),
        pieces: Arc::from(digests.clone()),
        private: false,
    };

    // Session one dies after piece 0 lands.
    {
        let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");
        storage.write_piece(0, &piece0).expect("piece 0 stored");
    }

    // Session two: re-open, scan, and resume over the wire.
    let mut storage = FileStorage::open(dir.path(), &info).expect("re-opened");
    let found = storage
        .scan_verified(&digests)
        .expect("the scan finds piece 0");
    assert_eq!(found, 1, "the interrupted download's piece survives");
    assert!(!storage.has_piece(1));

    let mut expected_wire = Vec::new();
    Message::Piece {
        index: 1,
        begin: 0,
        block: std::borrow::Cow::Owned(piece1.clone()),
    }
    .encode_into(&mut expected_wire);

    let (peer_tx, session_rx) = tokio::io::duplex(8 * 1024);
    let (session_tx, peer_rx) = tokio::io::duplex(8 * 1024);
    let peer = spawn_seeder_peer(peer_tx, peer_rx, info_hash, piece1, PIECES, PIECE_LEN);

    let config = StreamConfig::new(hashes, PIECES, PIECE_LEN, u64::from(PIECES * PIECE_LEN))
        .with_strategy(PieceStrategy::Sequential);
    let mut session = StreamSession::handshake(
        session_rx,
        session_tx,
        info_hash,
        *b"-qB4550-magnetite-x!",
        &config,
    )
    .await
    .expect("handshake completes");

    // Step 1 routes the bitfield and plans the only request the peer can
    // serve; step 2 delivers piece 1, verifies it, and hands the bytes to
    // the caller — who lands them in the resumed file backend.
    for _ in 0..2 {
        if let StepEvent::Routed {
            event: SessionEvent::PieceVerified { index, bytes },
            ..
        } = session
            .step_with_storage(&mut storage)
            .await
            .expect("the step pumps the routed frame")
        {
            storage
                .write_piece(index, &bytes)
                .expect("the resumed download's piece lands in the files");
        }
    }
    assert_eq!(
        session.pump().verified_count(),
        1,
        "piece 1 verified through the wire"
    );
    assert!(
        storage.has_piece(0) && storage.has_piece(1),
        "both pieces held"
    );

    // The upload policy serves the freshly-verified piece out of the
    // files, re-encoding exactly the bytes storage holds.
    let served = session
        .serve_with_storage(1, 0, PIECE_LEN, &mut storage)
        .await
        .expect("a serve from the resumed backend is data, not an error");
    assert!(served, "piece 1 serves from disk");

    // The peer received piece 1's exact wire bytes; the files hold the
    // full torrent; the final re-open scan finds nothing new.
    let served_wire = peer.await.unwrap();
    assert_eq!(served_wire, expected_wire, "piece 1's bytes match");

    // The resume proof at the storage layer: piece 0 was never delivered
    // in this session, yet it reads straight out of the resumed files.
    let resumed = storage
        .read_block(0, 0, PIECE_LEN)
        .expect("in-range")
        .expect("piece 0 survived the interruption");
    assert_eq!(resumed, piece0, "the resumed piece serves from disk");

    let mut reopened = FileStorage::open(dir.path(), &info).expect("re-opened");
    let found = reopened
        .scan_verified(&digests)
        .expect("the final scan confirms the download");
    assert_eq!(found, 2, "both pieces were already on disk");
    assert_eq!(reopened.held_count(), PIECES);
}

/// The scripted seeder peer for the resume flow: handshake, claim only
/// piece 1, answer the session's one request with the true bytes, then ask
/// for that block back and return the served wire form.
#[cfg(feature = "stream")]
fn spawn_seeder_peer(
    mut peer_tx: tokio::io::DuplexStream,
    mut peer_rx: tokio::io::DuplexStream,
    info_hash: magnetite_core::infohash::InfoHash,
    piece1: Vec<u8>,
    piece_count: u32,
    piece_len: u32,
) -> tokio::task::JoinHandle<Vec<u8>> {
    use magnetite_core::downloader::PieceField;
    use magnetite_core::peer_wire::{Handshake, Message};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::spawn(async move {
        let mut hs = [0_u8; 68];
        peer_rx.read_exact(&mut hs).await.unwrap();
        let ours = Handshake::new(info_hash, *b"-qB4550-magnetite-y!");
        peer_tx.write_all(&ours.encode()).await.unwrap();
        let mut wire = PieceField::new(piece_count).unwrap();
        wire.set_have(1).unwrap();
        let mut frame = Vec::new();
        Message::Bitfield(std::borrow::Cow::Owned(wire.to_bitfield())).encode_into(&mut frame);
        peer_tx.write_all(&frame).await.unwrap();

        let mut req = [0_u8; 17];
        peer_rx.read_exact(&mut req).await.unwrap();
        let mut reply = Vec::new();
        Message::Piece {
            index: 1,
            begin: 0,
            block: std::borrow::Cow::Owned(piece1),
        }
        .encode_into(&mut reply);
        peer_tx.write_all(&reply).await.unwrap();

        let mut ask = Vec::new();
        Message::Request {
            index: 1,
            begin: 0,
            length: piece_len,
        }
        .encode_into(&mut ask);
        peer_tx.write_all(&ask).await.unwrap();

        let mut served = vec![0_u8; 4 + 1 + 8 + piece_len as usize];
        peer_rx.read_exact(&mut served).await.unwrap();
        served
    })
}
