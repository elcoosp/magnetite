//! Specs for the file-backed storage backend (the M3 remainder, part one).
//!
//! The first spec pins the plan's acceptance criterion verbatim:
//! `ARCHITECTURE.md` §9, the **M3** row:
//!
//! > **M3** | Storage abstraction (multi-file, sparse, resume) | `Storage`
//! > trait so embedding apps can back it with anything; verify pipeline
//! > streams pieces without re-reading.
//!
//! The M3 groundwork drop (`tests/storage_specs.rs`) landed the `Storage`
//! trait plus an in-memory backend, and left the real backends open: "the
//! pump holds no bytes; storage stays M3" named no file. This drop lands
//! the **multi-file** and **sparse** halves of the row — [`FileStorage`],
//! a backend that maps pieces onto a multi-file layout's byte stream,
//! fans a piece's bytes out across file boundaries, and pre-allocates
//! every file to its final length without writing zeros (the sparse
//! allocation the row names). The resume half is a separate drop.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use magnetite_core::error::Error;
use magnetite_core::metainfo::{TorrentFile, TorrentInfo};
use magnetite_core::storage::{FileStorage, Storage};
/// A four-file layout with a zero-length file, a nested path, and a
/// short final piece — every mapping edge in one fixture:
/// `a.txt` (4 B) + `empty.bin` (0 B) + `sub/b.bin` (9 B) + `c.txt` (3 B),
/// `piece_length = 6`, so the stream is 16 bytes over pieces 6/6/4 and
/// pieces 0 and 2 each straddle a file boundary.
fn multi_fixture() -> TorrentInfo {
    TorrentInfo::Multi {
        name: "bundle".to_string(),
        files: vec![
            TorrentFile {
                length: 4,
                path: vec!["a.txt".into()],
            },
            TorrentFile {
                length: 0,
                path: vec!["empty.bin".into()],
            },
            TorrentFile {
                length: 9,
                path: vec!["sub".into(), "b.bin".into()],
            },
            TorrentFile {
                length: 3,
                path: vec!["c.txt".into()],
            },
        ],
        piece_length: 6,
        pieces: Arc::from(vec![0_u8; 60]),
        private: false,
    }
}

/// A single-file layout: 20 bytes over `piece_length = 8`, pieces 8/8/4.
fn single_fixture() -> TorrentInfo {
    TorrentInfo::Single {
        name: "solo.bin".to_string(),
        length: 20,
        piece_length: 8,
        pieces: Arc::from(vec![0_u8; 60]),
        private: false,
    }
}

/// The payload every spec writes: stream offset `o` holds
/// `(3o + 11) % 251`, a stream-global pattern the mapping specs read back
/// independently of the backend's own bookkeeping.
fn stream_byte(offset: u64) -> u8 {
    u8::try_from((3 * offset + 11) % 251).unwrap_or(0)
}

fn stream_bytes(range: std::ops::Range<u64>) -> Vec<u8> {
    range.map(stream_byte).collect()
}

/// The piece bytes of the fixture layout, in piece order.
fn fixture_pieces(total: u64, piece_length: u64) -> Vec<Vec<u8>> {
    let mut pieces = Vec::new();
    let mut start = 0;
    while start < total {
        let end = (start + piece_length).min(total);
        pieces.push(stream_bytes(start..end));
        start = end;
    }
    pieces
}

/// Plan-fidelity pin: pieces fan out across a multi-file layout exactly
/// the way BEP 3 concatenates files into one byte stream — piece 0 straddles
/// `a.txt` and `sub/b.bin`, piece 2 straddles `sub/b.bin` and `c.txt`, the
/// zero-length file consumes no stream bytes, and every file on disk
/// matches an independently computed span of the payload.
#[test]
fn file_storage_maps_a_multi_file_layout_byte_exact() {
    let info = multi_fixture();
    let pieces = fixture_pieces(16, 6);
    let dir = tempfile::tempdir().expect("scratch dir");

    let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");
    for (index, piece) in pieces.iter().enumerate() {
        let index = u32::try_from(index).unwrap_or(0);
        storage
            .write_piece(index, piece)
            .expect("verified bytes are stored");
    }

    // The backend's answer to the swarm queries.
    assert_eq!(storage.held_count(), 3);
    assert!(storage.has_piece(0));
    assert!(storage.has_piece(2));
    assert!(!storage.has_piece(9), "out-of-range reads answer, no panic");

    // Each file's bytes on disk, read raw behind the backend's back, are
    // the payload span the BEP 3 concatenation assigns it.
    assert_eq!(
        fs::read(dir.path().join("bundle/a.txt")).expect("a.txt readable"),
        stream_bytes(0..4),
        "a.txt holds stream bytes 0..4"
    );
    assert_eq!(
        fs::read(dir.path().join("bundle/empty.bin")).expect("empty.bin readable"),
        Vec::<u8>::new(),
        "the zero-length file stays empty"
    );
    assert_eq!(
        fs::read(dir.path().join("bundle/sub/b.bin")).expect("b.bin readable"),
        stream_bytes(4..13),
        "b.bin holds stream bytes 4..13 across pieces 0, 1, and 2"
    );
    assert_eq!(
        fs::read(dir.path().join("bundle/c.txt")).expect("c.txt readable"),
        stream_bytes(13..16),
        "c.txt holds the tail of the short final piece"
    );

    // A block that straddles two files slices exactly the payload span
    // (a block never crosses a piece boundary — only file boundaries).
    let block = storage
        .read_block(1, 2, 4)
        .expect("in-range")
        .expect("piece 1 is held");
    assert_eq!(block, stream_bytes(8..12), "stream bytes 8..12");
}

/// The sparse half of the plan row: `create` pre-allocates every file to
/// its final length *before any piece is written*, so a reader that arrives
/// mid-download sees zeros for the gaps instead of a truncated file — the
/// allocation happens once, up front, without filling the files with zeros.
#[test]
fn create_prepallocates_every_file_to_its_final_length() {
    let info = multi_fixture();
    let pieces = fixture_pieces(16, 6);
    let dir = tempfile::tempdir().expect("scratch dir");

    let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");

    // Before any write: every file exists, already sized to its final
    // length, content all zeros.
    for (path, length) in [
        ("bundle/a.txt", 4),
        ("bundle/empty.bin", 0),
        ("bundle/sub/b.bin", 9),
        ("bundle/c.txt", 3),
    ] {
        let bytes = fs::read(dir.path().join(path)).expect("file exists after create");
        assert_eq!(
            u64::try_from(bytes.len()).unwrap_or(0),
            length,
            "{path} is pre-allocated to its final length"
        );
        assert!(
            bytes.iter().all(|byte| *byte == 0),
            "{path} starts zero-filled"
        );
    }

    // Writing only piece 1 leaves the other regions zero and untouched.
    storage.write_piece(1, &pieces[1]).expect("piece 1 stored");
    assert_eq!(
        fs::read(dir.path().join("bundle/a.txt")).expect("a.txt"),
        vec![0_u8; 4],
        "the un-written head of the stream stays zeros"
    );
    // b.bin holds stream bytes 4..13; piece 1 covered 6..12, so the file's
    // head (piece 0's span) and tail (piece 2's span) stay zeros.
    let expected = {
        let mut expected = vec![0_u8; 2];
        expected.extend(stream_bytes(6..12));
        expected.push(0);
        expected
    };
    assert_eq!(
        fs::read(dir.path().join("bundle/sub/b.bin")).expect("b.bin"),
        expected,
        "b.bin's piece-1 span is written, its piece-0 and piece-2 spans stay zeros"
    );
    assert_eq!(
        fs::read(dir.path().join("bundle/c.txt")).expect("c.txt"),
        vec![0_u8; 3],
        "the un-written tail of the stream stays zeros"
    );
}

/// A single-file torrent is the one-slot layout: `name` becomes the file
/// under the root, the short final piece maps exactly, and the swarm
/// queries behave like every other backend.
#[test]
fn single_file_layout_maps_one_slot() {
    let info = single_fixture();
    let pieces = fixture_pieces(20, 8);
    let dir = tempfile::tempdir().expect("scratch dir");

    let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");
    for (index, piece) in pieces.iter().enumerate() {
        let index = u32::try_from(index).unwrap_or(0);
        storage
            .write_piece(index, piece)
            .expect("verified bytes are stored");
    }

    assert_eq!(storage.held_count(), 3);
    assert_eq!(
        fs::read(dir.path().join("solo.bin")).expect("solo.bin readable"),
        stream_bytes(0..20),
        "the file holds the whole stream, short tail included"
    );
    let tail = storage
        .read_block(2, 0, 4)
        .expect("in-range")
        .expect("piece 2 is held");
    assert_eq!(tail, stream_bytes(16..20), "the short final piece");
}

/// Hostile or inconsistent layouts are typed errors, not panics and not
/// silent corruption: path traversal, separator smuggling, empty and
/// duplicate targets, a zero piece length, and a digest table that
/// disagrees with the layout all fail at `create`.
#[test]
fn hostile_layouts_are_typed_errors() {
    let dir = tempfile::tempdir().expect("scratch dir");
    expect_hostile_error(dir.path(), &|info: &mut TorrentInfo| {
        if let TorrentInfo::Multi { files, .. } = info {
            files[2].path = vec!["..".into(), "escape.bin".into()];
        }
    });
    expect_hostile_error(dir.path(), &|info: &mut TorrentInfo| {
        if let TorrentInfo::Multi { files, .. } = info {
            files[0].path = vec!["a/../z.txt".into()];
        }
    });
    expect_hostile_error(dir.path(), &|info: &mut TorrentInfo| {
        if let TorrentInfo::Multi { files, .. } = info {
            files[0].path = vec![];
        }
    });
    expect_hostile_error(dir.path(), &|info: &mut TorrentInfo| {
        if let TorrentInfo::Multi { files, .. } = info {
            files[0].path = vec!["sub/nested.txt".into()];
        }
    });
    expect_hostile_error(dir.path(), &|info: &mut TorrentInfo| {
        if let TorrentInfo::Multi { files, .. } = info {
            files[3].path = vec!["a.txt".into()];
        }
    });
    expect_hostile_error(dir.path(), &|info: &mut TorrentInfo| {
        if let TorrentInfo::Multi { piece_length, .. } = info {
            *piece_length = 0;
        }
    });
    expect_hostile_error(dir.path(), &|info: &mut TorrentInfo| {
        if let TorrentInfo::Multi { pieces, .. } = info {
            // Two digests where the layout promises three: a hostile table.
            let truncated = Arc::from(&pieces[..40]);
            *pieces = truncated;
        }
    });
    expect_hostile_error(dir.path(), &|info: &mut TorrentInfo| {
        if let TorrentInfo::Multi { files, .. } = info {
            files.clear();
        }
    });
}

/// Runs one mutated layout through `create` and pins the verdict: a typed
/// `Error::Download`, never a panic and never a written byte.
fn expect_hostile_error(root: &Path, mutate: &dyn Fn(&mut TorrentInfo)) {
    let mut info = multi_fixture();
    mutate(&mut info);
    let error = FileStorage::create(&root.join("case"), &info)
        .expect_err("a hostile layout is a typed error");
    assert!(
        matches!(error, Error::Download(_)),
        "expected Error::Download, got {error:?}"
    );
}

/// The adversarial-input contract every backend shares: duplicate writes,
/// out-of-range indexes, wrong-length pieces, and slices past the piece
/// end are typed `Error::Download` values; a missing piece reads `Ok(None)`.
#[test]
fn out_of_range_and_wrong_length_writes_are_typed_errors() {
    let info = multi_fixture();
    let pieces = fixture_pieces(16, 6);
    let dir = tempfile::tempdir().expect("scratch dir");

    let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");
    storage
        .write_piece(0, &pieces[0])
        .expect("first write lands");

    // A duplicate write is an assembly bug, not normal flow.
    let err = storage
        .write_piece(0, &pieces[0])
        .expect_err("duplicate write");
    assert!(err.to_string().contains("already held"), "got {err}");

    // Wrong-length pieces would corrupt the file mapping: both a short and
    // a long piece are rejected before any byte hits the disk.
    let err = storage
        .write_piece(1, &pieces[1][1..])
        .expect_err("short piece");
    assert!(err.to_string().contains("the layout expects"), "got {err}");
    let err = storage.write_piece(2, &[0_u8; 7]).expect_err("long piece");
    assert!(err.to_string().contains("the layout expects"), "got {err}");

    // Out-of-range indexes are data, and nothing panics.
    let err = storage
        .write_piece(3, &pieces[0])
        .expect_err("out of range");
    assert!(matches!(err, Error::Download(_)), "got {err}");

    // Slices past a piece's end are layout violations; the short final
    // piece's end is its own, not the full piece length. Piece 2 is stored
    // first so the bounds check is reached on a held piece.
    storage
        .write_piece(2, &pieces[2])
        .expect("the short final piece stored");
    let err = storage.read_block(0, 5, 2).expect_err("past piece 0's end");
    assert!(err.to_string().contains("runs past"), "got {err}");
    let err = storage
        .read_block(2, 4, 1)
        .expect_err("past the short final piece's end");
    assert!(err.to_string().contains("runs past"), "got {err}");
    assert!(storage.read_block(1, 0, 6).expect("missing").is_none());
}

/// Wire-up pin: the file backend drops into the stream session's upload
/// and download edges exactly where the in-memory backend proved the seam —
/// pieces served out of `read_block`, verified pieces stored through
/// `write_piece`, nothing else in the stack changed.
#[cfg(feature = "stream")]
#[tokio::test]
async fn file_storage_drops_into_the_stream_session() {
    use magnetite_core::downloader::PieceStrategy;
    use magnetite_core::infohash::InfoHash;
    use magnetite_core::peer_wire::Message;
    use magnetite_core::session::SessionEvent;
    use magnetite_core::session_stream::{StepEvent, StreamConfig, StreamSession};

    const PIECES: u32 = 2;
    const PIECE_LEN: u32 = 16_384;
    let piece0 = stream_bytes(0..u64::from(PIECE_LEN));
    let piece1 = stream_bytes(u64::from(PIECE_LEN)..u64::from(2 * PIECE_LEN));
    let hashes: &'static [u8] =
        Box::leak(piece_hashes(&[piece0.clone(), piece1.clone()]).into_boxed_slice());
    let info_hash = InfoHash::from_bytes([0xAB; 20]);

    let dir = tempfile::tempdir().expect("scratch dir");
    let info = TorrentInfo::Single {
        name: "wire.bin".to_string(),
        length: u64::from(PIECES * PIECE_LEN),
        piece_length: u64::from(PIECE_LEN),
        pieces: Arc::from(hashes.to_vec()),
        private: false,
    };
    let mut storage = FileStorage::create(dir.path(), &info).expect("layout created");

    let mut expected_wire = Vec::new();
    Message::Piece {
        index: 0,
        begin: 0,
        block: std::borrow::Cow::Owned(piece0.clone()),
    }
    .encode_into(&mut expected_wire);

    let (peer_tx, session_rx) = tokio::io::duplex(8 * 1024);
    let (session_tx, peer_rx) = tokio::io::duplex(8 * 1024);
    let peer = spawn_seeder_peer(peer_tx, peer_rx, info_hash, piece0, PIECES, PIECE_LEN);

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

    // Step 1 routes the bitfield and drains the first request; step 2
    // delivers the block, verifies piece 0, and hands the bytes back as a
    // `PieceVerified` event the caller persists (the pump holds no bytes);
    // step 3 reads the peer's inbound request and serves it from storage.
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
                .expect("verified bytes land in the file backend");
        }
    }
    assert!(session.pump().verified_count() >= 1, "piece 0 verified");

    let step = session
        .step_with_storage(&mut storage)
        .await
        .expect("the step serves from storage");
    match step {
        StepEvent::UploadJudged { index, served } => {
            assert_eq!(index, 0, "the event names the served piece");
            assert!(served, "verified piece 0 is served from the file backend");
        }
        other => panic!("expected an UploadJudged event, got {other:?}"),
    }

    let served_wire = peer.await.unwrap();
    assert_eq!(
        served_wire, expected_wire,
        "the served block matches what the file backend holds"
    );

    // The bytes landed on disk through the trait, not a side channel: the
    // file's first piece holds the payload, its pre-allocated tail stays
    // zeros (piece 1 never arrived).
    let on_disk = fs::read(dir.path().join("wire.bin")).expect("wire.bin readable");
    assert_eq!(
        on_disk[..PIECE_LEN as usize],
        stream_bytes(0..u64::from(PIECE_LEN))[..],
        "piece 0's bytes are in the file"
    );
    assert!(
        on_disk[PIECE_LEN as usize..].iter().all(|byte| *byte == 0),
        "the un-arrived piece's region stays zeros"
    );
    assert!(!session.is_complete(), "piece 1 never arrived");
}

/// Independent SHA-1 over the fixture pieces (the same helper shape the
/// memory-storage specs use).
#[cfg(feature = "stream")]
fn piece_hashes(pieces: &[Vec<u8>]) -> Vec<u8> {
    use sha1::{Digest, Sha1};
    let mut hashes = Vec::new();
    for piece in pieces {
        let digest: [u8; 20] = Sha1::digest(piece).into();
        hashes.extend_from_slice(&digest);
    }
    hashes
}

/// The scripted seeder peer, mirroring the memory-storage spec's harness:
/// handshake, claim piece 0, answer the session's request with the true
/// bytes, then ask for the block back and return the served wire form.
#[cfg(feature = "stream")]
fn spawn_seeder_peer(
    mut peer_tx: tokio::io::DuplexStream,
    mut peer_rx: tokio::io::DuplexStream,
    info_hash: magnetite_core::infohash::InfoHash,
    piece0: Vec<u8>,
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
        wire.set_have(0).unwrap();
        let mut frame = Vec::new();
        Message::Bitfield(std::borrow::Cow::Owned(wire.to_bitfield())).encode_into(&mut frame);
        peer_tx.write_all(&frame).await.unwrap();

        let mut req = [0_u8; 17];
        peer_rx.read_exact(&mut req).await.unwrap();
        let mut reply = Vec::new();
        Message::Piece {
            index: 0,
            begin: 0,
            block: std::borrow::Cow::Owned(piece0),
        }
        .encode_into(&mut reply);
        peer_tx.write_all(&reply).await.unwrap();

        let mut ask = Vec::new();
        Message::Request {
            index: 0,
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
