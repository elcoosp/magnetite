//! Consumer demo: the file-backed storage backend over a multi-file
//! layout, runtime-free.
//!
//! Run it with `cargo run -p magnetite-core --example file_storage`. A
//! three-piece torrent over a four-file layout (one of the files empty) is
//! created under a scratch directory, every verified piece lands through
//! the [`Storage`] trait and fans out across the files it straddles, the
//! pre-allocated files are read back raw behind the backend's back to show
//! the mapping, and the upload policy's block is sliced back out of the
//! real files — the multi-file and sparse halves of the M3 row
//! (`ARCHITECTURE.md` §9) end to end, no socket needed.

use std::fs;
use std::sync::Arc;

use magnetite_core::error::Result;
use magnetite_core::metainfo::{TorrentFile, TorrentInfo};
use magnetite_core::storage::{FileStorage, Storage};

/// Deterministic payload: stream offset `o` holds `(3o + 11) % 251` — the
/// stream-global pattern the file-storage specs verify against.
fn stream_bytes(start: u64, length: u64) -> Vec<u8> {
    (start..start + length)
        .map(|offset| u8::try_from((3 * offset + 11) % 251).unwrap_or(0))
        .collect()
}

fn main() -> Result<()> {
    // A four-file layout, `piece_length = 6`: a.txt (4 B) + empty.bin (0 B)
    // + sub/b.bin (9 B) + c.txt (3 B) = 16 bytes over pieces 6/6/4, so
    // pieces 0 and 2 each straddle a file boundary.
    let info = TorrentInfo::Multi {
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
    };
    let root = std::env::temp_dir().join("magnetite-file-storage-demo");
    let _ = fs::remove_dir_all(&root);

    // 1. Fresh download: the directory tree exists and every file is
    //    pre-allocated to its final length before any piece arrives (the
    //    sparse allocation — the bytes are not written).
    let mut storage = FileStorage::create(&root, &info)?;
    println!(
        "created {} under {}",
        storage.piece_count(),
        storage.root().display()
    );
    for (index, length) in [
        ("bundle/a.txt", 4),
        ("bundle/empty.bin", 0),
        ("bundle/sub/b.bin", 9),
        ("bundle/c.txt", 3),
    ] {
        let bytes = fs::read(root.join(index))?;
        println!(
            "{index}: {} byte(s) pre-allocated, zero-filled",
            bytes.len()
        );
        assert_eq!(u64::try_from(bytes.len()).unwrap_or(0), length);
    }

    // 2. Verified pieces land through the trait; each write fans the
    //    piece's bytes out across the files it overlaps.
    for (index, start) in [(0_u32, 0_u64), (1, 6), (2, 12)] {
        let end = (start + 6).min(16);
        let piece = stream_bytes(start, end - start);
        storage.write_piece(index, &piece)?;
        println!("piece {index} written: {} byte(s) fanned out", piece.len());
    }
    println!("storage holds {} piece(s)", storage.held_count());

    // 3. The files on disk hold the stream spans BEP 3 assigns them — read
    //    raw, behind the backend's back.
    println!("bundle/a.txt = {:?}", fs::read(root.join("bundle/a.txt"))?);
    println!(
        "bundle/sub/b.bin = {:?}",
        fs::read(root.join("bundle/sub/b.bin"))?
    );
    println!("bundle/c.txt = {:?}", fs::read(root.join("bundle/c.txt"))?);

    // 4. The upload policy's block reads straight out of the files, even
    //    when the write fanned the piece across them (piece 1 @ begin 2 is
    //    stream bytes 8..12, entirely inside sub/b.bin; the straddling
    //    gather is the specs' job).
    let block = storage
        .read_block(1, 2, 4)?
        .expect("verified piece 1 is held");
    println!("served block: {block:?}");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
