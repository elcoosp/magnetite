//! Consumer demo: resuming an interrupted download from the disk, runtime-free.
//!
//! Run it with `cargo run -p magnetite-core --example file_storage_resume`.
//! Session one writes pieces 0 and 2 of a three-piece single-file torrent
//! and "dies" (the handles drop). Session two calls [`FileStorage::open`]
//! — nothing truncated — and [`FileStorage::scan_verified`] re-derives the
//! held state from the disk in one sequential pass, verifying every piece's
//! SHA-1 against the metainfo digests: the resume half of the M3 row
//! (`ARCHITECTURE.md` §9). The zero-filled gap stays missing, accepts its
//! piece, and a final scan confirms the completed download.

use std::fs;
use std::sync::Arc;

use magnetite_core::error::Result;
use magnetite_core::metainfo::TorrentInfo;
use magnetite_core::storage::{FileStorage, Storage};
use sha1::{Digest, Sha1};

/// Deterministic payload: stream offset `o` holds `(3o + 11) % 251` — the
/// stream-global pattern the file-storage specs pin.
fn stream_bytes(start: u64, length: u64) -> Vec<u8> {
    (start..start + length)
        .map(|offset| u8::try_from((3 * offset + 11) % 251).unwrap_or(0))
        .collect()
}

fn main() -> Result<()> {
    // A three-piece, 18-byte single-file torrent: `piece_length = 6`.
    let pieces: Vec<Vec<u8>> = (0..3_u64).map(|p| stream_bytes(p * 6, 6)).collect();
    let mut digests = Vec::new();
    for piece in &pieces {
        let digest: [u8; 20] = Sha1::digest(piece).into();
        digests.extend_from_slice(&digest);
    }
    let info = TorrentInfo::Single {
        name: "solo.bin".to_string(),
        length: 18,
        piece_length: 6,
        pieces: Arc::from(digests.clone()),
        private: false,
    };
    let root = std::env::temp_dir().join("magnetite-file-storage-resume-demo");
    let _ = fs::remove_dir_all(&root);

    // Session one: pieces 0 and 2 land, piece 1 never does; the process
    // "dies" and the handles drop.
    {
        let mut storage = FileStorage::create(&root, &info)?;
        storage.write_piece(0, &pieces[0])?;
        storage.write_piece(2, &pieces[2])?;
        println!("session one: pieces 0 and 2 written, then the process dies");
    }

    // Session two: re-open (nothing truncated) and scan. The disk is the
    // only truth: pieces are trusted again only when their bytes hash to
    // the metainfo digest.
    let mut storage = FileStorage::open(&root, &info)?;
    println!(
        "session two: re-opened {}, {} piece(s) held before the scan",
        storage.root().display(),
        storage.held_count()
    );
    let found = storage.scan_verified(&digests)?;
    println!("scan found {found} verified piece(s) on disk");
    for index in 0..3_u32 {
        println!("  piece {index}: held = {}", storage.has_piece(index));
    }

    // The gap the interruption left accepts its piece; a resumed piece
    // refuses a rewrite (verified pieces are written exactly once).
    assert!(storage.write_piece(1, &pieces[1]).is_ok());
    let duplicate = storage.write_piece(0, &pieces[0]);
    println!(
        "re-writing piece 0: {:?}",
        duplicate.err().map(|e| e.to_string())
    );

    // The download is complete; a final scan confirms it from the disk.
    println!(
        "complete: {} of {} piece(s) held",
        storage.held_count(),
        storage.piece_count()
    );
    let mut reopened = FileStorage::open(&root, &info)?;
    let found = reopened.scan_verified(&digests)?;
    println!("final scan found {found} new piece(s): the download is verified");
    let _ = fs::remove_dir_all(&root);
    Ok(())
}
