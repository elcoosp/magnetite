//! The storage seam: where verified piece bytes live (M3 groundwork).
//!
//! Every shipped edge of the stack deliberately never held bytes: the
//! pump hands [`crate::session::SessionEvent::PieceVerified`] bytes to the caller, the
//! upload policy names the exact block to serve, and the stream session
//! took a bare `lookup` closure at the I/O edge. `ARCHITECTURE.md` §4.8
//! pinned the placeholder: "the pump holds no bytes; storage stays M3."
//! This module is M3's groundwork — the [`Storage`] trait those edges
//! were waiting for, plus the backends the plan row names:
//!
//! - [`MemoryStorage`], the in-memory backend the demos and tests share.
//! - [`FileStorage`], the file-backed backend for the **multi-file** and
//!   **sparse** halves of the M3 row (`ARCHITECTURE.md` §9): pieces map
//!   onto a multi-file layout's byte stream, a piece's bytes fan out
//!   across file boundaries, and every file is pre-allocated to its final
//!   length without writing zeros, so a reader that arrives mid-download
//!   sees zero-filled gaps instead of truncated files.
//! - the **resume** half of the row, riding on the same backend: a
//!   long-lived client re-opens an interrupted download with
//!   [`FileStorage::open`] (nothing truncated) and re-derives the held
//!   state from the disk with [`FileStorage::scan_verified`] — one
//!   sequential pass, pieces streamed through one reused buffer and
//!   judged by the verifier, the disk the only truth.
//!
//! The trait is deliberately small and runtime-free, like everything else
//! in the core:
//!
//! - [`Storage::write_piece`] takes one *verified* piece's full bytes —
//!   the shape `SessionEvent::PieceVerified` already hands over. A
//!   duplicate write is a typed [`Error::Download`]: the verifier never
//!   re-verifies a piece, so a duplicate means the same piece was handed
//!   over twice, which is an assembly bug, not normal flow.
//! - [`Storage::read_block`] answers the upload policy: `Ok(None)` for a
//!   piece that is not on hand yet is *data*, mirroring
//!   [`crate::session::ServeDecision::PieceNotVerified`], while a slice
//!   past the piece's end is a typed error (adversarial input, not flow).
//! - [`Storage::has_piece`] / [`Storage::held_count`] are the resume and
//!   completeness queries a long-lived client asks between sessions.
//!
//! Backends for real deployments beyond these — resume journals, remote
//! object stores — implement the same four methods and drop straight into
//! the stream session's `session_stream::SessionStream::step_with_storage`;
//! nothing else in the stack changes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use crate::downloader::{MAX_PIECES, PieceField};
use crate::error::{Error, Result};
use crate::metainfo::TorrentInfo;

/// Where verified piece bytes live: the seam embedding apps back with
/// files, memory, or anything else.
pub trait Storage {
    /// Stores one *verified* piece's full bytes (the exact shape
    /// [`crate::session::SessionEvent::PieceVerified`] hands over).
    ///
    /// # Errors
    /// Implementations surface their own failures through the one typed
    /// taxonomy; a piece that is already held is
    /// [`Error::Download`] (the verifier never re-verifies, so a
    /// duplicate is an assembly bug).
    fn write_piece(&mut self, index: u32, piece: &[u8]) -> Result<()>;

    /// Slices one block out of a held piece, answering the upload policy's
    /// [`crate::session::ServeDecision::Serve`] plan. A piece that is not
    /// held is `Ok(None)` — data, not an error.
    ///
    /// # Errors
    /// Returns [`Error::Download`] when the slice runs past the piece's
    /// end (a layout violation, not a missing piece).
    fn read_block(&self, index: u32, begin: u32, length: u32) -> Result<Option<Vec<u8>>>;

    /// Whether the piece's verified bytes are held.
    fn has_piece(&self, index: u32) -> bool;

    /// How many pieces are held.
    fn held_count(&self) -> u32;
}

/// The in-memory [`Storage`] backend: verified pieces keyed by index, the
/// shape the demos previously ad-hoc'd with a `BTreeMap`.
///
/// Cloning shares nothing (the pieces are deep-copied), so a clone is a
/// cheap snapshot for forked flows.
#[derive(Debug, Clone, Default)]
pub struct MemoryStorage {
    pieces: BTreeMap<u32, Vec<u8>>,
}

impl MemoryStorage {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The stored bytes of one piece, if held — the raw view the tests and
    /// examples use to check what landed.
    #[must_use]
    pub fn piece(&self, index: u32) -> Option<&[u8]> {
        self.pieces.get(&index).map(Vec::as_slice)
    }
}

impl Storage for MemoryStorage {
    fn write_piece(&mut self, index: u32, piece: &[u8]) -> Result<()> {
        if self.pieces.contains_key(&index) {
            return Err(Error::Download(format!(
                "piece {index} is already held: verified pieces are written exactly once"
            )));
        }
        self.pieces.insert(index, piece.to_vec());
        Ok(())
    }

    fn read_block(&self, index: u32, begin: u32, length: u32) -> Result<Option<Vec<u8>>> {
        let Some(piece) = self.pieces.get(&index) else {
            return Ok(None);
        };
        let begin = usize::try_from(begin).unwrap_or(usize::MAX);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let end = match begin.checked_add(length) {
            Some(end) if end <= piece.len() => end,
            _ => {
                return Err(Error::Download(format!(
                    "block at {begin}..+{length} runs past piece {index}'s {} bytes",
                    piece.len()
                )));
            }
        };
        Ok(Some(piece[begin..end].to_vec()))
    }

    fn has_piece(&self, index: u32) -> bool {
        self.pieces.contains_key(&index)
    }

    fn held_count(&self) -> u32 {
        u32::try_from(self.pieces.len()).unwrap_or(u32::MAX)
    }
}

/// One file's place in the torrent's byte stream, with the open handle the
/// backend reads and writes through.
#[derive(Debug)]
struct FileSlot {
    /// First byte of this file in the layout's stream of files.
    stream_offset: u64,
    /// File size in bytes.
    length: u64,
    /// The read-write handle `write_piece` / `read_block` seek through.
    file: File,
}

/// The file-backed [`Storage`] backend: verified pieces land in the
/// torrent's real files, mapped the way BEP 3 concatenates them into one
/// byte stream.
///
/// A multi-file torrent's `k`th byte is file `f`'s byte `k - f.offset`,
/// so a piece (and any block inside it) can straddle file boundaries —
/// [`FileStorage::write_piece`] fans the bytes out across the files it
/// overlaps and [`FileStorage::read_block`] gathers a block back the same
/// way. A single-file torrent is the one-slot layout.
///
/// Every file is **pre-allocated to its final length** at
/// [`FileStorage::create`] time without its bytes being written: the
/// sparse allocation means a reader that arrives mid-download sees
/// zero-filled gaps for the pieces that have not landed yet, and the
/// backend never has to grow a file mid-piece. How much of a pre-allocated
/// file is a filesystem hole versus real zero blocks is up to the
/// filesystem; the observable contract is the file's length and its
/// zero-filled, never-written regions.
///
/// The backend is runtime-free — plain `std::fs`, no executor — and the
/// held-piece state rides the hardened [`PieceField`] guard, so hostile
/// piece indexes stay typed errors and the queries stay total.
#[derive(Debug)]
pub struct FileStorage {
    root: PathBuf,
    piece_length: u64,
    total_length: u64,
    piece_count: u32,
    slots: Vec<FileSlot>,
    held: PieceField,
}

/// Builds one slot's relative path, rejecting anything that could escape
/// or muddy the download root: empty paths, `.` / `..` components, path
/// separators smuggled inside a component, and NUL bytes. A hostile
/// layout is data, not a write outside the root.
fn sanitized_rel_path(parts: &[String], what: &str) -> Result<PathBuf> {
    if parts.is_empty() {
        return Err(Error::Download(format!(
            "{what} has an empty path: a layout file needs at least one component"
        )));
    }
    let mut rel = PathBuf::new();
    for part in parts {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains('/')
            || part.contains('\\')
            || part.contains('\0')
        {
            return Err(Error::Download(format!(
                "{what} path component {part:?} would escape or reshape the download root"
            )));
        }
        rel.push(part);
    }
    Ok(rel)
}

impl FileStorage {
    /// Creates a fresh download under `root` from the metainfo's `info`
    /// layout: builds the directory tree, pre-allocates every file to its
    /// final length (sparse — the bytes are not written), and opens the
    /// read-write handles.
    ///
    /// This is the *fresh download* constructor: an existing directory is
    /// truncated, because a fresh download starts empty. A long-lived
    /// client that wants to pick an interrupted download back up calls
    /// [`FileStorage::open`] instead — nothing is truncated, and
    /// [`FileStorage::scan_verified`] re-derives the held state from the
    /// disk.
    ///
    /// # Errors
    /// Returns [`Error::Download`] when the layout is inconsistent (zero
    /// piece length, no bytes, digest-table count disagreeing with the
    /// piece count, duplicate file targets) or hostile (path components
    /// that would escape the root), and [`Error::Io`] when the directory
    /// tree or the files cannot be created.
    pub fn create(root: &Path, info: &TorrentInfo) -> Result<Self> {
        Self::build(root, info, true)
    }

    /// The shared layout builder behind [`FileStorage::create`] and
    /// [`FileStorage::open`]: one pass of layout checks (hostile paths,
    /// duplicate targets, piece geometry), then the directory tree, the
    /// sparse pre-allocation, and the handles. `fresh` decides whether an
    /// existing file is truncated (`create`) or extended only when short
    /// (`open`).
    fn build(root: &Path, info: &TorrentInfo, fresh: bool) -> Result<Self> {
        let (piece_length, rel_paths) = match info {
            TorrentInfo::Single {
                name,
                length,
                piece_length,
                ..
            } => {
                let rel = sanitized_rel_path(std::slice::from_ref(name), "the torrent name")?;
                (*piece_length, vec![(rel, *length)])
            }
            TorrentInfo::Multi {
                name,
                files,
                piece_length,
                ..
            } => {
                let dir = sanitized_rel_path(std::slice::from_ref(name), "the torrent name")?;
                let mut rel_paths = Vec::with_capacity(files.len());
                for file in files {
                    let leaf = sanitized_rel_path(&file.path, "a layout file")?;
                    let length = file.length;
                    rel_paths.push((dir.join(leaf), length));
                }
                (*piece_length, rel_paths)
            }
        };

        // The piece geometry every method below leans on. A zero piece
        // length divides nothing; an empty layout stores nothing; and the
        // digest table must name exactly one digest per piece, the same
        // cross-check `PieceVerifier::new` enforces.
        if piece_length == 0 {
            return Err(Error::Download(
                "the layout's piece length is zero: pieces would be unbounded".into(),
            ));
        }
        if rel_paths.iter().map(|&(_, length)| length).sum::<u64>() == 0 {
            return Err(Error::Download(
                "the layout holds no bytes: a torrent needs at least one non-empty file".into(),
            ));
        }
        let total_length = rel_paths.iter().map(|&(_, length)| length).sum::<u64>();
        let piece_count = u32::try_from(total_length.div_ceil(piece_length)).map_err(|_| {
            Error::Download(format!(
                "the layout's {total_length} bytes do not fit {MAX_PIECES} pieces"
            ))
        })?;
        let digest_count = match info {
            TorrentInfo::Single { pieces, .. } | TorrentInfo::Multi { pieces, .. } => {
                u64::try_from(pieces.len() / 20).unwrap_or(u64::MAX)
            }
        };
        if u64::from(piece_count) != digest_count {
            return Err(Error::Download(format!(
                "the layout has {piece_count} pieces but the digest table names {digest_count}"
            )));
        }

        // Duplicate targets would map one file onto two stream spans —
        // rejected before anything is written.
        let mut seen = BTreeSet::new();
        for (rel, _) in &rel_paths {
            if !seen.insert(rel.clone()) {
                return Err(Error::Download(format!(
                    "two layout files target {}: a file must own exactly one stream span",
                    rel.display()
                )));
            }
        }

        std::fs::create_dir_all(root).map_err(Error::from)?;
        let mut slots = Vec::with_capacity(rel_paths.len());
        let mut stream_offset = 0_u64;
        for (rel, length) in rel_paths {
            let abs = root.join(&rel);
            if let Some(parent) = abs.parent() {
                std::fs::create_dir_all(parent).map_err(Error::from)?;
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(fresh)
                .open(&abs)
                .map_err(Error::from)?;
            // Sparse pre-allocation: the file is sized to its final length
            // without its bytes being written, so the length is stable for
            // readers while the content still arrives piece by piece. A
            // fresh download sizes every file unconditionally; a resumed
            // one only extends a file an outside hand left short, never
            // touching the bytes that survived.
            if fresh || file.metadata().map_err(Error::from)?.len() < length {
                file.set_len(length).map_err(Error::from)?;
            }
            slots.push(FileSlot {
                stream_offset,
                length,
                file,
            });
            stream_offset += length;
        }
        let held = PieceField::new(piece_count)?;
        Ok(Self {
            root: root.to_path_buf(),
            piece_length,
            total_length,
            piece_count,
            slots,
            held,
        })
    }

    /// Re-opens an interrupted download under `root`: the same layout
    /// checks and sparse pre-allocation as [`FileStorage::create`], but
    /// nothing is truncated — missing files are created, files shorter
    /// than the layout expects are extended (sparse), and every byte that
    /// survived the interruption is left exactly where it was.
    ///
    /// # Errors
    /// The same typed errors as [`FileStorage::create`].
    pub fn open(root: &Path, info: &TorrentInfo) -> Result<Self> {
        Self::build(root, info, false)
    }

    /// Re-derives the held state from the disk: one sequential pass over
    /// the layout's byte stream — pieces streamed through one reused
    /// buffer, nothing read twice — verifying each not-yet-held piece's
    /// SHA-1 against the metainfo digests, exactly the table a fresh
    /// [`crate::verify::PieceVerifier`] judges. The disk is the only
    /// truth: a piece is held again only when its bytes hash to the
    /// digest; a zero-filled gap, a byte flipped under a held piece, or a
    /// file an outside hand truncated mid-piece all stay missing and
    /// retryable, and no journal exists to drift from the disk.
    ///
    /// Returns how many pieces this scan found verified on disk.
    ///
    /// # Errors
    /// Returns [`Error::Download`] when the digest table's length
    /// disagrees with the layout's piece count, and [`Error::Io`] on a
    /// read failure other than a piece that is not fully on disk (which
    /// is data: the piece simply stays missing).
    pub fn scan_verified(&mut self, digests: &[u8]) -> Result<u32> {
        let mut verifier = crate::verify::PieceVerifier::new(digests, self.piece_count)?;
        let mut found = 0_u32;
        let mut buffer: Vec<u8> = Vec::new();
        for index in 0..self.piece_count {
            if self.held.has(index) {
                continue;
            }
            let span = usize::try_from(self.piece_span(index)).unwrap_or(usize::MAX);
            buffer.clear();
            buffer.resize(span, 0);
            let start = u64::from(index) * self.piece_length;
            let on_disk = match self.read_stream_span_into(start, &mut buffer) {
                Ok(()) => true,
                Err(err) if piece_not_fully_on_disk(&err) => false,
                Err(err) => return Err(err),
            };
            if on_disk && verifier.verify_piece(index, &buffer)? {
                self.held.set_have(index)?;
                found += 1;
            }
        }
        Ok(found)
    }

    /// The download root the layout was created under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// How many pieces the layout is tiled into.
    #[must_use]
    pub fn piece_count(&self) -> u32 {
        self.piece_count
    }

    /// The full length of piece `index` in bytes (the last piece may be
    /// shorter than the layout's piece length).
    fn piece_span(&self, index: u32) -> u64 {
        let start = u64::from(index) * self.piece_length;
        self.total_length.min(start + self.piece_length) - start
    }

    /// Writes one span of a piece's bytes into the files it overlaps.
    ///
    /// # Errors
    /// Returns the first [`Error::Io`] the overlapped files surface.
    fn write_stream_span(&mut self, start: u64, bytes: &[u8]) -> Result<()> {
        let end = start + u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut offset = start;
        for slot in &mut self.slots {
            let slot_end = slot.stream_offset + slot.length;
            if slot.stream_offset >= end {
                break;
            }
            let overlap_start = offset.max(slot.stream_offset);
            let overlap_end = end.min(slot_end);
            if overlap_start >= overlap_end {
                continue;
            }
            let slice_start = usize::try_from(overlap_start - start).unwrap_or(usize::MAX);
            let slice_end = usize::try_from(overlap_end - start).unwrap_or(usize::MAX);
            let within = overlap_start - slot.stream_offset;
            slot.file
                .seek(std::io::SeekFrom::Start(within))
                .map_err(Error::from)?;
            slot.file
                .write_all(&bytes[slice_start..slice_end])
                .map_err(Error::from)?;
            offset = overlap_end;
        }
        Ok(())
    }

    /// Reads one span of the layout's byte stream out of the files.
    ///
    /// # Errors
    /// Returns [`Error::Io`] on a read failure — including a file an
    /// outside hand truncated below the span's end.
    fn read_stream_span(&self, start: u64, length: usize) -> Result<Vec<u8>> {
        let mut out = vec![0_u8; length];
        self.read_stream_span_into(start, &mut out)?;
        Ok(out)
    }

    /// Reads one span of the layout's byte stream into the caller's
    /// buffer — the shape the resume scan uses to stream pieces through
    /// one reused buffer without allocating per piece.
    ///
    /// # Errors
    /// Returns [`Error::Io`] on a read failure; a file truncated below
    /// the span's end surfaces as `ErrorKind::UnexpectedEof` inside
    /// [`Error::Io`], the data-not-crash shape `scan_verified` sorts out.
    fn read_stream_span_into(&self, start: u64, out: &mut [u8]) -> Result<()> {
        let end = start + u64::try_from(out.len()).unwrap_or(u64::MAX);
        let mut offset = start;
        for slot in &self.slots {
            let slot_end = slot.stream_offset + slot.length;
            if slot.stream_offset >= end {
                break;
            }
            let overlap_start = offset.max(slot.stream_offset);
            let overlap_end = end.min(slot_end);
            if overlap_start >= overlap_end {
                continue;
            }
            let slice_start = usize::try_from(overlap_start - start).unwrap_or(usize::MAX);
            let slice_end = usize::try_from(overlap_end - start).unwrap_or(usize::MAX);
            let within = overlap_start - slot.stream_offset;
            let mut slot_file = &slot.file;
            slot_file
                .seek(std::io::SeekFrom::Start(within))
                .map_err(Error::from)?;
            slot_file
                .read_exact(&mut out[slice_start..slice_end])
                .map_err(Error::from)?;
            offset = overlap_end;
        }
        Ok(())
    }
}

/// Whether a read failure means "the piece is not fully on disk": a file
/// an outside hand truncated below the span's end. That is data — the
/// piece stays missing and retryable — not a crash.
fn piece_not_fully_on_disk(error: &Error) -> bool {
    matches!(
        error,
        Error::Io(io_error) if io_error.kind() == std::io::ErrorKind::UnexpectedEof
    )
}

impl Storage for FileStorage {
    fn write_piece(&mut self, index: u32, piece: &[u8]) -> Result<()> {
        if index >= self.piece_count {
            return Err(Error::Download(format!(
                "piece {index} is beyond the layout's {} pieces",
                self.piece_count
            )));
        }
        if self.held.has(index) {
            return Err(Error::Download(format!(
                "piece {index} is already held: verified pieces are written exactly once"
            )));
        }
        let expected = self.piece_span(index);
        if u64::try_from(piece.len()).unwrap_or(u64::MAX) != expected {
            return Err(Error::Download(format!(
                "piece {index} is {} bytes, the layout expects {expected}",
                piece.len()
            )));
        }
        let start = u64::from(index) * self.piece_length;
        self.write_stream_span(start, piece)?;
        self.held.set_have(index)?;
        Ok(())
    }

    fn read_block(&self, index: u32, begin: u32, length: u32) -> Result<Option<Vec<u8>>> {
        if index >= self.piece_count {
            return Err(Error::Download(format!(
                "piece {index} is beyond the layout's {} pieces",
                self.piece_count
            )));
        }
        if !self.held.has(index) {
            return Ok(None);
        }
        let span = self.piece_span(index);
        let begin = u64::from(begin);
        let length = u64::from(length);
        let end = begin
            .checked_add(length)
            .filter(|&end| end <= span)
            .ok_or_else(|| {
                Error::Download(format!(
                    "block at {begin}..+{length} runs past piece {index}'s {span} bytes"
                ))
            })?;
        let start = u64::from(index) * self.piece_length + begin;
        let length = usize::try_from(end - begin).unwrap_or(usize::MAX);
        Ok(Some(self.read_stream_span(start, length)?))
    }

    fn has_piece(&self, index: u32) -> bool {
        self.held.has(index)
    }

    fn held_count(&self) -> u32 {
        self.held.have_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_then_read_blocks_round_trip() {
        let mut storage = MemoryStorage::new();
        let piece: Vec<u8> = (0..48_u32)
            .map(|i| u8::try_from(i * 5).unwrap_or(0))
            .collect();
        storage.write_piece(3, &piece).expect("stored");
        let block = storage
            .read_block(3, 16, 16)
            .expect("in-range")
            .expect("held");
        assert_eq!(block, piece[16..32]);
        assert!(storage.has_piece(3));
        assert!(!storage.has_piece(0));
        assert_eq!(storage.held_count(), 1);
        assert_eq!(storage.piece(3), Some(piece.as_slice()));
    }

    #[test]
    fn duplicate_writes_are_typed_errors() {
        let mut storage = MemoryStorage::new();
        storage.write_piece(0, &[1, 2, 3]).expect("first write");
        let err = storage
            .write_piece(0, &[1, 2, 3])
            .expect_err("duplicate write");
        assert!(err.to_string().contains("already held"), "got {err}");
    }

    #[test]
    fn missing_pieces_read_as_none_and_out_of_range_slices_error() {
        let mut storage = MemoryStorage::new();
        storage.write_piece(1, &[7_u8; 100]).expect("stored");
        assert!(storage.read_block(9, 0, 4).expect("missing").is_none());
        let err = storage.read_block(1, 99, 2).expect_err("past the end");
        assert!(err.to_string().contains("runs past"), "got {err}");
        // A slice ending exactly at the piece's last byte is fine.
        assert_eq!(
            storage.read_block(1, 98, 2).expect("in-range"),
            Some(vec![7, 7])
        );
    }

    #[test]
    fn zero_length_blocks_read_empty() {
        let mut storage = MemoryStorage::new();
        storage.write_piece(0, &[1, 2]).expect("stored");
        assert_eq!(
            storage.read_block(0, 1, 0).expect("in-range"),
            Some(Vec::new())
        );
    }
}
