//! Benchmarks for the in-memory storage backend.
//!
//! `write_piece` is the pump's hand-off cost per verified piece (a full
//! 4 MiB piece copy) and `read_block` is the upload serve path's slice
//! cost per 16 KiB block — both are the shapes the session edges drive
//! through the [`Storage`] trait. The file-backed rows measure the same
//! two shapes through [`FileStorage`] over a multi-file layout on a real
//! filesystem: the piece fan-out across file boundaries and the block
//! gather, on top of the trait's in-memory cost.

use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use magnetite_core::metainfo::{TorrentFile, TorrentInfo};
use magnetite_core::storage::{FileStorage, MemoryStorage, Storage};

/// One 4 MiB piece of deterministic bytes, the shape a real verify pipeline
/// hands over.
const MIB: u64 = 1024 * 1024;
const TOTAL: u64 = 16 * MIB;

fn piece(index: u32) -> Vec<u8> {
    (0..(4 * MIB))
        .map(|offset| u8::try_from((u64::from(index) * 7 + offset) % 251).unwrap_or(0))
        .collect()
}

/// A multi-file layout: `file_count` files of `file_length` bytes tiled
/// into `piece_length` pieces, so the aligned row lands each piece inside
/// one file and the straddling row splits every piece across a file
/// boundary. The digest table is sized to match, the cross-check
/// [`FileStorage::create`] enforces.
fn layout(file_count: u32, file_length: u64, piece_length: u64) -> TorrentInfo {
    let piece_count = TOTAL.div_ceil(piece_length);
    TorrentInfo::Multi {
        name: "bench".to_string(),
        files: (0..file_count)
            .map(|file| TorrentFile {
                length: file_length,
                path: vec![format!("f{file}.bin")],
            })
            .collect(),
        piece_length,
        pieces: Arc::from(vec![0_u8; 20 * usize::try_from(piece_count).unwrap_or(0)]),
        private: false,
    }
}

/// A scratch root the bench rows create and clean up per iteration batch.
fn scratch_root() -> PathBuf {
    let dir = std::env::temp_dir().join("magnetite-bench-file-storage");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch root created");
    dir
}

fn bench_storage(c: &mut Criterion) {
    let mut group = c.benchmark_group("storage");
    let piece = piece(0);

    group.throughput(Throughput::Bytes(piece.len() as u64));
    group.bench_function("write-piece/4mib", |b| {
        b.iter_batched(
            MemoryStorage::new,
            |mut storage| {
                black_box(storage.write_piece(0, black_box(&piece))).expect("stored");
            },
            criterion::BatchSize::SmallInput,
        );
    });

    let mut storage = MemoryStorage::new();
    storage.write_piece(0, &piece).expect("seeded");
    group.throughput(Throughput::Bytes(16 * 1024));
    group.bench_function("read-block/16kib", |b| {
        b.iter(|| {
            black_box(
                storage
                    .read_block(0, 0, 16 * 1024)
                    .expect("in-range")
                    .expect("held"),
            );
        });
    });

    group.throughput(Throughput::Bytes(piece.len() as u64));
    group.bench_function("has-piece-probe/4mib-piece", |b| {
        b.iter(|| black_box(storage.has_piece(0)));
    });

    group.finish();
}

/// The file-backed rows: the same two shapes over a real filesystem. The
/// aligned write fans one 4 MiB piece out to a single 4 MiB file; the
/// straddling write splits a 1.5 MiB piece across two 1 MiB files and pays
/// the second seek; the resume scan re-verifies the whole 16 MiB layout in
/// one sequential pass.
fn bench_file_storage(c: &mut Criterion) {
    let mut group = c.benchmark_group("storage");
    let piece = piece(0);
    // The file-backed rows: the same two shapes over a real filesystem.
    // The aligned write fans one 4 MiB piece out to a single 4 MiB file;
    // the straddling write splits the 1.5 MiB piece across two 1 MiB files
    // and pays the second seek.
    group.bench_function("file-write-piece/4mib-aligned", |b| {
        b.iter_batched(
            || {
                let root = scratch_root();
                let storage =
                    FileStorage::create(&root, &layout(4, 4 * MIB, 4 * MIB)).expect("layout");
                (root, storage)
            },
            |(root, mut storage)| {
                black_box(storage.write_piece(0, black_box(&piece))).expect("stored");
                drop(storage);
                std::fs::remove_dir_all(root).expect("cleaned");
            },
            criterion::BatchSize::LargeInput,
        );
    });

    group.bench_function("file-write-piece/1.5mib-straddling", |b| {
        let straddling_piece: Vec<u8> = (0..(1536 * 1024_u64))
            .map(|offset| u8::try_from((offset * 3 + 11) % 251).unwrap_or(0))
            .collect();
        b.iter_batched(
            || {
                let root = scratch_root();
                let storage =
                    FileStorage::create(&root, &layout(16, MIB, 1536 * 1024)).expect("layout");
                (root, storage)
            },
            |(root, mut storage)| {
                black_box(storage.write_piece(0, black_box(&straddling_piece))).expect("stored");
                drop(storage);
                std::fs::remove_dir_all(root).expect("cleaned");
            },
            criterion::BatchSize::LargeInput,
        );
    });

    group.throughput(Throughput::Bytes(16 * 1024));
    group.bench_function("file-read-block/16kib", |b| {
        let root = scratch_root();
        let mut storage =
            FileStorage::create(Path::new(&root), &layout(4, 4 * MIB, 4 * MIB)).expect("layout");
        storage.write_piece(0, &piece).expect("seeded");
        b.iter(|| {
            black_box(
                storage
                    .read_block(0, 0, 16 * 1024)
                    .expect("in-range")
                    .expect("held"),
            );
        });
        drop(storage);
        std::fs::remove_dir_all(root).expect("cleaned");
    });

    // The resume scan: the client re-opens the layout trusting nothing and
    // re-verifies every piece from the disk — one sequential pass at
    // SHA-1 throughput over the whole 16 MiB layout.
    group.throughput(Throughput::Bytes(TOTAL));
    group.bench_function("file-resume-scan/16mib", |b| {
        let root = scratch_root();
        let mut storage =
            FileStorage::create(Path::new(&root), &layout(4, 4 * MIB, 4 * MIB)).expect("layout");
        for index in 0..4_u32 {
            storage.write_piece(index, &piece).expect("seeded");
        }
        // The bench seeds the same bytes into all four slots, so one
        // digest repeats four times in the table.
        let digest: [u8; 20] = {
            use sha1::{Digest, Sha1};
            Sha1::digest(&piece).into()
        };
        let digests: Vec<u8> = std::iter::repeat_n(digest, 4).flatten().collect();
        drop(storage);
        b.iter_batched(
            || FileStorage::open(Path::new(&root), &layout(4, 4 * MIB, 4 * MIB)).expect("layout"),
            |mut storage| {
                black_box(storage.scan_verified(black_box(&digests))).expect("scanned");
            },
            criterion::BatchSize::LargeInput,
        );
        std::fs::remove_dir_all(root).expect("cleaned");
    });

    group.finish();
}

criterion_group!(benches, bench_storage, bench_file_storage);
criterion_main!(benches);
