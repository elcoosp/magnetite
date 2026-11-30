//! Benchmarks for magnet URI and metainfo parsing.

use std::borrow::Cow;
use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use magnetite_core::bencode::{self, Value};
use magnetite_core::magnet;
use magnetite_core::metainfo::{MetaInfo, TorrentBuilder, TorrentInfo};

fn sample_torrent() -> Vec<u8> {
    let pieces = vec![0x5A_u8; 20 * 256]; // 256 pieces
    let mut files = Vec::new();
    for i in 0..64_u16 {
        files.push(Value::Dict(
            [
                (
                    Cow::Borrowed(&b"length"[..]),
                    Value::Int(i64::from(i) * 1024),
                ),
                (
                    Cow::Borrowed(&b"path"[..]),
                    Value::List(vec![
                        Value::Bytes(Cow::Owned(format!("dir{i}").into_bytes())),
                        Value::Bytes(Cow::Owned(format!("file{i}.bin").into_bytes())),
                    ]),
                ),
            ]
            .into_iter()
            .collect(),
        ));
    }
    let info = Value::Dict(
        [
            (Cow::Borrowed(&b"files"[..]), Value::List(files)),
            (
                Cow::Borrowed(&b"name"[..]),
                Value::Bytes(Cow::Borrowed(&b"sample"[..])),
            ),
            (Cow::Borrowed(&b"piece length"[..]), Value::Int(262_144)),
            (
                Cow::Borrowed(&b"pieces"[..]),
                Value::Bytes(Cow::Owned(pieces)),
            ),
        ]
        .into_iter()
        .collect(),
    );
    let root = Value::Dict(
        [
            (
                Cow::Borrowed(&b"announce"[..]),
                Value::Bytes(Cow::Borrowed(&b"udp://tracker.example:1337/announce"[..])),
            ),
            (Cow::Borrowed(&b"info"[..]), info),
        ]
        .into_iter()
        .collect(),
    );
    bencode::encode_to_vec(&root).unwrap()
}

fn bench_parsing(c: &mut Criterion) {
    let torrent = sample_torrent();
    let magnet_uri = "magnet:?xt=urn:btih:c12fe1c06bba254a9dc9f519b335aa7c1367a88a&dn=sample&tr=udp%3A%2F%2Ftracker.example%3A1337%2Fannounce&tr=udp%3A%2F%2Fbackup.example%3A6969%2Fannounce&x.pe=192.168.1.1%3A6881";

    let mut group = c.benchmark_group("parse");
    group.throughput(Throughput::Bytes(torrent.len() as u64));
    group.bench_function("metainfo/64-file-torrent", |b| {
        b.iter(|| MetaInfo::parse(black_box(&torrent)).unwrap());
    });
    group.bench_function("magnet/typical-uri", |b| {
        b.iter(|| magnet::parse(black_box(magnet_uri)).unwrap());
    });

    // The piece-sharing pass (`ARCHITECTURE.md` §7): cloning a metainfo
    // shares its digest table by reference count, where the pre-pass shape
    // deep-copied the bytes on every clone. Both rows move the same table.
    let meta = MetaInfo::parse(&torrent).unwrap();
    let table: Arc<[u8]> = match &meta.info {
        TorrentInfo::Single { pieces, .. } | TorrentInfo::Multi { pieces, .. } => {
            Arc::clone(pieces)
        }
    };
    group.throughput(Throughput::Bytes(table.len() as u64));
    group.bench_function("metainfo-clone/shared-digest-table", |b| {
        b.iter(|| black_box(&meta).clone());
    });
    group.bench_function("metainfo-clone/deep-copy-baseline", |b| {
        b.iter(|| black_box(&table).to_vec());
    });
    group.finish();
}

/// Construction rows for the metainfo builder: the digest loop plus
/// canonical dict assembly, measured at the same 2 MiB scale the parse
/// rows ride — so `build` and `parse` costs read against each other.
fn bench_building(c: &mut Criterion) {
    let mut group = c.benchmark_group("build");

    let content = vec![0xA5_u8; 2 * 1024 * 1024];
    group.throughput(Throughput::Bytes(content.len() as u64));
    group.bench_function("single-file/2mib-8-pieces", |b| {
        b.iter(|| {
            TorrentBuilder::single_file("bench.bin", 262_144, black_box(content.as_slice()))
                .build()
                .unwrap()
        });
    });

    // The 64-file layout the parse fixture mirrors: the same digest work
    // plus per-file dict assembly and the root encode.
    let files: Vec<Vec<u8>> = (0..64_u16)
        .map(|i| vec![u8::try_from(usize::from(i) % 251).unwrap_or(0); 32 * 1024])
        .collect();
    group.throughput(Throughput::Bytes(u64::from(64_u16) * 32 * 1024));
    group.bench_function("multi-file/64-file-2mib", |b| {
        b.iter(|| {
            let mut builder = TorrentBuilder::multi_file("sample", 262_144);
            for (i, file) in files.iter().enumerate() {
                builder = builder.file(
                    &[&format!("dir{i}"), &format!("file{i}.bin")],
                    file.as_slice(),
                );
            }
            builder.build().unwrap()
        });
    });

    group.finish();
}

criterion_group!(benches, bench_parsing, bench_building);
criterion_main!(benches);
