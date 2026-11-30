//! Benchmarks for tracker packet construction and parsing.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use magnetite_core::infohash::InfoHash;
use magnetite_core::tracker::{self, AnnounceParams, Event};

/// Builds a well-formed announce reply: 20 header bytes plus `peer_count`
/// compact `IPv4` peer entries.
fn announce_reply(peer_count: usize) -> Vec<u8> {
    let mut packet = Vec::with_capacity(20 + peer_count * 6);
    packet.extend_from_slice(&1_u32.to_be_bytes());
    packet.extend_from_slice(&42_u32.to_be_bytes());
    packet.extend_from_slice(&1_800_u32.to_be_bytes());
    packet.extend_from_slice(&3_u32.to_be_bytes());
    packet.extend_from_slice(&9_u32.to_be_bytes());
    for i in 0..peer_count {
        let octet = u8::try_from(i % 251).unwrap_or(0);
        let port = u16::try_from(6_881 + (i % 50_000)).unwrap_or(6_881);
        packet.extend_from_slice(&[10, 0, 0, octet]);
        packet.extend_from_slice(&port.to_be_bytes());
    }
    packet
}

fn sample_params() -> AnnounceParams {
    let mut params = AnnounceParams::new(
        InfoHash::from_bytes([0xAB; 20]),
        *b"-qB4550-magnetite-x!",
        6_881,
    );
    params.left = 1 << 30;
    params.event = Event::Started;
    params
}

/// Builds a well-formed connect reply for transaction id 7.
fn connect_reply() -> Vec<u8> {
    let mut packet = Vec::with_capacity(16);
    packet.extend_from_slice(&0_u32.to_be_bytes());
    packet.extend_from_slice(&7_u32.to_be_bytes());
    packet.extend_from_slice(&0x1234_5678_9abc_def0_i64.to_be_bytes());
    packet
}

/// Builds a full-capacity scrape request: 16 header bytes plus 20 bytes per
/// infohash (74 hashes, the BEP 15 cap).
fn scrape_request_bytes() -> Vec<u8> {
    let hashes: Vec<_> = (0..74)
        .map(|n| InfoHash::from_bytes([u8::try_from(n % 251).unwrap_or(0); 20]))
        .collect();
    tracker::scrape_request(0x1234_5678_9abc_def0, &hashes, 42).unwrap()
}

/// Builds a well-formed scrape reply: 8 header bytes plus one 12-byte
/// `(seeders, completed, leechers)` tuple per infohash.
fn scrape_reply(tuple_count: usize) -> Vec<u8> {
    let mut packet = Vec::with_capacity(8 + tuple_count * 12);
    packet.extend_from_slice(&2_u32.to_be_bytes());
    packet.extend_from_slice(&42_u32.to_be_bytes());
    for i in 0..tuple_count {
        let n = u32::try_from(i).unwrap_or(0);
        packet.extend_from_slice(&n.wrapping_add(9).to_be_bytes());
        packet.extend_from_slice(&n.to_be_bytes());
        packet.extend_from_slice(&n.wrapping_add(3).to_be_bytes());
    }
    packet
}

/// Builds a well-formed `IPv6` announce reply: the same 20-byte header as
/// the `IPv4` one, but the peer entries follow BEP 7's 18-byte spelling.
fn announce_reply_v6(peer_count: usize) -> Vec<u8> {
    let mut packet = Vec::with_capacity(20 + peer_count * 18);
    packet.extend_from_slice(&1_u32.to_be_bytes());
    packet.extend_from_slice(&42_u32.to_be_bytes());
    packet.extend_from_slice(&1_800_u32.to_be_bytes());
    packet.extend_from_slice(&3_u32.to_be_bytes());
    packet.extend_from_slice(&9_u32.to_be_bytes());
    for i in 0..peer_count {
        let octet = u8::try_from(i % 251).unwrap_or(0);
        let port = u16::try_from(6_881 + (i % 50_000)).unwrap_or(6_881);
        packet.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, octet,
        ]);
        packet.extend_from_slice(&port.to_be_bytes());
    }
    packet
}

fn bench_tracker(c: &mut Criterion) {
    let params = sample_params();
    let request = params.encode(0x1234_5678_9abc_def0, 42);
    let connect = connect_reply();
    let small_reply = announce_reply(50);
    let large_reply = announce_reply(502);
    let small_reply_v6 = announce_reply_v6(50);
    let compact = announce_reply(1024)[20..].to_vec();
    let scrape_request = scrape_request_bytes();
    let scrape_full = scrape_reply(74);

    let mut group = c.benchmark_group("tracker");

    group.throughput(Throughput::Bytes(connect.len() as u64));
    group.bench_function("build/connect-request", |b| {
        b.iter(|| tracker::connect_request(black_box(7)));
    });

    group.throughput(Throughput::Bytes(request.len() as u64));
    group.bench_function("build/announce-request", |b| {
        b.iter(|| params.encode(black_box(0x1234_5678_9abc_def0), black_box(42)));
    });

    group.throughput(Throughput::Bytes(scrape_request.len() as u64));
    group.bench_function("build/scrape-request/74", |b| {
        let hashes: Vec<_> = (0..74)
            .map(|n| InfoHash::from_bytes([u8::try_from(n % 251).unwrap_or(0); 20]))
            .collect();
        b.iter(|| {
            tracker::scrape_request(
                black_box(0x1234_5678_9abc_def0),
                black_box(&hashes),
                black_box(42),
            )
        });
    });

    group.throughput(Throughput::Bytes(connect.len() as u64));
    group.bench_function("parse/connect-response", |b| {
        b.iter(|| tracker::parse_connect_response(black_box(7), black_box(&connect)).unwrap());
    });
    group.throughput(Throughput::Bytes(small_reply.len() as u64));
    group.bench_function("parse/announce-response/50-peers", |b| {
        b.iter(|| {
            tracker::parse_announce_response(black_box(42), black_box(&small_reply)).unwrap()
        });
    });

    group.throughput(Throughput::Bytes(large_reply.len() as u64));
    group.bench_function("parse/announce-response/502-peers", |b| {
        b.iter(|| {
            tracker::parse_announce_response(black_box(42), black_box(&large_reply)).unwrap()
        });
    });

    group.throughput(Throughput::Bytes(small_reply_v6.len() as u64));
    group.bench_function("parse/announce-response-v6/50-peers", |b| {
        b.iter(|| {
            tracker::parse_announce_response_v6(black_box(42), black_box(&small_reply_v6)).unwrap()
        });
    });

    group.throughput(Throughput::Bytes(scrape_full.len() as u64));
    group.bench_function("parse/scrape-response/74", |b| {
        b.iter(|| tracker::parse_scrape_response(black_box(42), black_box(&scrape_full)).unwrap());
    });

    group.throughput(Throughput::Bytes(compact.len() as u64));
    group.bench_function("parse/compact-peers/1024", |b| {
        b.iter(|| tracker::parse_compact_peers_v4(black_box(&compact)).unwrap());
    });

    group.finish();
}

criterion_group!(benches, bench_tracker);
criterion_main!(benches);
