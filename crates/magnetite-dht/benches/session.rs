//! Session benchmarks: the runtime-free candidate ranking the lookup
//! rounds consume, and a full iterative lookup driven over loopback UDP
//! against a serving seed node.
//!
//! The lookup bench is a real end-to-end walk: the seed's table holds 16
//! contacts that all point back at the seed's own socket, so every round
//! of the alpha-concurrent iteration is a real datagram round-trip and no
//! candidate ever times out.

use std::net::SocketAddr;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use magnetite_dht::contact::Contact;
use magnetite_dht::node::DhtNode;
use magnetite_dht::node_id::NodeId;
use magnetite_dht::session::{DhtSession, SessionConfig};
use magnetite_dht::state::DhtState;
use magnetite_dht::table::KBUCKET_SIZE;

/// Builds an id whose first two bytes encode `index` — 1,024 distinct ids
/// spread across the id space's top byte.
fn spread_id(index: u16) -> NodeId {
    let mut bytes = [0_u8; 20];
    bytes[0] = u8::try_from(index & 0xFF).unwrap_or(0);
    bytes[1] = u8::try_from(index >> 8).unwrap_or(0);
    NodeId::from_bytes(bytes)
}

/// The runtime-free half: candidate ranking over a full table.
fn bench_state_candidates(c: &mut Criterion) {
    let mut state = DhtState::new(NodeId::from_bytes([0x42; 20]));
    for index in 0_u16..1024 {
        state.record_contact(Contact {
            id: spread_id(index),
            addr: SocketAddr::from(([127, 0, 0, 1], index.max(1))),
        });
    }
    let target = NodeId::from_bytes([0x43; 20]);
    c.bench_function("state/candidates-for/1024-contacts", |b| {
        b.iter(|| state.candidates_for(std::hint::black_box(&target), &[], KBUCKET_SIZE));
    });
}

/// The async half: one iterative lookup, end to end, over loopback UDP.
fn bench_iterative_lookup(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("bench runtime");
    // A seed node whose 16 contacts all point back at its own socket: every
    // candidate the lookup discovers is a live responder, so the walk is
    // pure round-trips, never timeouts.
    let mut seed = DhtNode::bind(NodeId::from_bytes([0x11; 20]), Duration::from_millis(50))
        .expect("seed binds");
    let seed_addr = seed.local_addr().expect("seed addr");
    for index in 0_u8..16 {
        let mut bytes = [0_u8; 20];
        bytes[0] = 0x20_u8.saturating_add(index);
        seed.table_mut().insert(Contact {
            id: NodeId::from_bytes(bytes),
            addr: seed_addr,
        });
    }
    // The seed serves until the bench process exits.
    std::thread::spawn(move || {
        loop {
            let _ = seed.serve_once();
        }
    });

    let session = runtime.block_on(async {
        DhtSession::bind(SessionConfig::new(NodeId::from_bytes([0x42; 20])))
            .await
            .expect("session binds")
    });
    runtime
        .block_on(session.bootstrap(&[seed_addr]))
        .expect("bootstrap converges");
    let target = NodeId::from_bytes([0x7E; 20]);
    c.bench_function("session/lookup/17-candidates-alpha3", |b| {
        b.to_async(&runtime).iter(|| async {
            session
                .lookup(std::hint::black_box(target))
                .await
                .expect("lookup converges")
        });
    });
}

/// The async half: one swarm announce, end to end, over loopback UDP —
/// the `get_peers` token walk plus one `announce_peer` per responder.
fn bench_swarm_announce(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("bench runtime");
    // The same seed fan-out the lookup bench uses: 16 contacts, one live
    // socket, so every round is a real datagram round-trip and every
    // responder issues a token the announce can echo back.
    let mut seed = DhtNode::bind(NodeId::from_bytes([0x11; 20]), Duration::from_millis(50))
        .expect("seed binds");
    let seed_addr = seed.local_addr().expect("seed addr");
    for index in 0_u8..16 {
        let mut bytes = [0_u8; 20];
        bytes[0] = 0x20_u8.saturating_add(index);
        seed.table_mut().insert(Contact {
            id: NodeId::from_bytes(bytes),
            addr: seed_addr,
        });
    }
    // The seed serves until the bench process exits.
    std::thread::spawn(move || {
        loop {
            let _ = seed.serve_once();
        }
    });

    let session = runtime.block_on(async {
        DhtSession::bind(SessionConfig::new(NodeId::from_bytes([0x42; 20])))
            .await
            .expect("session binds")
    });
    runtime
        .block_on(session.bootstrap(&[seed_addr]))
        .expect("bootstrap converges");
    let info_hash = [0xAB_u8; 20];
    c.bench_function("session/announce/17-candidates-alpha3", |b| {
        b.to_async(&runtime).iter(|| async {
            session
                .announce(std::hint::black_box(&info_hash), 6_881)
                .await
                .expect("announce lands")
        });
    });
}

criterion_group!(
    benches,
    bench_state_candidates,
    bench_iterative_lookup,
    bench_swarm_announce
);
criterion_main!(benches);
