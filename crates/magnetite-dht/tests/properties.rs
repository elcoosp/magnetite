//! Property and end-to-end specs for the BEP 5 DHT groundwork.
//!
//! The first spec pins the plan's acceptance criterion verbatim:
//! `ARCHITECTURE.md` §9, the **M2** row:
//!
//! > **M2** | DHT (BEP 5), PEX, uTP (BEP 29) | `magnetite-dht` crate; session
//! > state machine behind `&self` + internal tasks.
//!
//! The pinned spec drives a real BEP 5 introduction over loopback UDP —
//! ping → `find_node` → `get_peers` (token) → `announce_peer` → `get_peers`
//! (values) — between two blocking [`DhtNode`]s, proving the crate named by
//! the plan exists and speaks the protocol end-to-end. The properties then
//! prove the codec round-trips and that arbitrary datagrams never panic.
//!
//! The generators are not local: every `arb_*` strategy comes from the
//! shared `magnetite-strategies` crate, the exact definitions the `fuzz/`
//! targets import. That is the **M4** row's acceptance criterion —
//!
//! > Library API hardening, fuzzing in CI (`cargo-fuzz`), semver checks |
//! > Fuzz targets derived from `tests/properties.rs` strategies.
//!
//! — one source, two consumers: this suite and the `krpc_datagrams` fuzz
//! target draw the same legal KRPC shapes, so nothing drifts between the
//! property suite and the fuzzer.

use std::net::SocketAddr;
use std::str::FromStr as _;
use std::thread;
use std::time::Duration;

use proptest::prelude::*;

use magnetite_dht::contact::{
    COMPACT_V4_LEN, COMPACT_V6_LEN, Contact, parse_compact_nodes_v4, parse_compact_nodes_v6,
};
use magnetite_dht::krpc::{Message, Method};
use magnetite_dht::node::DhtNode;
use magnetite_dht::node_id::NodeId;
use magnetite_dht::table::KBUCKET_SIZE;
use magnetite_strategies::dht::{
    arb_compact_contacts_v4, arb_compact_contacts_v6, arb_krpc_message, arb_node_id,
};

/// Spawns `node` to answer exactly `events` datagrams on its socket and
/// hands the node back for inspection afterwards.
fn serve_n(mut node: DhtNode, events: usize) -> thread::JoinHandle<DhtNode> {
    thread::spawn(move || {
        for _ in 0..events {
            node.serve_once()
                .expect("the served datagram is answered, not dropped");
        }
        node
    })
}

/// Plan-fidelity pin: the `magnetite-dht` crate speaks BEP 5 end-to-end.
/// This spec pins `ARCHITECTURE.md` §9, the **M2** row (DHT, first-listed
/// sub-item of the milestone), by driving the full introduction flow the
/// protocol demands over loopback UDP:
///
/// ping → `find_node` → `get_peers` (token) → `announce_peer` (token echo) →
/// `get_peers` (values), with both routing tables recording the counterpart
/// contact exactly like a Kademlia node answers.
#[test]
fn loopback_pair_completes_the_bep5_introduction_and_announce_flow() {
    let timeout = Duration::from_secs(5);
    let a = DhtNode::bind(NodeId::from_bytes([0xAA; 20]), timeout).expect("node A binds");
    let b = DhtNode::bind(NodeId::from_bytes([0xBB; 20]), timeout).expect("node B binds");
    // Addresses and ids are captured before the nodes move into the serving
    // threads below. The nodes bind the `0.0.0.0` wildcard, so `local_addr`
    // reports an unspecified host that is only routable on Linux; retarget the
    // same port on loopback so the datagrams are deliverable everywhere.
    let loopback = |addr: SocketAddr| SocketAddr::from(([127, 0, 0, 1], addr.port()));
    let a_addr = loopback(a.local_addr().expect("bound socket"));
    let b_addr = loopback(b.local_addr().expect("bound socket"));
    let a_id = a.self_id();
    let b_id = b.self_id();
    let info_hash = [0x42_u8; 20];

    // 1. A pings B: the pong carries B's id, and B records A as a contact.
    let server = serve_n(b, 1);
    let pong = a.ping(b_addr).expect("pong");
    assert_eq!(pong, b_id);
    let b = server.join().expect("server thread");
    assert_eq!(b.table().len(), 1, "B learned A from the ping");

    // 2. B pings A: now A's table holds B too, so A can answer find_node.
    let server = serve_n(a, 1);
    let pong = b.ping(a_addr).expect("pong");
    assert_eq!(pong, a_id);
    let a = server.join().expect("server thread");
    assert_eq!(a.table().len(), 1, "A learned B from the ping");

    // 3. B find_nodes A for B's own id: A answers with its closest contacts,
    //    which include B itself.
    let target = b_id;
    let server = serve_n(a, 1);
    let contacts = b.find_node(a_addr, &target).expect("find_node reply");
    let a = server.join().expect("server thread");
    assert!(
        contacts.iter().any(|contact| contact.id == target),
        "A's neighbors for a target near B must include B, got {contacts:?}"
    );

    // 4. B get_peers on A: A hands out a rotating announce token.
    let server = serve_n(a, 1);
    let reply = b.get_peers(a_addr, &info_hash).expect("get_peers reply");
    let a = server.join().expect("server thread");
    assert!(!reply.token.is_empty(), "A must issue a token");

    // 5. Announcing with the wrong token is refused as a KRPC 203 protocol
    //    error — data, not a crash.
    let server = serve_n(a, 1);
    let err = b
        .announce_peer(a_addr, &info_hash, 6_881, b"bogus!")
        .expect_err("a bad token must be refused");
    let a = server.join().expect("server thread");
    assert!(
        err.to_string().contains("203"),
        "the KRPC protocol error code must surface: {err}"
    );

    // 6. Announcing with the right token records B's claim with A.
    let server = serve_n(a, 1);
    b.announce_peer(a_addr, &info_hash, 6_881, &reply.token)
        .expect("announce accepted");
    let a = server.join().expect("server thread");

    // 7. A fresh get_peers returns B's announced endpoint in `values`.
    let server = serve_n(a, 1);
    let reply = b
        .get_peers(a_addr, &info_hash)
        .expect("second get_peers reply");
    let a = server.join().expect("server thread");
    assert_eq!(
        reply.values,
        vec![SocketAddr::from(([127, 0, 0, 1], 6_881))],
        "the announced endpoint must come back in values"
    );
    assert_eq!(a.store().len(), 1, "the peer store holds one swarm entry");

    // 8. An unknown method is answered with KRPC error 204 (method unknown):
    //    the raw datagram goes in, the typed error reply comes back.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe binds");
    let server = serve_n(a, 1);
    let datagram = b"d1:q3:foo1:t2:zz1:y1:qe";
    probe
        .send_to(datagram, a_addr)
        .expect("probe datagram sent");
    let mut buf = [0_u8; 128];
    let (n, _) = probe.recv_from(&mut buf).expect("the 204 reply comes back");
    let _ = server.join().expect("server thread");
    let parsed = magnetite_dht::krpc::parse(&buf[..n]).expect("the reply parses");
    assert!(
        matches!(parsed, Message::Error { code: 204, .. }),
        "unknown methods must answer KRPC 204, got {parsed:?}"
    );
}

/// An unknown method query parses (so the node can answer 204 with the
/// caller's transaction id) and an unparseable datagram is typed data.
#[test]
fn unknown_methods_parse_and_garbage_is_typed_data() {
    let parsed = magnetite_dht::krpc::parse(b"d1:q8:impolite1:t2:ab1:y1:qe").expect("parses");
    match parsed {
        Message::Query {
            method: Method::Unknown(name),
            ..
        } => assert_eq!(&*name, "impolite"),
        other => panic!("expected an unknown-method query, got {other:?}"),
    }
    let err = match magnetite_dht::krpc::parse(b"not bencode at all") {
        Err(err) => err,
        Ok(other) => panic!("garbage must be typed data, got {other:?}"),
    };
    let rendered = err.to_string();
    assert!(
        rendered.contains("bencode") || rendered.contains("dht"),
        "garbage names its taxonomy variant: {err}"
    );
}

/// The KRPC codec round-trips every message shape it parses: queries over
/// every method the strategy picks (known four plus the lenient unknown
/// name), responses with every optional field family, and error replies.
/// The strategy is the shared `arb_krpc_message` — the exact definition the
/// `krpc_datagrams` fuzz target draws (the M4 row's "fuzz targets derived
/// from `tests/properties.rs` strategies").
#[test]
fn krpc_messages_round_trip() {
    proptest!(|(message in arb_krpc_message())| {
        let wire = message
            .encode_to_vec()
            .expect("a valid message always encodes");
        let parsed = magnetite_dht::krpc::parse(&wire)
            .expect("the canonical encoding always parses");
        prop_assert_eq!(parsed.into_owned(), message);
    });
}

/// Arbitrary and truncated datagrams never panic: adversarial input is
/// data, not a crash (the house rule every edge of the stack pins).
#[test]
fn krpc_datagrams_never_panic() {
    proptest!(|(input in proptest::collection::vec(any::<u8>(), 0..512))| {
        let _ = magnetite_dht::krpc::parse(&input);
        if !input.is_empty() {
            let _ = magnetite_dht::krpc::parse(&input[..input.len() - 1]);
        }
    });
}

/// Compact node-info entries round-trip byte-exactly in the BEP 5 wire
/// order: 20 id bytes, then 4 address bytes, then 2 port bytes. The
/// contacts come from the shared `arb_compact_contacts_v4` strategy — the
/// same definition the fuzz surface draws.
#[test]
fn compact_nodes_round_trip() {
    proptest!(|(contacts in arb_compact_contacts_v4())| {
        let mut wire = Vec::new();
        for contact in &contacts {
            wire.extend_from_slice(&magnetite_dht::contact::encode_compact_node(contact).expect("v4 encodes"));
        }
        let parsed = parse_compact_nodes_v4(&wire).expect("26-byte entries parse");
        prop_assert_eq!(parsed, contacts);
    });
}

/// The dual-stack half of the same contract: 20 id bytes, then 16 address
/// bytes, then 2 port bytes — the `nodes6` stride BEP 5 pins, exercised
/// through the shared `arb_compact_contacts_v6` strategy the codec's
/// `values6`/`nodes6` fields ride.
#[test]
fn compact_nodes_v6_round_trip() {
    proptest!(|(contacts in arb_compact_contacts_v6())| {
        let mut wire = Vec::new();
        for contact in &contacts {
            let entry = magnetite_dht::contact::encode_compact_node(contact).expect("v6 encodes");
            assert_eq!(entry.len(), COMPACT_V6_LEN, "the IPv6 stride is pinned");
            wire.extend_from_slice(&entry);
        }
        let parsed = parse_compact_nodes_v6(&wire).expect("38-byte entries parse");
        prop_assert_eq!(parsed, contacts);
    });
}

/// The routing table answers `closest_to` with the true K nearest contacts,
/// checked against a brute-force XOR sort.
#[test]
fn table_closest_are_the_true_nearest() {
    proptest!(|(seeds in proptest::collection::vec(any::<u64>(), 1..64), target in arb_node_id(), k in 1_usize..=KBUCKET_SIZE)| {
        let mut seen = std::collections::HashSet::new();
        let mut table = magnetite_dht::table::RoutingTable::new(NodeId::from_bytes([0x11; 20]));
        let mut contacts = Vec::new();
        for (i, seed) in seeds.iter().enumerate() {
            let mut bytes = [0_u8; 20];
            bytes[0..8].copy_from_slice(&seed.to_be_bytes());
            bytes[0] = u8::try_from(i).unwrap_or(0);
            let id = NodeId::from_bytes(bytes);
            if seen.insert(id) {
                let port = u16::try_from(1024 + i).unwrap_or(1024);
                let contact = Contact { id, addr: SocketAddr::from(([127, 0, 0, 1], port)) };
                let outcome = table.insert(contact.clone());
                // The brute-force reference only sees contacts the table
                // actually holds: a K-bucket at capacity refuses a candidate.
                if !matches!(outcome, magnetite_dht::table::InsertOutcome::BucketFull(_)) {
                    contacts.push(contact);
                }
            }
        }
        let got = table.closest_to(&target, k);
        let mut by_distance = contacts;
        by_distance.sort_by(|left, right| {
            left.id.distance(&target).cmp(&right.id.distance(&target))
        });
        let want: Vec<Contact> = by_distance.into_iter().take(k).collect();
        prop_assert_eq!(got, want);
    });
}

/// The pinned compact entry length: 20 id bytes + 4 IPv4 bytes + 2 port
/// bytes, checked against the constant the parser enforces.
#[test]
fn compact_v4_entry_is_twenty_six_bytes() {
    assert_eq!(COMPACT_V4_LEN, 26);
    let contact = Contact {
        id: NodeId::from_bytes([0xAB; 20]),
        addr: SocketAddr::from_str("192.0.2.7:6881").expect("parses"),
    };
    let wire = magnetite_dht::contact::encode_compact_node(&contact).expect("v4 encodes");
    assert_eq!(wire.len(), COMPACT_V4_LEN);
    assert_eq!(&wire[..4], &[0xAB; 4], "the id leads the entry");
    assert_eq!(
        &wire[20..],
        &[192, 0, 2, 7, 0x1a, 0xe1],
        "ip then port close it"
    );
}
