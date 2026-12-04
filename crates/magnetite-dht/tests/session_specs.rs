//! Plan-fidelity specs for the async DHT session engine.
//!
//! `ARCHITECTURE.md` §9, the **M2** row, pins the acceptance criterion this
//! file tests:
//!
//! > **M2** | DHT (BEP 5), PEX, uTP (BEP 29) | `magnetite-dht` crate; session
//! > state machine behind `&self` + internal tasks.
//!
//! The crate's own groundwork docs narrow the async half to three named
//! capabilities: *iterative lookups, bootstrap, table refresh* (see the
//! `magnetite-dht` crate root and the `node` module header, which calls the
//! blocking node "the testable substrate" the session pumps). The specs
//! below pin exactly those: a [`DhtSession`] whose state lives behind
//! `&self` while internal `tokio` tasks answer queries, drive alpha-concurrent
//! iterative lookups, bootstrap from seed nodes, and refresh stale buckets.
//!
//! Every peer in these specs is a real blocking [`DhtNode`] on a thread, so
//! the session is exercised over actual loopback UDP datagrams.
//!
//! The announce specs pin the last leg of the **M2** row's BEP 5 loop on the
//! async engine — the one the blocking [`DhtNode`] already has as
//! `announce_peer`: a `get_peers` walk collects the announce tokens, the
//! `announce_peer` queries echo them, and the stored claim comes back to a
//! fresh `get_peers` (`ARCHITECTURE.md` §9, **M2**: *"DHT (BEP 5), PEX, uTP
//! (BEP 29) — session state machine behind `&self` + internal tasks"*; the
//! blocking engine's `node::DhtNode::announce_peer` is the reference
//! implementation the session must match).

#![cfg(feature = "session")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use magnetite_dht::contact::Contact;
use magnetite_dht::node::DhtNode;
use magnetite_dht::node_id::NodeId;
use magnetite_dht::session::{DhtSession, SessionConfig};

/// A blocking seed node serving loopback datagrams until stopped.
struct Seed {
    addr: SocketAddr,
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<JoinHandle<DhtNode>>,
}

impl Seed {
    /// Binds a node with `id_byte` as its id, pre-seeds its table with
    /// `contacts`, optionally pre-announces `(info_hash, peer)` into its
    /// store, and serves until [`Seed::stop_serving`].
    fn spawn(
        id_byte: u8,
        contacts: &[Contact],
        announced: Option<(&[u8; 20], SocketAddr)>,
    ) -> Self {
        let mut node = DhtNode::bind(NodeId::from_bytes([id_byte; 20]), Duration::from_millis(25))
            .expect("seed node binds");
        for contact in contacts {
            node.table_mut().insert(contact.clone());
        }
        if let Some((info_hash, peer)) = announced {
            node.store_mut().announce(info_hash, peer);
        }
        // The node binds the `0.0.0.0` wildcard, so `local_addr` reports an
        // unspecified host that is only routable on Linux; retarget the same
        // port on loopback so seeds are reachable on every platform.
        let addr = SocketAddr::from((
            [127, 0, 0, 1],
            node.local_addr().expect("seed local addr").port(),
        ));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = stop.clone();
        let handle = std::thread::spawn(move || {
            while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = node.serve_once();
            }
            node
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    /// Signals the serve loop to end and joins the node back.
    fn stop_serving(mut self) -> DhtNode {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        self.handle
            .take()
            .expect("seed thread handle")
            .join()
            .expect("seed thread ends")
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// A contact on loopback with `id_byte` as its node id and `port` as the
/// (possibly unbound) endpoint.
fn contact(id_byte: u8, port: u16) -> Contact {
    Contact {
        id: NodeId::from_bytes([id_byte; 20]),
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
    }
}

/// A session with short timeouts so hostile/silent peers fail fast.
fn session_config() -> SessionConfig {
    let mut config = SessionConfig::new(NodeId::from_bytes([0x42; 20]));
    config.request_timeout = Duration::from_millis(400);
    config.refresh_interval = Duration::from_millis(150);
    config
}

#[tokio::test]
async fn the_session_answers_queries_and_records_its_peer() {
    let session = DhtSession::bind(session_config())
        .await
        .expect("session binds");
    let seed = Seed::spawn(0x11, &[], None);
    // The ping is a blocking client call: run it off the test thread so
    // the current-thread runtime keeps polling the session's responder.
    // The session binds the `0.0.0.0` wildcard; retarget its reported port on
    // loopback so the blocking ping reaches it on every platform.
    let session_addr = SocketAddr::from((
        [127, 0, 0, 1],
        session.local_addr().expect("session addr").port(),
    ));
    let pinged = tokio::task::spawn_blocking(move || seed.stop_serving().ping(session_addr))
        .await
        .expect("ping thread runs")
        .expect("the session answers the ping");
    assert_eq!(
        pinged,
        session.self_id(),
        "the pong carries the session's id"
    );
    let stats = session.stats();
    assert_eq!(stats.queries_answered, 1, "one query was served");
    assert_eq!(stats.table_len, 1, "the asker is a table contact");
    assert!(stats.occupied_buckets >= 1);
}

#[tokio::test]
async fn bootstrap_iteratively_fills_the_table_beyond_the_seeds() {
    // The near seed knows a live far seed; the session only knows the
    // near seed. The self-lookup must pull the far seed out of the near
    // seed's `find_node` reply — a contact the session never spoke to
    // directly.
    let seed_far = Seed::spawn(0x22, &[], None);
    let seed_near = Seed::spawn(0x11, &[contact(0x22, seed_far.addr.port())], None);
    let session = DhtSession::bind(session_config())
        .await
        .expect("session binds");
    let table_len = session
        .bootstrap(&[seed_near.addr])
        .await
        .expect("bootstrap succeeds");
    assert!(
        table_len >= 2,
        "seed plus at least one pulled contact, got {table_len}"
    );
    let known: Vec<NodeId> = session.table_contacts().into_iter().map(|c| c.id).collect();
    assert!(
        known.contains(&NodeId::from_bytes([0x22; 20])),
        "the session table learned the seed's neighbor: {known:?}"
    );
}

#[tokio::test]
async fn iterative_lookup_discovers_contacts_only_reachable_through_peers() {
    // Chain: the seed 0x11 knows 0x22, and 0x22 knows 0x33. The session
    // only bootstraps against 0x11, so 0x33 can only surface through two
    // lookup rounds — the alpha-concurrent iteration the plan row names.
    let seed_far = Seed::spawn(0x33, &[], None);
    let seed_mid = Seed::spawn(0x22, &[contact(0x33, seed_far.addr.port())], None);
    let seed_near = Seed::spawn(0x11, &[contact(0x22, seed_mid.addr.port())], None);
    let session = DhtSession::bind(session_config())
        .await
        .expect("session binds");
    session
        .bootstrap(&[seed_near.addr])
        .await
        .expect("bootstrap succeeds");
    let closest = session
        .lookup(NodeId::from_bytes([0x33; 20]))
        .await
        .expect("the lookup converges");
    let ids: Vec<NodeId> = closest.iter().map(|c| c.id).collect();
    assert!(
        ids.contains(&NodeId::from_bytes([0x33; 20])),
        "the farthest node in the chain is discovered: {ids:?}"
    );
    assert_eq!(
        ids.first(),
        Some(&NodeId::from_bytes([0x33; 20])),
        "the closest responder ranks first"
    );
    let stats = session.stats();
    assert!(
        stats.table_len >= 3,
        "all three chain nodes are table contacts, table is {}",
        stats.table_len
    );
    drop(seed_near.stop_serving());
    drop(seed_mid.stop_serving());
    drop(seed_far.stop_serving());
}

#[tokio::test]
async fn peers_for_drains_stored_endpoints_from_get_peers_replies() {
    let announced_peer = SocketAddr::from(([127, 0, 0, 1], 6_889));
    let info_hash = [0xAB_u8; 20];
    let seed = Seed::spawn(0x11, &[], Some((&info_hash, announced_peer)));
    let seed_addr = seed.addr;
    let session = DhtSession::bind(session_config())
        .await
        .expect("session binds");
    session
        .bootstrap(&[seed_addr])
        .await
        .expect("bootstrap succeeds");
    let peers = session
        .peers_for(&info_hash)
        .await
        .expect("the swarm is asked");
    assert_eq!(peers, vec![announced_peer]);
    seed.stop_serving();
}

#[tokio::test]
async fn refresh_once_probes_stale_buckets() {
    // The internal refresher is disabled for this pin (a zero interval
    // skips the task), so `refresh_once` is exactly one cycle: the probe
    // lookups run only when this test asks for them.
    let mut config = session_config();
    config.refresh_interval = Duration::ZERO;
    let seed = Seed::spawn(0x11, &[contact(0x22, 6_882)], None);
    let seed_addr = seed.addr;
    let session = DhtSession::bind(config).await.expect("session binds");
    session
        .bootstrap(&[seed_addr])
        .await
        .expect("bootstrap succeeds");
    // A zero budget ages every occupied bucket out immediately.
    let refreshed = session.refresh_once().await.expect("the cycle runs");
    assert!(refreshed >= 1, "at least one stale bucket was probed");
    let stats = session.stats();
    assert_eq!(stats.refresh_cycles, 1, "exactly one cycle ran");
    assert!(
        stats.lookups_run >= 2,
        "bootstrap plus the probe lookups, got {}",
        stats.lookups_run
    );
    seed.stop_serving();
}

#[tokio::test]
async fn bootstrap_without_a_responding_seed_is_a_typed_error() {
    let session = DhtSession::bind(session_config())
        .await
        .expect("session binds");
    // A bound socket nobody serves: the ping times out inside the session.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("silent socket binds");
    let addr = silent.local_addr().expect("silent addr");
    let err = session
        .bootstrap(&[addr])
        .await
        .expect_err("no seed answered");
    assert!(
        err.to_string().contains("no seed"),
        "the error names the failed bootstrap: {err}"
    );
}

#[tokio::test]
async fn announce_claims_the_endpoint_and_a_fresh_peer_discovers_it() {
    const TORRENT_PORT: u16 = 6_881;
    let info_hash = [0xAB_u8; 20];
    // The full BEP 5 loop over the async engine: the session walks the
    // swarm with `get_peers` (collecting every responder's announce token),
    // echoes each token back in `announce_peer`, and a fresh session's
    // `get_peers` later returns the claimed endpoint — exactly the flow the
    // blocking `DhtNode::announce_peer` gives embedders today.
    let seed_far = Seed::spawn(0x22, &[], None);
    let seed_near = Seed::spawn(0x11, &[contact(0x22, seed_far.addr.port())], None);
    let session = DhtSession::bind(session_config())
        .await
        .expect("session binds");
    session
        .bootstrap(&[seed_near.addr])
        .await
        .expect("bootstrap succeeds");

    let outcome = session
        .announce(&info_hash, TORRENT_PORT)
        .await
        .expect("the announce lands");
    assert_eq!(outcome.info_hash, info_hash, "the outcome names the swarm");
    let accepted_ids: Vec<NodeId> = outcome.accepted.iter().map(|c| c.id).collect();
    assert!(
        accepted_ids.contains(&NodeId::from_bytes([0x11; 20])),
        "the near seed accepted the claim: {accepted_ids:?}"
    );
    assert!(
        accepted_ids.contains(&NodeId::from_bytes([0x22; 20])),
        "the far seed accepted the claim: {accepted_ids:?}"
    );
    assert!(
        outcome.missed.is_empty(),
        "every responder confirmed the claim: {:?}",
        outcome.missed
    );
    let stats = session.stats();
    assert_eq!(stats.announces_run, 1, "the announce is counted");

    // The claim is on the seeds: a fresh session drains it with get_peers.
    let leech = DhtSession::bind(session_config())
        .await
        .expect("leech session binds");
    leech
        .bootstrap(&[seed_near.addr])
        .await
        .expect("leech bootstrap succeeds");
    let peers = leech
        .peers_for(&info_hash)
        .await
        .expect("the swarm is asked");
    assert_eq!(
        peers,
        vec![SocketAddr::from(([127, 0, 0, 1], TORRENT_PORT))],
        "the announced endpoint came back through the swarm"
    );

    // Belt and braces: the seeds' own stores hold the claim.
    let near = seed_near.stop_serving();
    let far = seed_far.stop_serving();
    for (id, node) in [("near", near), ("far", far)] {
        let stored = node.store().peers(&info_hash);
        assert_eq!(
            stored,
            vec![SocketAddr::from(([127, 0, 0, 1], TORRENT_PORT))],
            "the {id} seed stored the announced endpoint"
        );
    }
}

#[tokio::test]
async fn announce_without_any_responding_node_is_a_typed_error() {
    let session = DhtSession::bind(session_config())
        .await
        .expect("session binds");
    let info_hash = [0xCD_u8; 20];
    let err = session
        .announce(&info_hash, 6_881)
        .await
        .expect_err("no node responded to the walk");
    assert!(
        err.to_string().contains("announce"),
        "the error names the failed announce: {err}"
    );
}
