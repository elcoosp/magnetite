//! Consumer demo: the async session engine completes the BEP 5 swarm loop —
//! bootstrap, the `get_peers` token walk, and the `announce_peer` echo that
//! claims this endpoint in the swarm's peer stores, which a fresh session
//! then drains with `peers_for`.
//!
//! Run it with:
//!
//! ```console
//! $ cargo run -p magnetite-dht --features session --example dht_announce
//! ```

use std::time::Duration;

use magnetite_core::Error;
use magnetite_dht::contact::Contact;
use magnetite_dht::node::DhtNode;
use magnetite_dht::node_id::NodeId;
use magnetite_dht::session::{DhtSession, SessionConfig};

#[tokio::main]
async fn main() -> Result<(), Error> {
    const INFO_HASH: [u8; 20] = [0xAB_u8; 20];
    const TORRENT_PORT: u16 = 6_881;
    // The swarm: seed 0x22 is only reachable through seed 0x11 — the
    // bootstrap's self-lookup has to walk there.
    let mut seed_far = DhtNode::bind(NodeId::from_bytes([0x22; 20]), Duration::from_millis(25))?;
    let far_addr = seed_far.local_addr()?;
    let mut seed_near = DhtNode::bind(NodeId::from_bytes([0x11; 20]), Duration::from_millis(25))?;
    seed_near.table_mut().insert(Contact {
        id: NodeId::from_bytes([0x22; 20]),
        addr: far_addr,
    });
    let near_addr = seed_near.local_addr()?;
    // Both seeds serve until the demo exits.
    std::thread::spawn(move || {
        loop {
            let _ = seed_near.serve_once();
        }
    });
    std::thread::spawn(move || {
        loop {
            let _ = seed_far.serve_once();
        }
    });

    // The seeder session: state machine behind `&self`, internal tasks
    // answering queries while the caller drives the announce loop.
    let session = DhtSession::bind(SessionConfig::new(NodeId::from_bytes([0x42; 20]))).await?;
    let table_len = session.bootstrap(&[near_addr]).await?;
    println!("bootstrap done: {table_len} contacts in the table");

    // The announce: the get_peers walk collects every responder's token,
    // the announce_peer queries echo them back, and the swarm's peer
    // stores now list this endpoint on the torrent port.
    let outcome = session.announce(&INFO_HASH, TORRENT_PORT).await?;
    println!(
        "announce for swarm 0xab…: {} accepted, {} missed",
        outcome.accepted.len(),
        outcome.missed.len()
    );

    // A fresh leech session discovers the claim through get_peers alone.
    let leech = DhtSession::bind(SessionConfig::new(NodeId::from_bytes([0x7E; 20]))).await?;
    leech.bootstrap(&[near_addr]).await?;
    let peers = leech.peers_for(&INFO_HASH).await?;
    println!("leech peers_for: {peers:?}");

    let stats = session.stats();
    println!(
        "session stats: {} contacts, {} queries answered, {} lookups run, \
         {} announces run",
        stats.table_len, stats.queries_answered, stats.lookups_run, stats.announces_run
    );
    Ok(())
}
