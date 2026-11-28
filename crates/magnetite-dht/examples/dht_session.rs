//! Consumer demo: the async session engine bootstraps from two seed nodes,
//! discovers the second seed through the first (the iterative lookup at
//! work), drains a swarm endpoint via `get_peers`, and prints the session
//! stats.
//!
//! Run it with:
//!
//! ```console
//! $ cargo run -p magnetite-dht --features session --example dht_session
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use magnetite_core::Error;
use magnetite_dht::contact::Contact;
use magnetite_dht::node::DhtNode;
use magnetite_dht::node_id::NodeId;
use magnetite_dht::session::{DhtSession, SessionConfig};

#[tokio::main]
async fn main() -> Result<(), Error> {
    // The swarm: seed 0x22 is only reachable through seed 0x11 — the
    // bootstrap's self-lookup has to walk there.
    let mut seed_far = DhtNode::bind(NodeId::from_bytes([0x22; 20]), Duration::from_millis(25))?;
    let far_addr = seed_far.local_addr()?;
    let mut seed_near = DhtNode::bind(NodeId::from_bytes([0x11; 20]), Duration::from_millis(25))?;
    seed_near.table_mut().insert(Contact {
        id: NodeId::from_bytes([0x22; 20]),
        addr: far_addr,
    });
    let announced_peer: SocketAddr = "127.0.0.1:6881".parse().expect("parses");
    seed_near
        .store_mut()
        .announce(&[0xAB_u8; 20], announced_peer);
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

    // The session: state machine behind `&self`, internal tasks answering
    // queries and refreshing buckets while the caller drives lookups.
    let session = DhtSession::bind(SessionConfig::new(NodeId::from_bytes([0x42; 20]))).await?;
    let table_len = session.bootstrap(&[near_addr]).await?;
    println!("bootstrap done: {table_len} contacts in the table");

    let closest = session.lookup(NodeId::from_bytes([0x22; 20])).await?;
    println!(
        "iterative lookup for 0x22: {} responders, closest id {}",
        closest.len(),
        closest
            .first()
            .map_or(String::new(), |contact| contact.id.to_string())
    );

    let peers = session.peers_for(&[0xAB_u8; 20]).await?;
    println!("swarm 0xab… endpoints: {peers:?}");

    let stats = session.stats();
    println!(
        "session stats: {} contacts, {} buckets occupied, {} queries answered, \
         {} lookups run, {} refresh cycles",
        stats.table_len,
        stats.occupied_buckets,
        stats.queries_answered,
        stats.lookups_run,
        stats.refresh_cycles
    );
    Ok(())
}
