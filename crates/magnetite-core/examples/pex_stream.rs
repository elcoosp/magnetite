//! Consumer example: full-duplex peer exchange over the stream session.
//!
//! The PEX story used to be half-duplex at the session edge: the pump
//! routed the *peer's* extended handshake and `ut_pex` deltas into
//! [`SessionEvent::PeersDiscovered`], but the session wrote only
//! auto-planned requests and auto-served pieces, so our own handshake and
//! deltas had no way out. The send seam closes that: both sessions below
//! advertise `ut_pex` at their own negotiated ids, compose deltas from
//! their rosters with [`PexLedger`], and discover each other's peers —
//! over one real TCP loopback pair, no fake peers.
//!
//! Run it with spans visible:
//!
//! ```console
//! $ cargo run -p magnetite-core --features stream --example pex_stream
//! ```

use std::borrow::Cow;
use std::net::SocketAddr;

use magnetite_core::peer_wire::Message;
use magnetite_core::pex::{ExtHandshake, PexFlags, PexLedger, PexPeer};
use magnetite_core::session::SessionEvent;
use magnetite_core::session_stream::{StepEvent, StreamConfig, StreamSession};
use tokio::net::TcpStream;

/// The demo's roster: what "alice" has connected to and gossips about.
fn roster(addr: SocketAddr) -> Vec<PexPeer> {
    vec![PexPeer {
        addr,
        flags: PexFlags(0x04), // supports uTP
    }]
}

#[tokio::main]
async fn main() -> Result<(), magnetite_core::Error> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // A fixed infohash keeps the demo on the PEX path: no torrent bytes
    // are exchanged, only the extended frames.
    let info_hash = magnetite_core::infohash::InfoHash::from_bytes([0x2A; 20]);
    let digests: &'static [u8] = Box::leak(vec![0_u8; 20].into_boxed_slice());
    let config = StreamConfig::new(digests, 1, 16_384, 16_384);

    // One real TCP loopback pair; both BEP 10 handshakes drive concurrently.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    // Connect and accept race on purpose: either may finish first.
    let (accepted, outbound) = tokio::join!(listener.accept(), TcpStream::connect(addr));
    let (out_r, out_w) = outbound?.into_split();
    let (in_r, in_w) = accepted?.0.into_split();
    let alice_hs =
        StreamSession::handshake(in_r, in_w, info_hash, *b"-qB4550-alice1234567", &config);
    let bob_hs =
        StreamSession::handshake(out_r, out_w, info_hash, *b"-qB4550-bobb12345678", &config);
    let (alice_hs, bob_hs) = tokio::join!(alice_hs, bob_hs);
    let (mut alice, mut bob) = (alice_hs?, bob_hs?);
    println!("handshakes exchanged over {addr}");

    // Each side advertises `ut_pex` at its own negotiated id (each side
    // picks its own `m` table; the ids need not match).
    let (alice_id, bob_id) = (5_u8, 7_u8);
    for (session, id) in [(&mut alice, alice_id), (&mut bob, bob_id)] {
        session
            .send_message(&Message::Extended {
                ext_id: 0,
                payload: Cow::Owned(ExtHandshake::advertising_pex(id).encode()),
            })
            .await?;
    }

    // Each side gossips its roster through the ledger's delta rules: the
    // first message carries the full roster.
    let discovered = "203.0.113.7:6881"
        .parse::<SocketAddr>()
        .expect("a valid demo address");
    let mut alice_ledger = PexLedger::new();
    let mut bob_ledger = PexLedger::new();
    alice
        .send_message(&Message::Extended {
            ext_id: alice_id,
            payload: Cow::Owned(alice_ledger.delta(roster(discovered)).encode()),
        })
        .await?;
    bob.send_message(&Message::Extended {
        ext_id: bob_id,
        payload: Cow::Owned(bob_ledger.delta(roster(discovered)).encode()),
    })
    .await?;

    // One step routes one frame: handshakes first, deltas after.
    for side in ["bob", "alice"] {
        let session = if side == "bob" { &mut bob } else { &mut alice };
        match session.step(|_, _, _| None).await? {
            StepEvent::Routed {
                event: SessionEvent::ExtendedHandshake { ut_pex_id, .. },
                ..
            } => println!("{side}: peer advertised ut_pex at id {ut_pex_id:?}"),
            other => println!("{side}: unexpected step {other:?}"),
        }
    }
    for side in ["bob", "alice"] {
        let session = if side == "bob" { &mut bob } else { &mut alice };
        match session.step(|_, _, _| None).await? {
            StepEvent::Routed {
                event: SessionEvent::PeersDiscovered { added, .. },
                ..
            } => println!("{side}: discovered peers {added:?}"),
            other => println!("{side}: unexpected step {other:?}"),
        }
    }
    Ok(())
}
