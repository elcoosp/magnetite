//! Integration specs for the stream session's outbound send seam: the
//! half of the I/O edge that writes caller-composed frames — the pump's
//! `cancel_request` wire `Cancel`, a BEP 10 extended handshake, and BEP 11
//! `ut_pex` deltas — instead of only the auto-planned requests and
//! auto-served pieces `step` writes.
//!
//! Acceptance criterion (the asymmetry the outbound seam closes, flagged
//! in the pre-handoff reconciliation report): "the PEX seam is
//! receiver-side-complete on the session edge — `SessionPump::handle_extended`
//! arms `ut_pex_id()` and surfaces `PeersDiscovered` — while our own
//! outbound side exists only at the codec/ledger level for callers on raw
//! sockets; `StreamSession` exposes no outbound-frame API." The specs
//! therefore drive two real [`StreamSession`]s over a real `127.0.0.1` TCP
//! pair, in real time, and prove the full-duplex PEX story end to end:
//! our extended handshake arms the peer's negotiated id, our ledger delta
//! lands as the peer's discovered peers, and a pump-backed cancel releases
//! the pipeline and reaches the wire.

#![cfg(feature = "stream")]

use std::borrow::Cow;

use magnetite_core::downloader::PieceField;
use magnetite_core::infohash::InfoHash;
use magnetite_core::metainfo::TorrentBuilder;
use magnetite_core::peer_wire::Message;
use magnetite_core::pex::{ExtHandshake, PexFlags, PexLedger, PexPeer};
use magnetite_core::session::SessionEvent;
use magnetite_core::session_stream::{StreamConfig, StreamSession};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const PIECE_LEN: u32 = 16_384;
const PIECE_COUNT: u32 = 2;

/// The layout both sessions share: a real two-piece torrent built through
/// the metainfo builder, so the pump's verifier borrows genuine digests.
/// The digest table is leaked for the spec process's lifetime — `StreamConfig`
/// borrows the digests, and every spec's sessions share one allocation.
fn demo_setup() -> StreamConfig<'static> {
    let content: Vec<u8> = (0..u64::from(PIECE_LEN) * u64::from(PIECE_COUNT))
        .map(|position| u8::try_from(position % 251).unwrap_or(0))
        .collect();
    let built = TorrentBuilder::single_file("pex-demo.bin", PIECE_LEN, content)
        .build()
        .expect("the demo torrent builds");
    let table = built.metainfo.digest_table();
    let leaked: &'static [u8] = Box::leak(table.to_vec().into_boxed_slice());
    StreamConfig::new(
        leaked,
        PIECE_COUNT,
        PIECE_LEN,
        u64::from(PIECE_LEN) * u64::from(PIECE_COUNT),
    )
}

/// Two [`StreamSession`]s over one real TCP loopback pair, both BEP 10
/// handshakes driven concurrently (each side writes its handshake and
/// reads the peer's).
async fn session_pair<'a>(
    config: &'a StreamConfig<'_>,
) -> magnetite_core::Result<(
    StreamSession<'a, OwnedReadHalf, OwnedWriteHalf>,
    StreamSession<'a, OwnedReadHalf, OwnedWriteHalf>,
)> {
    // The handshake pins no payload: both sides just agree on one
    // infohash, so a fixed digest keeps the specs off the torrent path.
    let info_hash = InfoHash::from_bytes([0x42; 20]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    // Connect and accept race on purpose: either future may finish first,
    // and `join!` drives both on the spec's current-thread runtime.
    let (accepted, outbound) = tokio::join!(listener.accept(), TcpStream::connect(addr));
    let (inbound, _) = accepted?;
    let (out_r, out_w) = outbound?.into_split();
    let (in_r, in_w) = inbound.into_split();
    let alice_hs =
        StreamSession::handshake(in_r, in_w, info_hash, *b"-qB4550-alice1234567", config);
    let bob_hs =
        StreamSession::handshake(out_r, out_w, info_hash, *b"-qB4550-bobb12345678", config);
    let (alice, bob) = tokio::join!(alice_hs, bob_hs);
    Ok((alice?, bob?))
}

#[tokio::test]
async fn send_message_writes_a_frame_the_peer_routes() {
    let config = demo_setup();
    let (mut alice, mut bob) = session_pair(&config).await.expect("sessions connect");

    // Alice announces one piece she has; the frame must reach Bob's pump
    // through the send seam.
    alice
        .send_message(&Message::Have(1))
        .await
        .expect("the Have frame writes");
    let event = bob
        .step(|_index, _begin, _length| None)
        .await
        .expect("bob routes the frame");
    match event {
        magnetite_core::session_stream::StepEvent::Routed {
            event: SessionEvent::PeerHave { index },
            outbound,
        } => {
            assert_eq!(index, 1);
            let plan = outbound.expect("the Have arms requesting: the pump plans the block");
            assert_eq!((plan.index, plan.begin), (1, 0));
        }
        other => panic!("expected PeerHave, got {other:?}"),
    }
}

#[tokio::test]
async fn our_extended_handshake_arms_the_peer_negotiated_ut_pex_id() {
    let config = demo_setup();
    let (mut alice, mut bob) = session_pair(&config).await.expect("sessions connect");

    // Alice's own extended handshake — the message the receiver-side seam
    // could never send before — advertises `ut_pex` at id 5.
    let handshake = ExtHandshake::advertising_pex(5);
    alice
        .send_message(&Message::Extended {
            ext_id: 0,
            payload: Cow::Owned(handshake.encode()),
        })
        .await
        .expect("the extended handshake writes");

    let event = bob
        .step(|_index, _begin, _length| None)
        .await
        .expect("bob routes the handshake");
    match event {
        magnetite_core::session_stream::StepEvent::Routed {
            event: SessionEvent::ExtendedHandshake { client, ut_pex_id },
            ..
        } => {
            assert_eq!(ut_pex_id, Some(5), "the peer's m table arms bob's routing");
            assert_eq!(
                client, None,
                "the advertising handshake carries no v string"
            );
        }
        other => panic!("expected ExtendedHandshake, got {other:?}"),
    }
    assert_eq!(bob.pump().ut_pex_id(), Some(5));
}

#[tokio::test]
async fn a_pex_delta_from_our_ledger_lands_as_the_peer_discovered_peers() {
    let config = demo_setup();
    let (mut alice, mut bob) = session_pair(&config).await.expect("sessions connect");

    // Alice advertises her negotiated id, then sends one roster delta.
    let handshake = ExtHandshake::advertising_pex(5);
    alice
        .send_message(&Message::Extended {
            ext_id: 0,
            payload: Cow::Owned(handshake.encode()),
        })
        .await
        .expect("the extended handshake writes");
    let mut ledger = PexLedger::new();
    let candidate = PexPeer {
        addr: "203.0.113.7:6881".parse().expect("a valid SocketAddr"),
        flags: PexFlags(0),
    };
    let delta = ledger.delta([candidate]);
    assert_eq!(delta.added_count(), 1, "the first delta carries the roster");
    alice
        .send_message(&Message::Extended {
            ext_id: 5,
            payload: Cow::Owned(delta.encode()),
        })
        .await
        .expect("the ut_pex delta writes");

    // One step per frame: the queued handshake routes first.
    let event = bob
        .step(|_index, _begin, _length| None)
        .await
        .expect("bob routes the handshake");
    match event {
        magnetite_core::session_stream::StepEvent::Routed {
            event: SessionEvent::ExtendedHandshake { .. },
            ..
        } => {}
        other => panic!("expected the handshake step first, got {other:?}"),
    }
    let event = bob
        .step(|_index, _begin, _length| None)
        .await
        .expect("bob routes the delta");
    match event {
        magnetite_core::session_stream::StepEvent::Routed {
            event: SessionEvent::PeersDiscovered { added, dropped },
            ..
        } => {
            assert_eq!(added, vec![candidate]);
            assert_eq!(dropped, Vec::<std::net::SocketAddr>::new());
        }
        other => panic!("expected PeersDiscovered, got {other:?}"),
    }
}

#[tokio::test]
async fn cancel_request_releases_the_pipeline_and_writes_the_wire_cancel() {
    let config = demo_setup();
    let (mut alice, mut bob) = session_pair(&config).await.expect("sessions connect");

    // Bob claims piece 0; alice's pump plans a request in the same step.
    let mut bitfield = PieceField::new(PIECE_COUNT).expect("a two-piece field");
    bitfield.set_have(0).expect("piece 0 is in range");
    bob.send_message(&Message::Bitfield(Cow::Owned(bitfield.to_bitfield())))
        .await
        .expect("the bitfield writes");
    let event = alice
        .step(|_index, _begin, _length| None)
        .await
        .expect("alice routes the bitfield");
    let plan = match event {
        magnetite_core::session_stream::StepEvent::Routed {
            event: SessionEvent::PeerBitfield { .. },
            outbound,
        } => outbound.expect("an unchoked pump plans its first request"),
        other => panic!("expected PeerBitfield with an outbound plan, got {other:?}"),
    };
    // The pump-backed cancel releases the request and writes the wire
    // Cancel in one call.
    let sent = alice
        .cancel_request(plan.index, plan.begin)
        .await
        .expect("the cancel writes");
    assert!(
        sent,
        "the pipeline held the request, so the Cancel went out"
    );

    // Bob's pump first sees the auto-planned `Request` alice's step wrote
    // (one frame per step): the upload policy refuses it as data.
    let event = bob
        .step(|_index, _begin, _length| None)
        .await
        .expect("bob judges the inbound request");
    assert!(
        matches!(
            event,
            magnetite_core::session_stream::StepEvent::UploadJudged { served: false, .. }
        ),
        "the request precedes the cancel on the wire: {event:?}"
    );

    // Then the Cancel arrives and routes as bookkeeping.
    let event = bob
        .step(|_index, _begin, _length| None)
        .await
        .expect("bob routes the cancel");
    match event {
        magnetite_core::session_stream::StepEvent::Routed {
            event: SessionEvent::PeerCancel { index, begin },
            ..
        } => {
            assert_eq!((index, begin), (plan.index, plan.begin));
        }
        other => panic!("expected PeerCancel, got {other:?}"),
    }
    bob.send_message(&Message::Have(1))
        .await
        .expect("the Have frame writes");

    // The cancel released the pipeline: the same block is planned again,
    // proving the pump no longer counts it as in flight.
    let event = alice
        .step(|_index, _begin, _length| None)
        .await
        .expect("alice routes the Have and re-plans");
    match event {
        magnetite_core::session_stream::StepEvent::Routed {
            event: SessionEvent::PeerHave { index: 1 },
            outbound,
        } => {
            let replanned = outbound.expect("the released block is planned again");
            assert_eq!(
                (replanned.index, replanned.begin),
                (plan.index, plan.begin),
                "the canceled block is no longer in flight, so the pump re-plans it"
            );
        }
        other => panic!("expected PeerHave with a re-planned request, got {other:?}"),
    }
}
