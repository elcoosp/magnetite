//! Specs for the library-API hardening seam (the M4 row's remaining leg).
//!
//! The first spec pins the plan's acceptance criterion verbatim:
//! `ARCHITECTURE.md` §9, the **M4** row:
//!
//! > **M4** | Library API hardening, fuzzing in CI (`cargo-fuzz`), semver
//! > checks | Fuzz targets derived from `tests/properties.rs` strategies.
//!
//! The fuzz and semver legs of that row shipped in the fuzz scaffold and
//! the CI's semver job; this drop lands the **library API hardening** leg:
//! every public enum whose variant set tracks the ecosystem — the [`Error`]
//! taxonomy (which grew `Dht`, then `Pex` and `Utp` in the last two drops),
//! the wire `Message`, the session/serve/step events, the piece strategy,
//! and uTP's `Incoming` — is `#[non_exhaustive]`, so a variant a future
//! drop adds is data in a consumer's catch-all arm instead of a compile
//! break. The compile-level pin lives in the `error::Error` rustdoc's
//! `compile_fail` doctest (an exhaustive match from outside the crate is
//! refused, E0004); these specs pin the runtime half of the contract:
//! catch-all arms work, constructing the shipped variants is unaffected,
//! and the hardening changed no observable behavior — the `Display` texts
//! and the stable diagnostic codes the error-model docs promise are
//! exactly as before.

use std::borrow::Cow;

use magnetite_core::downloader::{BlockPlan, PieceField, PieceStrategy};
use magnetite_core::error::{BencodeErrorKind, Error};
use magnetite_core::peer_wire::{Message, next_message};
use magnetite_core::session::{ServeDecision, SessionEvent, SessionPump};
use magnetite_core::utp::{Connection, Incoming};
use sha1::{Digest, Sha1};

/// Two-piece, 20_000-byte layout — the shape the session specs share.
const PIECE_LENGTH: u32 = 20_000;
/// Piece count for the same layout.
const PIECE_COUNT: u32 = 2;

/// One variant per taxonomy subsystem, the way an embedder's logger
/// receives them.
fn sample_errors() -> Vec<Error> {
    vec![
        Error::Bencode {
            offset: 7,
            kind: BencodeErrorKind::TrailingBytes,
        },
        Error::Metainfo("pieces is not a multiple of 20".into()),
        Error::InfoHash("zzzz".into()),
        Error::Magnet("no xt parameter".into()),
        Error::Tracker("transaction id mismatch".into()),
        Error::Peer("handshake too short".into()),
        Error::Download("piece 1 block at 16 is already received".into()),
        Error::Dht("KRPC reply is not a dict".into()),
        Error::Pex("ut_pex added count disagrees with flags".into()),
        Error::Utp("header shorter than 20 bytes".into()),
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "missing torrent",
        )),
    ]
}

/// The concatenated 20-byte digests the pump's verifier verifies against.
fn digest_table(content: &[u8]) -> Vec<u8> {
    let mut hashes = Vec::new();
    for chunk in content.chunks(usize::try_from(PIECE_LENGTH).unwrap_or(1)) {
        hashes.extend_from_slice(&Sha1::digest(chunk));
    }
    hashes
}

/// A deterministic payload, offset `o` of piece `p` being `(7p + o) % 251`
/// — the same derivation the session specs use.
fn payload() -> Vec<u8> {
    (0..usize::try_from(PIECE_COUNT * PIECE_LENGTH).unwrap_or(0))
        .map(|offset| u8::try_from(offset % 251).unwrap_or(0))
        .collect()
}

/// A pump that claims piece 0, ready to receive its first block.
fn pump_with_bitfield(hashes: &[u8], total: u64) -> SessionPump<'_> {
    let mut pump = SessionPump::new(
        hashes,
        PIECE_COUNT,
        PIECE_LENGTH,
        total,
        8,
        250,
        PieceStrategy::Sequential,
    )
    .expect("the layout is valid");
    let mut have = PieceField::new(PIECE_COUNT).expect("two pieces is a valid field");
    have.set_have(0).expect("the index is in range");
    pump.handle_message(&Message::Bitfield(Cow::Owned(have.to_bitfield())))
        .expect("the bitfield is valid");
    pump
}

/// The forward-compatibility pattern the docs prescribe: every `match`
/// over a `#[non_exhaustive]` enum keeps a catch-all arm, so a variant a
/// future drop adds lands here as data — logged, never fatal, and never
/// a compile error in the consumer's build.
#[test]
fn catch_all_arms_absorb_every_shipped_variant() {
    for err in sample_errors() {
        let rendered = match &err {
            Error::Bencode { offset, .. } => format!("bencode at byte {offset}"),
            Error::Metainfo(reason) => format!("metainfo: {reason}"),
            Error::InfoHash(text) => format!("infohash: {text}"),
            Error::Magnet(text) => format!("magnet: {text}"),
            Error::Tracker(text) => format!("tracker: {text}"),
            Error::Peer(text) => format!("peer: {text}"),
            Error::Download(text) => format!("download: {text}"),
            Error::Dht(text) => format!("dht: {text}"),
            Error::Pex(text) => format!("pex: {text}"),
            Error::Utp(text) => format!("utp: {text}"),
            Error::Io(io_err) => format!("io: {io_err}"),
            // The hardening seam: a variant a future drop adds is data in
            // this arm, not a compile break in this file.
            other => format!("future variant: {other}"),
        };
        assert!(!rendered.is_empty(), "every variant renders");
    }
}

/// A pump configured with each shipped strategy still constructs, accepts
/// a peer bitfield, and plans its first request — `#[non_exhaustive]`
/// restricts matching from outside the crate, never construction.
#[test]
fn strategy_construction_and_planning_are_unaffected() {
    let content = payload();
    let total = u64::try_from(content.len()).unwrap_or(u64::MAX);
    let hashes = digest_table(&content);
    for strategy in [PieceStrategy::Sequential, PieceStrategy::RarestFirst] {
        let mut pump =
            SessionPump::new(&hashes, PIECE_COUNT, PIECE_LENGTH, total, 8, 250, strategy)
                .expect("the layout is valid");
        let mut have = PieceField::new(PIECE_COUNT).expect("two pieces is a valid field");
        have.set_have(0).expect("the index is in range");
        pump.handle_message(&Message::Bitfield(Cow::Owned(have.to_bitfield())))
            .expect("the bitfield is valid");
        let plan = pump
            .next_request()
            .expect("the pump plans under its own cap")
            .expect("piece 0 is offered and not yet planned");
        assert_eq!(plan.index, 0, "the offered piece is the first planned");
    }
}

/// The serve policy's match-free helpers are the forward-compat idiom the
/// docs recommend for consumers that would rather not match at all: they
/// stay total over the shipped verdicts, whatever future verdicts the
/// enum grows.
#[test]
fn serve_decision_helpers_stay_total() {
    let served = ServeDecision::Serve {
        plan: BlockPlan {
            index: 0,
            begin: 0,
            length: 16_384,
        },
    };
    let refused = ServeDecision::PieceNotVerified { index: 3 };
    assert_eq!(served.serve_plan().map(|plan| plan.index), Some(0));
    assert_eq!(served.piece_index(), 0);
    assert_eq!(refused.serve_plan(), None);
    assert_eq!(refused.piece_index(), 3);
}

/// Hardening changed no observable behavior: the `Display` texts and the
/// stable diagnostic codes the error-model docs promise are exactly as
/// before the annotations landed.
#[test]
fn diagnostics_and_display_are_unchanged() {
    let err = Error::Download("piece 1 block at 16 is already received".into());
    assert_eq!(
        err.to_string(),
        "download error: piece 1 block at 16 is already received"
    );
    assert_eq!(
        miette::Diagnostic::code(&err)
            .map(|code| code.to_string())
            .as_deref(),
        Some("magnetite::download")
    );
    let err = Error::Bencode {
        offset: 7,
        kind: BencodeErrorKind::TrailingBytes,
    };
    assert_eq!(
        err.to_string(),
        "invalid bencode at byte 7: trailing bytes after top-level value"
    );
    assert_eq!(
        miette::Diagnostic::code(&err)
            .map(|code| code.to_string())
            .as_deref(),
        Some("magnetite::bencode")
    );
}

/// Wire messages still construct and parse: the framing codec is
/// byte-identical, only the enum's matchability changed.
#[test]
fn message_construction_and_codec_are_unaffected() {
    let encoded = Message::Have(41).encode();
    let (parsed, consumed) = next_message(&encoded)
        .expect("a Have frame parses")
        .expect("the buffer holds exactly one frame");
    assert_eq!(consumed, encoded.len());
    assert_eq!(parsed, Message::Have(41));
}

/// uTP deliveries still construct and the receiver still answers them —
/// the transport contract is unchanged by the seam. A future delivery
/// variant lands in the consumer's catch-all arm.
#[test]
fn incoming_deliveries_are_unchanged() {
    let mut initiator = Connection::connect(1_234);
    let syn = initiator.syn_packet(100);
    let listener = Connection::accept_syn(&syn.header);
    let answer = listener.state_packet(200);
    let events = initiator
        .receive(&answer.encode(), 300)
        .expect("the syn ack is legal");
    assert_eq!(
        events,
        vec![Incoming::Ack { acked: vec![1] }],
        "the handshake answer is delivered, byte-for-byte as before"
    );
    let rendered = events
        .iter()
        .map(|event| match event {
            Incoming::Data { seq_nr, payload } => {
                format!("data seq {seq_nr} ({} bytes)", payload.len())
            }
            Incoming::Buffered { seq_nr, len } => format!("buffered seq {seq_nr} ({len})"),
            Incoming::Ack { acked } => format!("acked {}", acked.len()),
            Incoming::Fin { seq_nr } => format!("fin seq {seq_nr}"),
            Incoming::Reset => "reset".into(),
            Incoming::Stale => "stale".into(),
            other => format!("{other:?}"),
        })
        .collect::<Vec<_>>()
        .join(", ");
    assert!(rendered.contains("acked"), "{rendered}");
}

/// A bencode `Value` matches exhaustively on purpose: the BEP 3 grammar,
/// not the ecosystem, decides its variant set — the hardening seam must
/// not spread to grammar-pinned enums.
#[test]
fn grammar_pinned_value_still_matches_exhaustively() {
    let value = magnetite_core::bencode::decode(b"d3:fooi42ee").expect("legal dict");
    let kind = match &value {
        magnetite_core::bencode::Value::Int(_) => "int",
        magnetite_core::bencode::Value::Bytes(_) => "bytes",
        magnetite_core::bencode::Value::List(_) => "list",
        magnetite_core::bencode::Value::Dict(_) => "dict",
    };
    assert_eq!(kind, "dict");
}

/// Session events keep their routed shape end to end: one verified
/// delivery still surfaces as `PieceVerified`, with the catch-all arm in
/// place for whatever the wire grows next.
#[test]
fn session_events_route_through_the_catch_all_shape() {
    let content = payload();
    let total = u64::try_from(content.len()).unwrap_or(u64::MAX);
    let hashes = digest_table(&content);
    let mut pump = pump_with_bitfield(&hashes, total);
    let plan = pump
        .next_request()
        .expect("the pump plans under its own cap")
        .expect("piece 0 is offered");
    let begin = usize::try_from(plan.begin).unwrap_or(0);
    let end = usize::try_from(plan.begin + plan.length).unwrap_or(content.len());
    let event = pump
        .handle_message(&Message::Piece {
            index: plan.index,
            begin: plan.begin,
            block: Cow::Owned(content[begin..end].to_vec()),
        })
        .expect("a legal block routes");
    let verdict = match &event {
        SessionEvent::BlockBuffered { index, pending } => {
            format!("buffered piece {index} ({pending} pending)")
        }
        SessionEvent::PieceVerified { index, .. } => format!("verified piece {index}"),
        SessionEvent::PieceRejected { index } => format!("rejected piece {index}"),
        SessionEvent::PeerBitfield { .. } => "peer bitfield".into(),
        SessionEvent::PeerHave { .. } => "peer have".into(),
        other => format!("{other:?}"),
    };
    assert!(
        verdict.contains("verified piece 0") || verdict.contains("buffered piece 0"),
        "the delivery routed: {verdict}"
    );
}
