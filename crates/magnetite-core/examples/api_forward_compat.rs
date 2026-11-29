//! Consumer demo: the forward-compatibility pattern the M4 hardening seam
//! enables, end to end.
//!
//! The library's evolving surfaces — the [`Error`] taxonomy, the wire
//! [`Message`], the pump's [`SessionEvent`] verdicts, the upload policy's
//! [`ServeDecision`], and uTP's [`Incoming`] deliveries — are
//! `#[non_exhaustive]`, exactly what the **M4** row of `ARCHITECTURE.md`
//! §9 ("library API hardening") pins: a variant a future drop adds is
//! data in a catch-all arm, not a compile error in this file. The demo
//! drives one real download — a torrent built in memory, a fake peer that
//! claims piece 0 and delivers its blocks — and logs every event through
//! a handler whose only forward-compat requirement is that final catch
//! arm. The hostile path gets the same treatment: one taxonomy error is
//! rendered by a matcher that survives variant growth untouched.
//!
//! Run it with spans visible:
//!
//! ```console
//! $ cargo run -p magnetite-core --example api_forward_compat
//! $ RUST_LOG=debug cargo run -p magnetite-core --example api_forward_compat
//! ```

use std::borrow::Cow;
use std::collections::BTreeMap;

use magnetite_core::bencode::{self, Value};
use magnetite_core::downloader::PieceStrategy;
use magnetite_core::error::{Error, Result};
use magnetite_core::peer_wire::{Handshake, Message};
use magnetite_core::session::{ServeDecision, SessionEvent, SessionPump};
use sha1::{Digest, Sha1};

/// Bencode-encoded BEP 3 metainfo for a two-piece, 40_000-byte torrent —
/// the same shape the session demos build.
fn metainfo_bytes(content: &[u8]) -> Vec<u8> {
    let piece_length = 20_000_u32;
    let mut pieces = Vec::new();
    for chunk in content.chunks(usize::try_from(piece_length).unwrap_or(1)) {
        let digest: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&digest);
    }
    let value = Value::Dict(BTreeMap::from([
        (
            Cow::Borrowed(b"announce".as_slice()),
            Value::Bytes(Cow::Borrowed(b"udp://tracker.example:1337/announce")),
        ),
        (
            Cow::Borrowed(b"info".as_slice()),
            Value::Dict(BTreeMap::from([
                (
                    Cow::Borrowed(b"length".as_slice()),
                    Value::Int(i64::try_from(content.len()).unwrap_or(i64::MAX)),
                ),
                (
                    Cow::Borrowed(b"name".as_slice()),
                    Value::Bytes(Cow::Borrowed(b"magnetite-forward-compat-demo.bin")),
                ),
                (
                    Cow::Borrowed(b"piece length".as_slice()),
                    Value::Int(i64::from(piece_length)),
                ),
                (
                    Cow::Borrowed(b"pieces".as_slice()),
                    Value::Bytes(Cow::Owned(pieces)),
                ),
            ])),
        ),
    ]));
    bencode::encode_to_vec(&value).expect("the generated dict encodes")
}

/// The forward-compat event handler an embedder ships: named arms for the
/// shipped variants, one catch-all for whatever the wire grows next.
fn handle_event(event: &SessionEvent) {
    match event {
        SessionEvent::BlockBuffered { index, pending } => {
            tracing::debug!(index, pending, "block buffered");
            println!("  buffered : piece {index} still owes {pending} block(s)");
        }
        SessionEvent::PieceVerified { index, bytes } => {
            tracing::info!(index, len = bytes.len(), "piece verified");
            println!(
                "  verified : piece {index} ({} bytes) is the caller's to store",
                bytes.len()
            );
        }
        SessionEvent::PieceRejected { index } => {
            tracing::warn!(index, "piece failed the SHA-1 verdict");
            println!("  rejected : piece {index} burned — the requeue loop owns it");
        }
        SessionEvent::PeerBitfield { have_count } => {
            println!("  peer     : claims {have_count} piece(s)");
        }
        SessionEvent::PeerHave { index } => {
            println!("  peer     : announced piece {index}");
        }
        // The hardening seam: a variant a future drop adds lands here as
        // data — logged, never fatal, never a compile break in this file.
        other => {
            tracing::debug!(event = ?other, "future event variant");
            println!("  future   : {other:?} (handled as data by the catch-all)");
        }
    }
}

/// The same pattern for the taxonomy: named arms for the shipped
/// subsystems, one catch-all that renders the future as data.
fn render_error(err: &Error) {
    match err {
        Error::Bencode { offset, kind } => {
            println!("  bencode  : byte {offset}, {kind}");
        }
        Error::Metainfo(text) | Error::InfoHash(text) | Error::Magnet(text) => {
            println!("  parse    : {text}");
        }
        Error::Tracker(text) | Error::Peer(text) | Error::Download(text) => {
            println!("  wire     : {text}");
        }
        Error::Dht(text) | Error::Pex(text) | Error::Utp(text) => {
            println!("  swarm    : {text}");
        }
        Error::Io(io_err) => println!("  io       : {io_err}"),
        other => println!("  future   : {other} (handled as data by the catch-all)"),
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // 1. A tiny torrent, built and hashed in memory.
    let (piece_count, piece_length) = (2_u32, 20_000_u32);
    let content: Vec<u8> = (0..usize::try_from(piece_count * piece_length).unwrap_or(0))
        .map(|offset| u8::try_from(offset % 251).unwrap_or(0))
        .collect();
    let total = u64::try_from(content.len()).unwrap_or(u64::MAX);
    let raw = metainfo_bytes(&content);
    let meta =
        magnetite_core::metainfo::MetaInfo::parse(&raw).expect("the generated metainfo is valid");
    println!(
        "torrent   : {} · {} bytes",
        meta.info_hash,
        meta.total_length()
    );

    // 2. The digests the pump's verifier verifies against: adopted by
    //    reference count from the metainfo's own shared table, zero copies
    //    (the plan's Arc<[u8]> piece-sharing pass).
    let handshake = Handshake::new(meta.info_hash, *b"-qB4550-magnetite-x!");
    println!(
        "handshake : {} bytes, reserved bits extension-neutral",
        handshake.encode().len()
    );
    let mut pump = SessionPump::from_shared(
        meta.digest_table(),
        piece_count,
        piece_length,
        total,
        8,
        250,
        PieceStrategy::Sequential,
    )
    .expect("the generated layout is valid");
    let mut have = magnetite_core::downloader::PieceField::new(piece_count)
        .expect("two pieces is a valid field");
    have.set_have(0).expect("the index is in range");
    let event = pump
        .handle_message(&Message::Bitfield(Cow::Owned(have.to_bitfield())))
        .expect("the generated bitfield is valid");
    handle_event(&event);

    // 3. Deliver piece 0's blocks exactly as the pump planned them; every
    //    verdict flows through the catch-all-armed handler.
    while let Some(plan) = pump
        .next_request()
        .expect("the pump plans under its own cap")
    {
        let begin = usize::try_from(plan.begin).unwrap_or(0);
        let end = usize::try_from(plan.begin + plan.length).unwrap_or(content.len());
        let event = pump
            .handle_message(&Message::Piece {
                index: plan.index,
                begin: plan.begin,
                block: Cow::Owned(content[begin..end].to_vec()),
            })
            .expect("a legal block routes");
        handle_event(&event);
    }

    // 4. The upload policy: the now-verified piece is servable, and the
    //    match-free helper answers without a `match` at all — the idiom
    //    consumers that never want to match can ship instead.
    let verdict = pump.plan_upload(0, 0, 16_384)?;
    match verdict {
        ServeDecision::Serve { plan } => {
            println!(
                "serve     : piece {} @ {}..{} cleared by the helper",
                plan.index,
                plan.begin,
                plan.begin + plan.length
            );
        }
        other => println!("serve     : refused as data ({other:?})"),
    }

    // 5. The hostile path: one manufactured taxonomy error renders through
    //    the catch-all-armed matcher unchanged.
    println!("hostile   : a manufactured error renders as:");
    render_error(&Error::Download("piece 9 is out of range".into()));

    println!("done      : the download completed through the forward-compat seams");
    Ok(())
}
