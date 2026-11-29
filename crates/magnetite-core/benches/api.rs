//! Benchmarks for the API-hardening seam: the cost the M4 row's forward
//! compatibility adds to the hot paths it touches — the error taxonomy's
//! construction/`Display`/diagnostic-code render (the CLI renders a
//! report per failure), and a catch-all-armed `match` over the wire
//! `Message` (the router's per-frame dispatch). The seam must stay free:
//! these rows are the baseline that says it did.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use magnetite_core::error::{BencodeErrorKind, Error};
use magnetite_core::peer_wire::Message;

/// One hostile-input error per taxonomy subsystem — the shapes an
/// adversarial peer manufactures most.
fn sample_errors() -> Vec<Error> {
    vec![
        Error::Bencode {
            offset: 7,
            kind: BencodeErrorKind::TrailingBytes,
        },
        Error::Download("piece 1 block at 16 is already received".into()),
        Error::Tracker("transaction id mismatch".into()),
        Error::Utp("header shorter than 20 bytes".into()),
    ]
}

/// The wire messages a pump's router matches per frame, one per BEP 3 id.
fn sample_messages() -> Vec<Message<'static>> {
    vec![
        Message::KeepAlive,
        Message::Choke,
        Message::Have(41),
        Message::Request {
            index: 0,
            begin: 16_384,
            length: 16_384,
        },
        Message::Piece {
            index: 0,
            begin: 16_384,
            block: std::borrow::Cow::Owned(vec![0x5A_u8; 16_384]),
        },
    ]
}

fn bench_api(c: &mut Criterion) {
    let mut group = c.benchmark_group("api");

    // Construct + Display every taxonomy shape the hostile paths emit:
    // the render the CLI and embedders pay per failure.
    group.bench_function("hardening/error-construct-display-4-variants", |b| {
        b.iter(|| {
            for err in black_box(&sample_errors()) {
                black_box(err.to_string());
            }
        });
    });

    // The stable diagnostic code fetch (miette's `Diagnostic::code`):
    // the report renderer's first query on every failure.
    group.bench_function("hardening/error-diagnostic-code", |b| {
        b.iter(|| {
            for err in black_box(&sample_errors()) {
                black_box(miette::Diagnostic::code(err).map(|code| code.to_string()));
            }
        });
    });

    // The router's per-frame dispatch, match over the wire `Message` with
    // the catch-all arm the `#[non_exhaustive]` seam requires: the pin
    // that forward compatibility costs the dispatch nothing.
    group.bench_function("hardening/message-dispatch-with-catch-all", |b| {
        b.iter(|| {
            for msg in black_box(&sample_messages()) {
                let id = match msg {
                    // KeepAlive is the frame with no id byte; the sentinel
                    // keeps the arm distinct from the catch-all's.
                    Message::KeepAlive => u8::MAX,
                    Message::Choke | Message::Unchoke => 1,
                    Message::Interested | Message::NotInterested => 2,
                    Message::Have(_) => 4,
                    Message::Bitfield(_) => 5,
                    Message::Request { .. } => 6,
                    Message::Piece { .. } => 7,
                    Message::Cancel { .. } => 8,
                    Message::Port(_) => 9,
                    Message::Extended { .. } => 20,
                    Message::Unknown { id, .. } => *id,
                    // Future wire variants route as data, the same way
                    // the pump's router routes `Unknown` today.
                    _ => 0,
                };
                black_box(id);
            }
        });
    });

    group.finish();
}

criterion_group!(benches, bench_api);
criterion_main!(benches);
