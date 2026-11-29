//! Consumer demo: the shared digest table — one parse, many owners, zero
//! copies.
//!
//! `ARCHITECTURE.md` §7 pinned "an `Arc<[u8]>` piece-sharing pass" as an
//! open M1 optimization target: the parse's digest table was a deep-copied
//! `Vec<u8>`, so every clone of a metainfo (and every session that wanted
//! to own its verifier's digests) paid the copy again. This demo shows the
//! shipped seam: the torrent is parsed once, [`MetaInfo::digest_table`]
//! hands out that one `Arc<[u8]>` allocation by reference count, and three
//! verifier "sessions" on OS threads — each built with
//! [`PieceVerifier::from_shared`], so each owns the table outright and no
//! metainfo borrow keeps them alive — judge the download against the
//! single shared table. `Arc::ptr_eq` proves the sharing. No socket, no
//! runtime, no I/O beyond printing.
//!
//! Run it with:
//!
//! ```console
//! $ cargo run -p magnetite-core --example shared_digests
//! ```

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use magnetite_core::bencode::{self, Value};
use magnetite_core::metainfo::MetaInfo;
use magnetite_core::verify::PieceVerifier;
use sha1::{Digest, Sha1};

/// Bencode-encoded BEP 3 metainfo for a six-piece, 49_152-byte torrent.
fn metainfo_bytes(content: &[u8]) -> Vec<u8> {
    let piece_length = 8_192_u32;
    let mut pieces = Vec::new();
    for chunk in content.chunks(piece_length as usize) {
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
                    Value::Bytes(Cow::Borrowed(b"magnetite-demo.bin")),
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
    bencode::encode_to_vec(&value).unwrap_or_default()
}

/// The payload a peer serves: piece `p`, offset `o` holds `(11p + o) % 251` —
/// the same deterministic pattern the other demos use.
fn payload(piece_count: u32, piece_length: u32) -> Vec<u8> {
    let total = u64::from(piece_count) * u64::from(piece_length);
    (0..total)
        .map(|position| {
            let piece = position / u64::from(piece_length);
            let offset = position % u64::from(piece_length);
            u8::try_from((11 * piece + offset) % 251).unwrap_or(0)
        })
        .collect()
}

fn main() {
    // 1. Six pieces of deterministic bytes, encoded and parsed exactly once.
    let piece_count = 6_u32;
    let piece_length = 8_192_u32;
    let content = Arc::new(payload(piece_count, piece_length));
    let raw = metainfo_bytes(&content);
    let meta = MetaInfo::parse(&raw).expect("the generated torrent parses");
    println!("parsed : infohash {}, {piece_count} pieces", meta.info_hash);

    // 2. The digest table: one allocation per parse, handed out by
    //    reference count — a clone shares it instead of deep-copying.
    let table = meta.digest_table();
    let clone = meta.clone();
    assert!(Arc::ptr_eq(&table, &clone.digest_table()));
    println!(
        "shared : clone and digest_table agree on one Arc — {} bytes, {} digests",
        table.len(),
        table.len() / 20
    );

    // 3. Three "sessions" on OS threads: each adopts the same table with
    //    `from_shared` (zero copies, no metainfo borrow in sight) and
    //    judges its own share of the download.
    let per_worker = piece_count / 3;
    let mut handles = Vec::new();
    for worker in 0..3_u32 {
        let table = Arc::clone(&table);
        let content = Arc::clone(&content);
        handles.push(std::thread::spawn(move || {
            let mut verifier =
                PieceVerifier::from_shared(table, piece_count).expect("the shared table matches");
            let first = worker * per_worker;
            for index in first..first + per_worker {
                let start =
                    usize::try_from(u64::from(index) * u64::from(piece_length)).unwrap_or(0);
                let end = start + piece_length as usize;
                let piece = &content[start..end];
                let verdict = verifier
                    .verify_piece(index, piece)
                    .expect("the index is in range");
                assert!(verdict, "the demo peer serves true bytes");
            }
            (worker, verifier.verified_count())
        }));
    }
    for handle in handles {
        let (worker, verified) = handle.join().expect("workers never panic");
        println!("worker {worker}: {verified} pieces verified against the shared table");
    }
    println!("done   : one parse, three owners, zero digest copies");
}
