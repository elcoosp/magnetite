//! Integration specs for the metainfo construction API: the
//! [`magnetite_core::metainfo::TorrentBuilder`] that turns payload bytes
//! into a canonical, parseable BEP 3 `.torrent` — the consumer half the
//! parse-only module never shipped.
//!
//! Acceptance criterion (the duplication this module deletes): every
//! example, spec, and CLI fixture hand-rolls the same `Value::Dict`
//! scaffolding plus a per-chunk SHA-1 loop (`metainfo_bytes`-style
//! helpers in `examples/download_pump.rs` and friends). The builder pins
//! the contract that replaces them: canonical bytes, digests derived from
//! the payload exactly one way, and output that `MetaInfo::parse`
//! validates — one code path for construction, parsing, and infohashing,
//! never three.

use magnetite_core::bencode;
use magnetite_core::metainfo::{MetaInfo, TorrentBuilder, TorrentInfo};
use sha1::{Digest, Sha1};

/// Two-piece 40_000-byte payload: every byte distinct enough that a
/// swapped digest order cannot pass by accident.
fn payload(piece_length: u32, piece_count: u32) -> Vec<u8> {
    let total = u64::from(piece_length) * u64::from(piece_count);
    (0..total)
        .map(|position| u8::try_from(position % 251).unwrap_or(0))
        .collect()
}

/// The digests the builder must produce for `content`: SHA-1 over each
/// `piece_length` chunk, computed here with the raw crate — no
/// round-trip through the builder's own code, so a builder bug cannot
/// mask a digest bug.
fn expected_digests(content: &[u8], piece_length: u32) -> Vec<u8> {
    content
        .chunks(usize::try_from(piece_length).unwrap_or(usize::MAX))
        .map(|chunk| Sha1::digest(chunk).to_vec())
        .collect::<Vec<_>>()
        .concat()
}

#[test]
fn builds_a_single_file_torrent_that_parses_back() {
    let piece_length = 20_000_u32;
    let content = payload(piece_length, 2);
    let built = TorrentBuilder::single_file("magnetite-demo.bin", piece_length, content.clone())
        .announce("udp://tracker.example:1337/announce")
        .build()
        .expect("a well-formed single-file torrent builds");

    // The builder's own parse is the same bytes reparsed: fields, digests,
    // and the raw-slice infohash all agree.
    let reparsed = MetaInfo::parse(&built.bytes).expect("builder output is valid bencode");
    assert_eq!(reparsed, built.metainfo);

    match &built.metainfo.info {
        TorrentInfo::Single {
            name,
            length,
            piece_length: parsed_piece_length,
            pieces,
            private,
        } => {
            assert_eq!(name, "magnetite-demo.bin");
            assert_eq!(*length, u64::try_from(content.len()).unwrap());
            assert_eq!(*parsed_piece_length, u64::from(piece_length));
            assert_eq!(&**pieces, &expected_digests(&content, piece_length)[..]);
            assert!(!*private);
        }
        other @ TorrentInfo::Multi { .. } => panic!("expected single-file info, got {other:?}"),
    }
    assert_eq!(
        built.metainfo.total_length(),
        u64::try_from(content.len()).unwrap()
    );
    assert_eq!(built.metainfo.piece_count(), 2);
    assert_eq!(built.info_hash(), built.metainfo.info_hash);
}

#[test]
fn digests_span_piece_boundaries_and_short_last_piece() {
    let piece_length = 16_384_u32;
    // One full piece plus half of a second: the final digest covers a
    // short last piece.
    let mut content = payload(piece_length, 1);
    content.extend(payload(8_192_u32, 1));
    let built = TorrentBuilder::single_file("half.bin", piece_length, content.clone())
        .build()
        .expect("a partial last piece still tiles");
    assert_eq!(built.metainfo.piece_count(), 2);
    match &built.metainfo.info {
        TorrentInfo::Single { pieces, .. } => {
            assert_eq!(&**pieces, &expected_digests(&content, piece_length)[..]);
        }
        other @ TorrentInfo::Multi { .. } => panic!("expected single-file info, got {other:?}"),
    }
}

#[test]
fn builds_a_multi_file_torrent_in_declaration_order() {
    let piece_length = 1_024_u32;
    let alpha = payload(piece_length, 2);
    let beta = payload(700_u32, 1);
    let built = TorrentBuilder::multi_file("pack", piece_length)
        .file(&["docs", "alpha.bin"], alpha.clone())
        .file(&["beta.bin"], beta.clone())
        .build()
        .expect("a well-formed multi-file torrent builds");

    match &built.metainfo.info {
        TorrentInfo::Multi {
            name,
            files,
            piece_length: parsed_piece_length,
            pieces,
            ..
        } => {
            assert_eq!(name, "pack");
            assert_eq!(*parsed_piece_length, u64::from(piece_length));
            assert_eq!(files.len(), 2);
            assert_eq!(files[0].path, vec!["docs", "alpha.bin"]);
            assert_eq!(files[0].length, u64::try_from(alpha.len()).unwrap());
            assert_eq!(files[1].path, vec!["beta.bin"]);
            assert_eq!(files[1].length, u64::try_from(beta.len()).unwrap());
            // Pieces digest the concatenation in declaration order: piece 0
            // is the first `piece_length` bytes of the first file.
            let mut concatenated = alpha;
            concatenated.extend_from_slice(&beta);
            assert_eq!(
                &**pieces,
                &expected_digests(&concatenated, piece_length)[..]
            );
        }
        other @ TorrentInfo::Single { .. } => panic!("expected multi-file info, got {other:?}"),
    }
    assert_eq!(
        built.metainfo.total_length(),
        2 * u64::from(piece_length) + 700
    );
}

#[test]
fn rejects_a_zero_piece_length_at_the_build_boundary() {
    let error = TorrentBuilder::single_file("file.bin", 0, payload(1, 1))
        .build()
        .expect_err("a zero piece length is a build rejection, not a parse surprise");
    // Same contract the parse boundary pins: a positive piece length.
    assert!(
        error
            .to_string()
            .contains("`piece length` must be at least one byte")
    );
}

#[test]
fn rejects_an_empty_payload() {
    let error = TorrentBuilder::single_file("empty.bin", 16_384, Vec::new())
        .build()
        .expect_err("a zero-byte payload has no pieces to verify against");
    assert!(error.to_string().contains("at least one piece"));

    let error = TorrentBuilder::multi_file("empty-pack", 16_384)
        .build()
        .expect_err("a file-less torrent has no payload either");
    assert!(error.to_string().contains("at least one piece"));
}

#[test]
fn rejects_unusable_path_components() {
    let error = TorrentBuilder::multi_file("pack", 16_384)
        .file(&["docs", "", "alpha.bin"], payload(1, 1))
        .build()
        .expect_err("an empty path component cannot address a file");
    assert!(error.to_string().contains("must not be empty"));

    let error = TorrentBuilder::multi_file("pack", 16_384)
        .file(&["docs", "a/b.bin"], payload(1, 1))
        .build()
        .expect_err("a slash inside a component would decode as a directory");
    assert!(error.to_string().contains("must not contain"));
}

#[test]
fn optional_fields_round_trip_through_the_parse() {
    let built = TorrentBuilder::single_file("file.bin", 16_384, payload(16_384, 1))
        .announce("udp://tracker.example:1337/announce")
        .announce_tier(vec![
            "udp://backup.example:6969/announce".to_string(),
            "https://tracker.example.org/scrape".to_string(),
        ])
        .comment("made by the builder specs")
        .created_by("magnetite-builder-specs")
        .creation_date(1_700_000_000)
        .private(true)
        .build()
        .expect("all optional fields are shape-valid");

    let meta = &built.metainfo;
    assert_eq!(
        meta.announce.as_deref(),
        Some("udp://tracker.example:1337/announce")
    );
    assert_eq!(
        meta.announce_list,
        vec![vec![
            "udp://backup.example:6969/announce".to_string(),
            "https://tracker.example.org/scrape".to_string(),
        ]]
    );
    assert_eq!(meta.comment.as_deref(), Some("made by the builder specs"));
    assert_eq!(meta.created_by.as_deref(), Some("magnetite-builder-specs"));
    assert_eq!(meta.creation_date, Some(1_700_000_000));
    match &meta.info {
        TorrentInfo::Single { private, .. } => assert!(*private),
        other @ TorrentInfo::Multi { .. } => panic!("expected single-file info, got {other:?}"),
    }
}

#[test]
fn builder_bytes_match_the_hand_rolled_fixture() {
    // The exact construction the consumer examples hand-roll today
    // (`metainfo_bytes`): announce + info{length, name, piece length,
    // pieces}. The builder must produce byte-identical canonical bencode,
    // so adopting it changes no fixture, no bench input, no pinned output.
    let piece_length = 20_000_u32;
    let content = payload(piece_length, 2);
    let built = TorrentBuilder::single_file("magnetite-demo.bin", piece_length, content.clone())
        .announce("udp://tracker.example:1337/announce")
        .build()
        .expect("the fixture shape builds");

    let mut pieces = Vec::new();
    for chunk in content.chunks(piece_length as usize) {
        let digest: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&digest);
    }
    let value = bencode::Value::Dict(std::collections::BTreeMap::from([
        (
            std::borrow::Cow::Borrowed(b"announce".as_slice()),
            bencode::Value::Bytes(std::borrow::Cow::Borrowed(
                b"udp://tracker.example:1337/announce",
            )),
        ),
        (
            std::borrow::Cow::Borrowed(b"info".as_slice()),
            bencode::Value::Dict(std::collections::BTreeMap::from([
                (
                    std::borrow::Cow::Borrowed(b"length".as_slice()),
                    bencode::Value::Int(i64::try_from(content.len()).unwrap()),
                ),
                (
                    std::borrow::Cow::Borrowed(b"name".as_slice()),
                    bencode::Value::Bytes(std::borrow::Cow::Borrowed(b"magnetite-demo.bin")),
                ),
                (
                    std::borrow::Cow::Borrowed(b"piece length".as_slice()),
                    bencode::Value::Int(i64::from(piece_length)),
                ),
                (
                    std::borrow::Cow::Borrowed(b"pieces".as_slice()),
                    bencode::Value::Bytes(std::borrow::Cow::Owned(pieces)),
                ),
            ])),
        ),
    ]));
    let hand_rolled = bencode::encode_to_vec(&value).expect("the fixture encodes");
    assert_eq!(built.bytes, hand_rolled);
}

#[test]
fn magnet_uri_round_trips_through_the_bep9_parser() {
    let built = TorrentBuilder::single_file("ubuntu.iso", 16_384, payload(16_384, 1))
        .announce("udp://tracker.example:1337/announce")
        .announce_tier(vec!["udp://backup.example:6969/announce".to_string()])
        .build()
        .expect("the magnet demo builds");

    let uri = built.magnet_uri();
    let magnet = magnetite_core::magnet::parse(&uri).expect("the composed URI is a valid magnet");
    assert_eq!(magnet.info_hash, Some(built.info_hash()));
    assert_eq!(magnet.display_name.as_deref(), Some("ubuntu.iso"));
    assert_eq!(
        magnet.trackers,
        vec![
            "udp://tracker.example:1337/announce".to_string(),
            "udp://backup.example:6969/announce".to_string(),
        ]
    );
}

#[test]
fn builder_bytes_are_canonical_bencode() {
    // Canonical dictionaries re-encode to themselves: the builder's output
    // must survive decode → encode unchanged, so every mainstream client
    // sees byte-identical metainfo.
    let built = TorrentBuilder::multi_file("pack", 16_384)
        .file(&["b.bin"], payload(100_u32, 1))
        .file(&["a.bin"], payload(100_u32, 1))
        .build()
        .expect("the torrent builds");
    let (decoded, _) = bencode::decode_with_entry_spans(&built.bytes).expect("valid bencode");
    assert_eq!(
        bencode::encode_to_vec(&decoded).expect("re-encodes"),
        built.bytes
    );
}
