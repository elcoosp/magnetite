//! Consumer example: the metainfo construction API, end to end.
//!
//! The parsing half of BEP 3 has always been here; the construction half
//! is the builder this example drives: payload bytes in, canonical
//! `.torrent` bytes out, with the digest table, the raw-slice infohash,
//! and the magnet URI all derived through the same code paths parsing
//! uses — no hand-assembled `Value` dicts, no hand-rolled SHA-1 loops.
//!
//! Run it:
//!
//! ```console
//! $ cargo run -p magnetite-core --example torrent_builder
//! ```

use magnetite_core::metainfo::{MetaInfo, TorrentBuilder};

fn main() -> Result<(), magnetite_core::Error> {
    // 1. A single-file torrent from one payload: digests are computed at
    //    build time, one SHA-1 per 256 KiB piece.
    let content: Vec<u8> = (0..400_000_u64)
        .map(|position| u8::try_from(position % 251).unwrap_or(0))
        .collect();
    let single = TorrentBuilder::single_file("magnetite-demo.bin", 262_144, content)
        .announce("udp://tracker.example:1337/announce")
        .comment("built by the torrent_builder example")
        .build()?;
    println!(
        "single : {} bytes · infohash {} · {} pieces",
        single.bytes.len(),
        single.info_hash(),
        single.metainfo.piece_count(),
    );
    println!("magnet : {}", single.magnet_uri());

    // 2. What every mainstream client computes: parse the produced bytes
    //    back and confirm the fields, the digest table, and the infohash
    //    agree — one validation path, construction included.
    let reparsed = MetaInfo::parse(&single.bytes)?;
    assert_eq!(
        reparsed, single.metainfo,
        "the builder emits parseable metainfo"
    );

    // 3. A multi-file torrent: pieces are digested across the file
    //    boundaries of the declaration-order concatenation.
    let alpha = vec![0xAA_u8; 150_000];
    let beta = vec![0xBB_u8; 90_000];
    let multi = TorrentBuilder::multi_file("magnetite-pack", 262_144)
        .file(&["docs", "readme.md"], alpha)
        .file(&["assets", "logo.bin"], beta)
        .announce("udp://tracker.example:1337/announce")
        .announce_tier(vec!["udp://backup.example:6969/announce".to_string()])
        .build()?;
    match &multi.metainfo.info {
        magnetite_core::metainfo::TorrentInfo::Multi { files, .. } => {
            println!(
                "multi  : {} · {} bytes · {} pieces · files: {}",
                multi.metainfo.info_hash,
                multi.metainfo.total_length(),
                multi.metainfo.piece_count(),
                files
                    .iter()
                    .map(|file| file.path.join("/"))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        other @ magnetite_core::metainfo::TorrentInfo::Single { .. } => {
            unreachable!("built a multi-file torrent, got {other:?}")
        }
    }
    Ok(())
}
