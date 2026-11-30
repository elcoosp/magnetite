//! The shared property strategies for magnetite: one source of generated
//! inputs for both the `proptest` suites and the fuzz targets.
//!
//! `ARCHITECTURE.md` §9, the **M4** row, pins the fuzz milestone as
//! *"fuzz targets derived from `tests/properties.rs` strategies"*. That
//! derivation is this crate: every generator the property suites used now
//! lives here as a public strategy, and both consumers import the exact
//! same definitions — the `proptest` specs in `magnetite-core`'s
//! `tests/properties.rs` and the `libFuzzer` targets in the repository's
//! `fuzz/` scaffold. A shape the suite starts generating, the fuzzer
//! immediately explores; nothing drifts between the two.
//!
//! The strategies generate *legal* shapes (messages that encode, pex
//! rosters that deduplicate, headers whose type nibbles BEP 29 assigns);
//! the never-panic properties complement them with raw arbitrary bytes.
//! Fuzz targets do both: seeded structured draws via the strategies, and
//! the fuzzer's raw input bytes straight into the parsers.
//!
//! The crate grew a second consumer with `magnetite-dht`: the [`dht`]
//! module holds the BEP 5 strategies its property suite and the
//! `krpc_datagrams` fuzz target share, re-exported here so both import
//! paths spell the same definitions.

pub mod dht;

pub use dht::{
    arb_compact_contacts_v4, arb_compact_contacts_v6, arb_contact, arb_krpc_error,
    arb_krpc_message, arb_krpc_query, arb_krpc_response, arb_node_id, arb_token,
    arb_transaction_id, arb_v4_socket_addr, arb_v6_socket_addr,
};

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use magnetite_core::bencode::Value;
use magnetite_core::peer_wire::{self, Message};
use magnetite_core::pex::{ExtHandshake, PexFlags, PexMessage, PexPeer};
use magnetite_core::utp::{Header, PacketType};
use proptest::prelude::*;

/// Arbitrary byte strings, borrowed shape — the leaf of every structured
/// generator here.
pub fn arb_bytes() -> impl Strategy<Value = Cow<'static, [u8]>> {
    proptest::collection::vec(any::<u8>(), 0..64).prop_map(Cow::Owned)
}

/// Arbitrary 20-byte arrays — the infohash, peer id, and node id shape.
pub fn arb_byte_array20() -> impl Strategy<Value = [u8; 20]> {
    proptest::collection::vec(any::<u8>(), 20).prop_map(|bytes| {
        let mut array = [0_u8; 20];
        array.copy_from_slice(&bytes);
        array
    })
}

/// An arbitrary peer wire message: every BEP 3 id, unknown ids that stay
/// preserved for extension round-trips, and BEP 10 extended frames.
pub fn arb_peer_message() -> impl Strategy<Value = Message<'static>> {
    prop_oneof![
        Just(Message::KeepAlive),
        Just(Message::Choke),
        Just(Message::Unchoke),
        Just(Message::Interested),
        Just(Message::NotInterested),
        any::<u32>().prop_map(Message::Have),
        arb_bytes().prop_map(Message::Bitfield),
        (any::<u32>(), any::<u32>(), any::<u32>()).prop_map(|(index, begin, length)| {
            Message::Request {
                index,
                begin,
                length,
            }
        }),
        (any::<u32>(), any::<u32>(), any::<u32>()).prop_map(|(index, begin, length)| {
            Message::Cancel {
                index,
                begin,
                length,
            }
        }),
        any::<u16>().prop_map(Message::Port),
        (any::<u32>(), any::<u32>(), arb_bytes()).prop_map(|(index, begin, block)| {
            Message::Piece {
                index,
                begin,
                block,
            }
        }),
        (10_u8.., arb_bytes())
            .prop_filter("id 20 is the BEP 10 extended frame", |(id, _)| *id
                != peer_wire::MSG_EXTENDED)
            .prop_map(|(id, payload)| Message::Unknown { id, payload }),
        (any::<u8>(), arb_bytes())
            .prop_map(|(ext_id, payload)| Message::Extended { ext_id, payload }),
    ]
}

/// An arbitrary bencode value: ints and byte strings as leaves, lists and
/// dicts as recursion (the same shape the round-trip property drives).
pub fn arb_value() -> impl Strategy<Value = Value<'static>> {
    let leaf = prop_oneof![
        any::<i64>().prop_map(Value::Int),
        arb_bytes().prop_map(Value::Bytes),
    ];
    leaf.prop_recursive(4, 32, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::List),
            proptest::collection::vec((arb_bytes(), inner), 0..8)
                .prop_map(|pairs| Value::Dict(pairs.into_iter().collect())),
        ]
    })
}

/// An arbitrary legal `ut_pex` exchange: deduplicated per family, and
/// never both adding and dropping the same address (the shapes the codec
/// rejects).
pub fn arb_pex_message() -> impl Strategy<Value = PexMessage> {
    let added_v4 = proptest::collection::vec((any::<u32>(), any::<u16>(), any::<u8>()), 0..8)
        .prop_map(|entries| {
            let mut seen: BTreeMap<SocketAddr, PexFlags> = BTreeMap::new();
            for (ip, port, flags) in entries {
                seen.insert(
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port)),
                    PexFlags(flags),
                );
            }
            seen.into_iter()
                .map(|(addr, flags)| PexPeer { addr, flags })
                .collect::<Vec<PexPeer>>()
        });
    let added_v6 = proptest::collection::vec((any::<[u8; 16]>(), any::<u16>(), any::<u8>()), 0..8)
        .prop_map(|entries| {
            let mut seen: BTreeMap<SocketAddr, PexFlags> = BTreeMap::new();
            for (octets, port, flags) in entries {
                seen.insert(
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0)),
                    PexFlags(flags),
                );
            }
            seen.into_iter()
                .map(|(addr, flags)| PexPeer { addr, flags })
                .collect::<Vec<PexPeer>>()
        });
    let dropped_v4 = proptest::collection::vec((any::<u32>(), any::<u16>()), 0..8);
    let dropped_v6 = proptest::collection::vec((any::<[u8; 16]>(), any::<u16>()), 0..8);

    (added_v4, added_v6, dropped_v4, dropped_v6).prop_map(|(added, added6, dropped, dropped6)| {
        let announced: BTreeSet<SocketAddr> =
            added.iter().chain(&added6).map(|peer| peer.addr).collect();
        let dropped: Vec<SocketAddr> = dropped
            .into_iter()
            .map(|(ip, port)| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port)))
            .filter(|addr| !announced.contains(addr))
            .collect();
        let dropped6: Vec<SocketAddr> = dropped6
            .into_iter()
            .map(|(octets, port)| {
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0))
            })
            .filter(|addr| !announced.contains(addr))
            .collect();
        PexMessage {
            added,
            added6,
            dropped,
            dropped6,
        }
    })
}

/// An arbitrary extended handshake with byte-range ids, in-range ports,
/// and UTF-8 strings — exactly the shapes the codec accepts.
pub fn arb_ext_handshake() -> impl Strategy<Value = ExtHandshake> {
    (
        proptest::option::of(any::<u16>()),
        proptest::option::of(any::<u32>()),
        proptest::option::of(
            (any::<u32>(), any::<u16>())
                .prop_map(|(ip, port)| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))),
        ),
        proptest::option::of(any::<[u8; 16]>().prop_map(Ipv6Addr::from)),
        proptest::collection::btree_map("[a-z_0-9]{1,12}", any::<u8>(), 0..4),
        proptest::option::of("[ -~]{0,24}"),
    )
        .prop_map(
            |(listen_port, max_requests, your_ip, ipv6, extensions, client)| ExtHandshake {
                client,
                listen_port,
                extensions,
                max_requests,
                your_ip: your_ip.map(|addr| addr.ip()),
                ipv6,
            },
        )
}

/// An arbitrary uTP header: every type nibble BEP 29 assigns and every
/// field value.
///
/// # Panics
/// Never: the generated type nibble is always in `0..=4`, exactly the
/// range [`PacketType::from_nibble`] assigns, so the internal `expect`
/// cannot fire.
pub fn arb_utp_header() -> impl Strategy<Value = Header> {
    (
        0_u8..=4,
        any::<u16>(),
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
        any::<u16>(),
        any::<u16>(),
    )
        .prop_map(
            |(
                kind,
                connection_id,
                timestamp_us,
                timestamp_diff_us,
                window_size,
                seq_nr,
                ack_nr,
            )| Header {
                packet_type: PacketType::from_nibble(kind).expect("nibbles 0-4 are assigned"),
                connection_id,
                timestamp_us,
                timestamp_diff_us,
                window_size,
                seq_nr,
                ack_nr,
            },
        )
}
