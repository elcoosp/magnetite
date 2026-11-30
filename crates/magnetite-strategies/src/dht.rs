//! The DHT half of the shared strategies: BEP 5 KRPC datagrams, node ids,
//! and compact contacts — the shapes `magnetite-dht`'s property suite and
//! the `krpc_datagrams` fuzz target both draw.
//!
//! `ARCHITECTURE.md` §9, the **M4** row, pins the derivation contract:
//!
//! > Library API hardening, fuzzing in CI (`cargo-fuzz`), semver checks |
//! > Fuzz targets derived from `tests/properties.rs` strategies.
//!
//! The `magnetite-dht` crate shipped after that contract did, and its
//! `tests/properties.rs` grew local generators — a second source of truth
//! the fuzz scaffold could not see. This module closes the seam: every
//! generator the DHT suite uses lives here as a public strategy, the
//! suite imports these exact definitions, and the KRPC fuzz target draws
//! the same stream. A shape the suite starts generating, the fuzzer
//! immediately explores; nothing drifts between the two.
//!
//! The strategies generate *legal* BEP 5 shapes — the exact round-trip
//! shapes the codec accepts, with the family pairing the encoder routes:
//! `values`/`nodes` carry IPv4 endpoints, `values6`/`nodes6` carry IPv6.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use magnetite_dht::contact::Contact;
use magnetite_dht::krpc::{Message, Method, QueryArgs};
use magnetite_dht::node_id::NodeId;
use proptest::prelude::*;

/// An arbitrary 160-bit node id: the info-hash-sized key space every
/// query id, target id, and routing-table entry draws from.
///
/// # Panics
/// Never: the strategy fixes the vector's length at 20, so the internal
/// `expect` cannot fire.
pub fn arb_node_id() -> impl Strategy<Value = NodeId> {
    proptest::collection::vec(any::<u8>(), 20)
        .prop_map(|bytes| NodeId::from_bytes(bytes.try_into().expect("strategy fixes len at 20")))
}

/// An arbitrary IPv4 socket address: every byte of the address plus any
/// port, the full space the compact 6-byte peer form encodes (the port
/// rides big-endian, so `0` round-trips too).
pub fn arb_v4_socket_addr() -> impl Strategy<Value = SocketAddr> {
    (any::<u32>(), any::<u16>())
        .prop_map(|(bits, port)| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(bits), port)))
}

/// An arbitrary IPv6 socket address: every byte of the address plus any
/// port, the full space the compact 18-byte peer form encodes.
pub fn arb_v6_socket_addr() -> impl Strategy<Value = SocketAddr> {
    (any::<[u8; 16]>(), any::<u16>()).prop_map(|(octets, port)| {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0))
    })
}

/// An arbitrary contact of either address family: a node id plus a
/// socket address, the routing-table entry the compact codecs tile into
/// 26-byte (IPv4) or 38-byte (IPv6) wire entries.
pub fn arb_contact() -> impl Strategy<Value = Contact> {
    (
        arb_node_id(),
        proptest::bool::ANY,
        arb_v4_socket_addr(),
        arb_v6_socket_addr(),
    )
        .prop_map(|(id, wants_v6, v4, v6)| Contact {
            id,
            addr: if wants_v6 { v6 } else { v4 },
        })
}

/// A list of IPv4-only contacts, the legal shape of a `nodes` return
/// field: the compact `nodes` byte string tiles in 26-byte strides, so a
/// mixed-family list would not parse back.
pub fn arb_compact_contacts_v4() -> impl Strategy<Value = Vec<Contact>> {
    proptest::collection::vec(
        (arb_node_id(), arb_v4_socket_addr()).prop_map(|(id, addr)| Contact { id, addr }),
        0..8,
    )
}

/// A list of IPv6-only contacts, the legal shape of a `nodes6` return
/// field (38-byte strides, same family rule as `nodes`).
pub fn arb_compact_contacts_v6() -> impl Strategy<Value = Vec<Contact>> {
    proptest::collection::vec(
        (arb_node_id(), arb_v6_socket_addr()).prop_map(|(id, addr)| Contact { id, addr }),
        0..8,
    )
}

/// A BEP 5 transaction id: byte strings up to the parser's 8-byte cap,
/// the range `krpc::parse` accepts on the wire.
pub fn arb_transaction_id() -> impl Strategy<Value = Cow<'static, [u8]>> {
    proptest::collection::vec(any::<u8>(), 1..=8).prop_map(Cow::Owned)
}

/// An announce token: opaque bytes on the wire, any length up to the
/// fixture space the store's issuer hands out.
pub fn arb_token() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..=16)
}

/// An arbitrary KRPC query: the four BEP 5 methods in their argument
/// shapes, plus the lenient unknown-method query the parser admits so a
/// node can answer KRPC error 204.
///
/// The `announce_peer` arm keeps `port` at `0` whenever `implied_port` is
/// set — the encoder omits the `port` field for implied ports and the
/// parser answers `0`, so that pairing is the exact round-trip shape.
pub fn arb_krpc_query() -> impl Strategy<Value = Message<'static>> {
    (
        arb_transaction_id(),
        arb_node_id(),
        arb_node_id(),
        any::<u16>(),
        arb_token(),
        proptest::bool::ANY,
        proptest::bool::ANY,
    )
        .prop_map(
            |(txid, id, other, port, token, unknown_method, implied_port)| {
                let info_hash = *other.as_bytes();
                if unknown_method {
                    return Message::Query {
                        transaction_id: txid,
                        method: Method::Unknown(Cow::Owned("impolite".to_owned())),
                        args: QueryArgs::Unknown,
                    };
                }
                let method_seed = id.as_bytes()[0];
                match method_seed % 4 {
                    0 => Message::Query {
                        transaction_id: txid,
                        method: Method::Ping,
                        args: QueryArgs::Ping { id },
                    },
                    1 => Message::Query {
                        transaction_id: txid,
                        method: Method::FindNode,
                        args: QueryArgs::FindNode { id, target: other },
                    },
                    2 => Message::Query {
                        transaction_id: txid,
                        method: Method::GetPeers,
                        args: QueryArgs::GetPeers { id, info_hash },
                    },
                    _ => Message::Query {
                        transaction_id: txid,
                        method: Method::AnnouncePeer,
                        args: QueryArgs::AnnouncePeer {
                            id,
                            info_hash,
                            port: if implied_port { 0 } else { port },
                            token,
                            implied_port,
                        },
                    },
                }
            },
        )
}

/// An arbitrary KRPC response: the required replier id, the optional
/// token, and every optional list field in its legal family — `values`
/// (IPv4) and `values6` (IPv6) as compact peer lists, `nodes` (IPv4) and
/// `nodes6` (IPv6) as compact contact strings.
pub fn arb_krpc_response() -> impl Strategy<Value = Message<'static>> {
    (
        arb_transaction_id(),
        arb_node_id(),
        arb_token(),
        proptest::collection::vec(arb_v4_socket_addr(), 0..8),
        proptest::collection::vec(arb_v6_socket_addr(), 0..8),
        proptest::collection::vec(arb_compact_contacts_v4(), 0..8),
        proptest::collection::vec(arb_compact_contacts_v6(), 0..8),
    )
        .prop_map(|(txid, id, token, values, values6, nodes, nodes6)| {
            Message::Response(magnetite_dht::krpc::Response {
                transaction_id: txid,
                id,
                token: (!token.is_empty()).then_some(Cow::Owned(token)),
                values,
                values6,
                nodes: nodes.into_iter().flatten().collect(),
                nodes6: nodes6.into_iter().flatten().collect(),
            })
        })
}

/// An arbitrary KRPC error reply: one of the four BEP 5 codes and a
/// printable-ASCII message (the parser round-trips messages through
/// UTF-8 lossy conversion, so the legal shape stays valid UTF-8).
pub fn arb_krpc_error() -> impl Strategy<Value = Message<'static>> {
    (arb_transaction_id(), 201_u32..=204, "[ -~]{0,24}").prop_map(|(txid, code, message)| {
        Message::Error {
            transaction_id: txid,
            code,
            message,
        }
    })
}

/// An arbitrary legal KRPC datagram: queries, responses, and error
/// replies weighted toward the shapes a real node serves and answers.
/// This is the strategy the round-trip property and the `krpc_datagrams`
/// fuzz target share.
pub fn arb_krpc_message() -> impl Strategy<Value = Message<'static>> {
    prop_oneof![
        3 => arb_krpc_query(),
        3 => arb_krpc_response(),
        1 => arb_krpc_error(),
    ]
}
