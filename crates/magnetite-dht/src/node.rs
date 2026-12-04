//! The blocking UDP DHT node: client transactions plus a one-datagram
//! server, over plain [`std::net`].
//!
//! This is the I/O edge of the DHT groundwork, and it keeps the tracker
//! client's shape: a UDP socket bound on an ephemeral port, per-call read
//! timeouts, transaction ids matched against replies (stray datagrams are
//! ignored, never fatal), and typed errors for every failure. Unlike the
//! tracker there are *two* halves on one socket — a node both asks and
//! answers — so the server half is a one-datagram [`DhtNode::serve_once`]
//! the caller loops on, single-threaded and runtime-free. All the
//! bookkeeping lives in the runtime-free [`DhtState`] this node composes:
//! the async engine (the plan's "session state machine behind `&self` +
//! internal tasks", the `session` feature) pumps the exact same state, so
//! serving semantics cannot drift between the two engines; this node is
//! the testable substrate both pump.
//!
//! Serving a query does what a BEP 5 node does with the routing table:
//! every answered query first records the sender as a contact, `find_node`
//! replies with the table's closest contacts, `get_peers` issues a
//! rotating announce token and answers with stored peers (falling back to
//! closer contacts when the swarm is empty), and `announce_peer` honors
//! only a token this node issued. Unknown methods get KRPC error 204;
//! malformed datagrams are dropped as data, never crashes.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use magnetite_core::error::{Error, Result};

use crate::krpc::{self, Message, QueryArgs, Response, next_transaction_id};
use crate::node_id::NodeId;
// The shared substrate's public types stay reachable through `node` (the
// path the crate root re-exports), for API compatibility with the
// groundwork release.
use crate::state::{DhtState, reply_from_expected_peer};
pub use crate::state::{GetPeersReply, ServedEvent};

/// Wire size of a receive buffer: KRPC datagrams ride UDP, so nothing
/// beyond one IP datagram can arrive.
const MAX_DATAGRAM_LEN: usize = 65_536;

/// A blocking BEP 5 node: one UDP socket and the shared [`DhtState`] —
/// a Kademlia table, a peer store, and a token issuer — driven by the
/// caller from any executor or none.
#[derive(Debug)]
pub struct DhtNode {
    socket: UdpSocket,
    state: DhtState,
    timeout: Duration,
}

impl DhtNode {
    /// Binds an `IPv4` wildcard socket on an ephemeral port for `self_id`.
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the socket cannot bind or configure.
    pub fn bind(self_id: NodeId, timeout: Duration) -> Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        Ok(Self {
            socket,
            state: DhtState::new(self_id),
            timeout,
        })
    }

    /// This node's Kademlia id.
    #[must_use]
    pub fn self_id(&self) -> NodeId {
        self.state.self_id()
    }

    /// The bound UDP endpoint (the address peers should reach us on).
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the OS cannot report the local address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    /// The routing table this node has built from the queries it answered.
    #[must_use]
    pub fn table(&self) -> &crate::table::RoutingTable {
        self.state.table()
    }

    /// Mutable table access, for callers that seed or drain contacts.
    #[must_use]
    pub fn table_mut(&mut self) -> &mut crate::table::RoutingTable {
        self.state.table_mut()
    }

    /// The peer store this node's announces have filled.
    #[must_use]
    pub fn store(&self) -> &crate::store::PeerStore {
        self.state.store()
    }

    /// Mutable store access, for callers that seed or drain endpoints.
    #[must_use]
    pub fn store_mut(&mut self) -> &mut crate::store::PeerStore {
        self.state.store_mut()
    }

    /// The token issuer this node answers `get_peers` with.
    #[must_use]
    pub fn tokens(&self) -> &crate::store::TokenIssuer {
        self.state.tokens()
    }

    /// Sends a `ping` and returns the replier's node id.
    ///
    /// # Errors
    /// Returns [`Error::Dht`] for timeouts and KRPC error replies, and
    /// [`Error::Io`] for socket failures.
    pub fn ping(&self, addr: SocketAddr) -> Result<NodeId> {
        let transaction_id = next_transaction_id();
        let reply = self.transact(
            &Message::Query {
                transaction_id: std::borrow::Cow::Owned(transaction_id.to_vec()),
                method: crate::krpc::Method::Ping,
                args: QueryArgs::Ping { id: self.self_id() },
            },
            addr,
        )?;
        Ok(reply.id)
    }

    /// Sends `find_node` and returns the replier's closest `IPv4` contacts
    /// for `target` (dual-stack replies ride [`DhtNode::get_peers`]'s
    /// `nodes6` shape).
    ///
    /// # Errors
    /// Same contract as [`DhtNode::ping`].
    pub fn find_node(
        &self,
        addr: SocketAddr,
        target: &NodeId,
    ) -> Result<Vec<crate::contact::Contact>> {
        let transaction_id = next_transaction_id();
        let reply = self.transact(
            &Message::Query {
                transaction_id: std::borrow::Cow::Owned(transaction_id.to_vec()),
                method: crate::krpc::Method::FindNode,
                args: QueryArgs::FindNode {
                    id: self.self_id(),
                    target: *target,
                },
            },
            addr,
        )?;
        Ok(reply.nodes)
    }

    /// Sends `get_peers` and returns the reply's token, endpoints, and
    /// closer contacts. A reply without a token is a typed error — the
    /// client cannot announce without one.
    ///
    /// # Errors
    /// Same contract as [`DhtNode::ping`].
    pub fn get_peers(&self, addr: SocketAddr, info_hash: &[u8; 20]) -> Result<GetPeersReply> {
        let transaction_id = next_transaction_id();
        let reply = self.transact(
            &Message::Query {
                transaction_id: std::borrow::Cow::Owned(transaction_id.to_vec()),
                method: crate::krpc::Method::GetPeers,
                args: QueryArgs::GetPeers {
                    id: self.self_id(),
                    info_hash: *info_hash,
                },
            },
            addr,
        )?;
        let Some(token) = &reply.token else {
            return Err(Error::Dht(
                "the get_peers reply carried no announce token".into(),
            ));
        };
        Ok(GetPeersReply {
            token: token.clone().into_owned(),
            values: reply.values,
            values6: reply.values6,
            nodes: reply.nodes,
            nodes6: reply.nodes6,
        })
    }

    /// Sends `announce_peer`, claiming `info_hash` on `port` with the
    /// `token` a `get_peers` reply issued.
    ///
    /// # Errors
    /// Returns [`Error::Dht`] for timeouts and KRPC error replies (a bad
    /// token comes back as KRPC 203), and [`Error::Io`] for socket failures.
    pub fn announce_peer(
        &self,
        addr: SocketAddr,
        info_hash: &[u8; 20],
        port: u16,
        token: &[u8],
    ) -> Result<()> {
        let transaction_id = next_transaction_id();
        self.transact(
            &Message::Query {
                transaction_id: std::borrow::Cow::Owned(transaction_id.to_vec()),
                method: crate::krpc::Method::AnnouncePeer,
                args: QueryArgs::AnnouncePeer {
                    id: self.self_id(),
                    info_hash: *info_hash,
                    port,
                    token: token.to_vec(),
                    implied_port: false,
                },
            },
            addr,
        )?;
        Ok(())
    }

    /// Answers one datagram (blocking, bounded by the node's read timeout):
    /// parse, record the sender, dispatch, and send the reply. Malformed
    /// datagrams and strays are [`ServedEvent::Malformed`] /
    /// [`ServedEvent::StrayReply`] data — the caller's loop continues.
    ///
    /// # Errors
    /// Returns [`Error::Io`] only when the socket itself fails; every
    /// protocol outcome is a [`ServedEvent`].
    pub fn serve_once(&mut self) -> Result<ServedEvent> {
        let span = tracing::debug_span!("node::serve_once");
        let _enter = span.enter();
        let mut buf = vec![0_u8; MAX_DATAGRAM_LEN];
        let (n, from) = match self.socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(ServedEvent::Timeout);
            }
            Err(err) => return Err(err.into()),
        };
        let message = match krpc::parse(&buf[..n]) {
            Ok(message) => message,
            Err(err) => {
                return Ok(ServedEvent::Malformed {
                    reason: err.to_string(),
                });
            }
        };
        let Message::Query {
            transaction_id,
            method,
            args,
        } = message
        else {
            return Ok(ServedEvent::StrayReply);
        };
        let (event, reply) =
            self.state
                .answer_query(transaction_id.as_ref(), &method, &args, from)?;
        if let Some(bytes) = reply {
            self.socket.send_to(&bytes, from)?;
        }
        Ok(event)
    }

    /// Sends one query and waits for the matching reply: datagrams from a
    /// different source or with a different transaction id are ignored,
    /// never fatal, until the timeout runs out.
    fn transact(&self, query: &Message<'_>, addr: SocketAddr) -> Result<Response<'static>> {
        let span = tracing::debug_span!("node::transact");
        let _enter = span.enter();
        let mut datagram = Vec::with_capacity(128);
        query.encode_into(&mut datagram)?;
        self.socket.send_to(&datagram, addr)?;
        let expected = query_transaction_id(query);
        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Dht(format!("no reply within {:?}", self.timeout)));
            }
            self.socket.set_read_timeout(Some(remaining))?;
            let mut buf = vec![0_u8; MAX_DATAGRAM_LEN];
            let (n, from) = match self.socket.recv_from(&mut buf) {
                Ok(received) => received,
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(Error::Dht(format!("no reply within {:?}", self.timeout)));
                }
                Err(err) => return Err(err.into()),
            };
            if !reply_from_expected_peer(from, addr) {
                continue;
            }
            match krpc::parse(&buf[..n]) {
                Ok(Message::Response(response)) if response.transaction_id.as_ref() == expected => {
                    return Ok(response);
                }
                Ok(Message::Error {
                    transaction_id,
                    code,
                    message,
                }) if transaction_id.as_ref() == expected => {
                    return Err(Error::Dht(format!(
                        "the node replied with KRPC error {code}: {message}"
                    )));
                }
                // Strays and mismatched transaction ids are noise: keep
                // waiting for the real reply until the deadline.
                Ok(_) | Err(_) => {}
            }
        }
    }
}

/// The transaction id of an outgoing query, for reply matching.
fn query_transaction_id<'a>(query: &'a Message<'a>) -> &'a [u8] {
    match query {
        Message::Query { transaction_id, .. } => transaction_id.as_ref(),
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(seed: u8) -> DhtNode {
        DhtNode::bind(NodeId::from_bytes([seed; 20]), Duration::from_secs(2))
            .expect("loopback bind succeeds")
    }

    // The node binds the `0.0.0.0` wildcard, so `local_addr` reports an
    // unspecified host. Sending to `0.0.0.0` is only routable on Linux;
    // macOS and Windows reject it with "No route to host". Retarget the
    // same port on loopback so the datagram is deliverable everywhere.
    fn loopback(addr: SocketAddr) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], addr.port()))
    }

    #[test]
    fn ping_records_the_contact_in_the_table() {
        let server = node(0x11);
        let client = node(0x22);
        let addr = loopback(server.local_addr().expect("local addr"));
        let client_addr = client.local_addr().expect("local addr");
        let handle = std::thread::spawn(move || {
            let mut server = server;
            let event = server.serve_once().expect("serve succeeds");
            (server, event)
        });
        let id = client.ping(addr).expect("pong");
        let (server, event) = handle.join().expect("server thread");
        assert_eq!(id, NodeId::from_bytes([0x11; 20]));
        // The datagram source carries the interface address (127.0.0.1 on
        // loopback), not the wildcard address `local_addr` reports.
        assert_eq!(
            event,
            ServedEvent::Pinged {
                contact: crate::contact::Contact {
                    id: NodeId::from_bytes([0x22; 20]),
                    addr: SocketAddr::from(([127, 0, 0, 1], client_addr.port())),
                }
            }
        );
        assert_eq!(server.table().len(), 1);
    }

    #[test]
    fn a_silent_peer_times_out_with_a_typed_error() {
        let client = node(0x33);
        // Bind a socket that never answers.
        let listener = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let err = client
            .ping(addr)
            .expect_err("a silent peer is a typed timeout");
        assert!(err.to_string().contains("no reply"), "got {err}");
    }

    #[test]
    fn serve_once_reports_malformed_datagrams_as_data() {
        let mut server = node(0x44);
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        probe
            .send_to(
                b"not bencode",
                loopback(server.local_addr().expect("local addr")),
            )
            .expect("sent");
        match server.serve_once().expect("serve succeeds") {
            ServedEvent::Malformed { reason } => {
                assert!(reason.contains("bencode"), "got {reason}");
            }
            other => panic!("expected a malformed event, got {other:?}"),
        }
    }

    #[test]
    fn serve_once_times_out_instead_of_hanging() {
        let mut server = node(0x55);
        assert_eq!(
            server.serve_once().expect("serve succeeds"),
            ServedEvent::Timeout
        );
    }

    #[test]
    fn stored_v6_endpoints_route_to_values6_not_values() {
        // The store records the source address family; the dispatch splits
        // values by family so a v6 endpoint is never mangled into a 6-byte
        // v4 entry.
        let mut store = crate::store::PeerStore::new();
        let v6: SocketAddr = "[2001:db8::1]:6881".parse().expect("parses");
        store.announce(&[0x09; 20], v6);
        let (values, values6): (Vec<SocketAddr>, Vec<SocketAddr>) = store
            .peers(&[0x09; 20])
            .iter()
            .copied()
            .partition(std::net::SocketAddr::is_ipv4);
        assert!(values.is_empty(), "no v4 endpoint was stored");
        assert_eq!(values6, vec![v6]);
    }
}
