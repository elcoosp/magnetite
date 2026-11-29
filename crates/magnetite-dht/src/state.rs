//! The runtime-free DHT state machine: the substrate the blocking node and
//! the async session pump.
//!
//! Every DHT engine the plan described shares the same bookkeeping — a
//! routing table, a peer store, a token issuer, and the answer logic that
//! turns one parsed query into one reply datagram. `ARCHITECTURE.md` §9,
//! the **M2** row, pins the async half as a *"session state machine behind
//! `&self` + internal tasks"*; this module is the state machine half: no
//! socket, no executor, no clock beyond the [`Instant`] stamps the caller
//! supplies. [`crate::node::DhtNode`] drives it one datagram at a time over
//! blocking [`std::net`], and the `session` feature's async engine drives
//! it from internal `tokio` tasks — both engines pump the exact same
//! [`DhtState`], so serving semantics cannot drift between them.
//!
//! The refresh bookkeeping lives here too: a bucket counts as stale when it
//! was never probed or when its last probe is older than the caller's
//! budget, and [`DhtState::stale_buckets`] hands back `(bucket, probe
//! target)` pairs for the refresh task to look up. The probe target is
//! derived deterministically from the filler bytes the caller passes, so
//! the runtime-free tests can pin the geometry while the session draws the
//! filler from the platform's hasher seed.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use magnetite_core::error::Result;

use crate::contact::Contact;
use crate::krpc::{METHOD_UNKNOWN_ERROR, Message, Method, PROTOCOL_ERROR, QueryArgs, Response};
use crate::node_id::NodeId;
use crate::store::{PeerStore, TokenIssuer};
use crate::table::{InsertOutcome, KBUCKET_SIZE, RoutingTable};

/// What one served datagram turned into, for callers that log, test, or
/// drive swarm logic off the answers their node gave.
///
/// The answered-method set tracks [`crate::krpc::Method`], so the enum is
/// `#[non_exhaustive]` (the M4 hardening seam): a method a future drop
/// learns to answer lands as data in callers' catch-all arms, never a
/// compile break.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServedEvent {
    /// A `ping` was answered; the sender is now a table contact.
    Pinged {
        /// The sender's contact (id from the query, address from the
        /// datagram source).
        contact: Contact,
    },
    /// A `find_node` was answered with `returned` contacts.
    NeighborsServed {
        /// The sender's contact.
        contact: Contact,
        /// How many contacts the reply carried.
        returned: usize,
    },
    /// A `get_peers` was answered with a fresh token and `peers_returned`
    /// stored endpoints.
    PeersServed {
        /// The sender's contact.
        contact: Contact,
        /// The swarm that was asked about.
        info_hash: [u8; 20],
        /// How many `values`/`values6` entries the reply carried.
        peers_returned: usize,
    },
    /// An `announce_peer` was accepted and recorded.
    AnnounceAccepted {
        /// The sender's contact.
        contact: Contact,
        /// The swarm that was announced.
        info_hash: [u8; 20],
        /// The peer port that was stored (the announced one, or the
        /// datagram's source port under `implied_port`).
        stored_port: u16,
    },
    /// An `announce_peer` was refused: the token did not verify, and a
    /// KRPC 203 protocol error went back.
    TokenRefused {
        /// The sender's contact.
        contact: Contact,
        /// The swarm the announce claimed.
        info_hash: [u8; 20],
    },
    /// An unknown method was answered with KRPC error 204.
    UnknownMethod {
        /// The transaction id the error reply echoed.
        transaction_id: Vec<u8>,
    },
    /// A datagram failed to parse and was dropped as data — no reply, no
    /// crash; the loop lives on.
    Malformed {
        /// The parse failure, for the caller's log.
        reason: String,
    },
    /// A response or error datagram arrived while serving and no client
    /// transaction was waiting for it. The async engine pairs in-flight
    /// client state with the socket; this groundwork drops the stray.
    StrayReply,
    /// The read timeout elapsed with no datagram.
    Timeout,
}

/// What a `get_peers` reply hands the caller: the token for the upcoming
/// announce plus the swarm endpoints and closer contacts the node knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetPeersReply {
    /// The announce token to echo in `announce_peer`.
    pub token: Vec<u8>,
    /// Compact `IPv4` peer endpoints, most recent first.
    pub values: Vec<SocketAddr>,
    /// Compact `IPv6` peer endpoints, when the node knows dual-stack peers.
    pub values6: Vec<SocketAddr>,
    /// `IPv4` contacts closer to the swarm than the replier.
    pub nodes: Vec<Contact>,
    /// `IPv6` contacts closer to the swarm than the replier.
    pub nodes6: Vec<Contact>,
}

/// The runtime-free DHT state machine: a Kademlia table, a peer store, a
/// token issuer, and the answer logic — everything the blocking node and
/// the async session share.
#[derive(Debug)]
pub struct DhtState {
    self_id: NodeId,
    table: RoutingTable,
    store: PeerStore,
    tokens: TokenIssuer,
    /// When each bucket last saw a refresh probe (`None` = never probed).
    refreshed_at: [Option<Instant>; 160],
}

impl DhtState {
    /// A state machine rooted at `self_id`.
    #[must_use]
    pub fn new(self_id: NodeId) -> Self {
        Self {
            self_id,
            table: RoutingTable::new(self_id),
            store: PeerStore::new(),
            tokens: TokenIssuer::new(),
            refreshed_at: std::array::from_fn(|_| None),
        }
    }

    /// This node's Kademlia id.
    #[must_use]
    pub fn self_id(&self) -> NodeId {
        self.self_id
    }

    /// The routing table built from the queries answered and replies heard.
    #[must_use]
    pub fn table(&self) -> &RoutingTable {
        &self.table
    }

    /// Mutable table access, for callers that seed or drain contacts.
    #[must_use]
    pub fn table_mut(&mut self) -> &mut RoutingTable {
        &mut self.table
    }

    /// The peer store the announces have filled.
    #[must_use]
    pub fn store(&self) -> &PeerStore {
        &self.store
    }

    /// Mutable store access, for callers that seed or drain endpoints.
    #[must_use]
    pub fn store_mut(&mut self) -> &mut PeerStore {
        &mut self.store
    }

    /// The token issuer queries are answered with.
    #[must_use]
    pub fn tokens(&self) -> &TokenIssuer {
        &self.tokens
    }

    /// Records a contact the same way every answered query does — a no-op
    /// for our own id, a refresh for known ids, and the caller decides what
    /// a full bucket means (the eviction seam stays with the caller).
    pub fn record_contact(&mut self, contact: Contact) -> InsertOutcome {
        self.table.insert(contact)
    }

    /// The up-to-`count` contacts closest to `target` that are not in
    /// `exclude` (by id) — the starting candidate set and per-round refill
    /// an iterative lookup consumes.
    #[must_use]
    pub fn candidates_for(
        &self,
        target: &NodeId,
        exclude: &[NodeId],
        count: usize,
    ) -> Vec<Contact> {
        let mut candidates = self.table.closest_to(target, usize::MAX);
        candidates.retain(|candidate| !exclude.contains(&candidate.id));
        candidates.truncate(count);
        candidates
    }

    /// A probe id for `bucket`: it differs from our id with its highest set
    /// bit exactly at the bucket's split point, so
    /// [`NodeId::bucket_index`] answers `Some(bucket)`. The bits below the
    /// split point come from `filler`, which lets callers randomize the
    /// probe while the runtime-free tests pin the geometry.
    #[must_use]
    pub fn probe_id_for_bucket(&self, bucket: u8, filler: [u8; 20]) -> NodeId {
        let split = usize::from(159 - bucket.min(159));
        let byte = split / 8;
        let bit = split % 8;
        let mut bytes = *self.self_id.as_bytes();
        // Force the split bit to differ; everything strictly below it (the
        // low half of this byte and every later byte) rides the filler.
        bytes[byte] ^= 0x80_u8 >> bit;
        let low_mask = if bit == 7 { 0 } else { 0x7F_u8 >> bit };
        bytes[byte] ^= filler[byte] & low_mask;
        for later in (byte + 1)..bytes.len() {
            bytes[later] ^= filler[later];
        }
        NodeId::from_bytes(bytes)
    }

    /// Marks `bucket` probed at `at`, so it stops counting as stale until
    /// the next budget elapses.
    pub fn note_bucket_refresh(&mut self, bucket: u8, at: Instant) {
        if let Some(slot) = self.refreshed_at.get_mut(usize::from(bucket)) {
            *slot = Some(at);
        }
    }

    /// The stale buckets as `(bucket, probe target)` pairs, capped at
    /// `limit` per cycle: a bucket is stale when it holds contacts but was
    /// never probed, or its last probe is older than `max_age`.
    #[must_use]
    pub fn stale_buckets(
        &self,
        now: Instant,
        max_age: Duration,
        limit: usize,
        filler: [u8; 20],
    ) -> Vec<(u8, NodeId)> {
        let mut stale: Vec<(u8, NodeId)> = (0_u8..=159)
            .filter(|bucket| self.table.bucket_len(*bucket) > 0)
            .filter(|bucket| {
                self.refreshed_at[usize::from(*bucket)]
                    .is_none_or(|at| now.duration_since(at) >= max_age)
            })
            .map(|bucket| (bucket, self.probe_id_for_bucket(bucket, filler)))
            .collect();
        stale.truncate(limit);
        stale
    }

    /// Builds the reply for a parsed query — `(event, optional reply
    /// datagram)`. Error replies (`204`, bad token) come back already
    /// encoded in the slot, everything else is encoded once on the way out.
    ///
    /// # Errors
    /// Returns the taxonomy's `magnetite_core::Error` only when the reply
    /// datagram cannot be encoded — every protocol outcome is an
    /// [`ServedEvent`].
    pub fn answer_query(
        &mut self,
        transaction_id: &[u8],
        method: &Method,
        args: &QueryArgs,
        from: SocketAddr,
    ) -> Result<(ServedEvent, Option<Vec<u8>>)> {
        // Unknown method (or a known one with unknown-shaped arguments —
        // the parser never produces that pair, but the dispatch stays
        // total): answer KRPC 204 / 203 with the caller's transaction id.
        let unknown = matches!(method, Method::Unknown(_)) || matches!(args, QueryArgs::Unknown);
        if unknown {
            let (code, text) = if matches!(method, Method::Unknown(_)) {
                (METHOD_UNKNOWN_ERROR, "Method Unknown")
            } else {
                (PROTOCOL_ERROR, "Malformed arguments")
            };
            let reply = krpc_error_datagram(transaction_id, code, text)?;
            let event = if matches!(method, Method::Unknown(_)) {
                ServedEvent::UnknownMethod {
                    transaction_id: transaction_id.to_vec(),
                }
            } else {
                ServedEvent::Malformed {
                    reason: "known method with unknown arguments".into(),
                }
            };
            return Ok((event, Some(reply)));
        }
        // The parser never produces a known method with unknown-shaped
        // arguments; treat one as malformed data if it ever slips through.
        let Some(contact) = contact_from_args(args, from) else {
            return Ok((
                ServedEvent::Malformed {
                    reason: "known method with unknown arguments".into(),
                },
                None,
            ));
        };
        // Every answered query records the sender, exactly what a BEP 5
        // node does with its routing table.
        let _ = self.table.insert(contact.clone());
        match args {
            QueryArgs::Ping { .. } => Ok((
                ServedEvent::Pinged { contact },
                Some(response_datagram(&Response::pong(
                    transaction_id.to_vec(),
                    self.self_id,
                ))?),
            )),
            QueryArgs::FindNode { target, .. } => {
                let nodes = self.table.closest_to(target, KBUCKET_SIZE);
                let returned = nodes.len();
                Ok((
                    ServedEvent::NeighborsServed { contact, returned },
                    Some(response_datagram(&Response::neighbors(
                        transaction_id.to_vec(),
                        self.self_id,
                        nodes,
                    ))?),
                ))
            }
            QueryArgs::GetPeers { info_hash, .. } => {
                let token = self.tokens.issue(&from).to_vec();
                let (values, values6) = self.split_stored_peers(info_hash);
                let peers_returned = values.len() + values6.len();
                let target = NodeId::from_bytes(*info_hash);
                let nodes = self.table.closest_to(&target, KBUCKET_SIZE);
                let reply = Response::get_peers(
                    transaction_id.to_vec(),
                    self.self_id,
                    token,
                    values,
                    nodes,
                );
                Ok((
                    ServedEvent::PeersServed {
                        contact,
                        info_hash: *info_hash,
                        peers_returned,
                    },
                    Some(response_datagram(&reply)?),
                ))
            }
            QueryArgs::AnnouncePeer { .. } => {
                self.answer_announce(transaction_id, contact, args, from)
            }
            // Unreachable — the `unknown` branch above answers
            // `QueryArgs::Unknown` with KRPC 203 before the dispatch gets
            // here — but the arm stays total, and reports the *malformed*
            // verdict rather than a phantom `Timeout` if the invariant
            // above ever drifts.
            QueryArgs::Unknown => Ok((
                ServedEvent::Malformed {
                    reason: "unknown arguments reached the dispatch".into(),
                },
                None,
            )),
        }
    }

    /// The `announce_peer` half of the dispatch: verify the token, store
    /// the claim, and answer.
    fn answer_announce(
        &mut self,
        transaction_id: &[u8],
        contact: Contact,
        args: &QueryArgs,
        from: SocketAddr,
    ) -> Result<(ServedEvent, Option<Vec<u8>>)> {
        let QueryArgs::AnnouncePeer {
            info_hash,
            port,
            token,
            implied_port,
            ..
        } = args
        else {
            return Ok((ServedEvent::Timeout, None));
        };
        if !self.tokens.verify(&from, token) {
            let reply = krpc_error_datagram(
                transaction_id,
                PROTOCOL_ERROR,
                "announce token did not verify",
            )?;
            return Ok((
                ServedEvent::TokenRefused {
                    contact,
                    info_hash: *info_hash,
                },
                Some(reply),
            ));
        }
        let stored_port = if *implied_port { from.port() } else { *port };
        self.store
            .announce(info_hash, SocketAddr::new(from.ip(), stored_port));
        Ok((
            ServedEvent::AnnounceAccepted {
                contact,
                info_hash: *info_hash,
                stored_port,
            },
            Some(response_datagram(&Response::announce(
                transaction_id.to_vec(),
                self.self_id,
            ))?),
        ))
    }

    /// Splits the stored endpoints for one swarm into the `values` (IPv4)
    /// and `values6` (IPv6) shapes the reply encodes.
    fn split_stored_peers(&self, info_hash: &[u8; 20]) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
        let (mut values, mut values6) = (Vec::new(), Vec::new());
        for peer in self.store.peers(info_hash) {
            if peer.is_ipv4() {
                values.push(*peer);
            } else {
                values6.push(*peer);
            }
        }
        (values, values6)
    }
}

/// Whether a reply datagram plausibly answers the query we sent to `addr`:
/// port and address family must match. Full-address equality would reject
/// every reply from a wildcard-bound node — its local address reports
/// `0.0.0.0:port`, while the OS stamps replies with the interface address
/// (`127.0.0.1:port` on loopback) — so the port carries the match.
#[must_use]
pub fn reply_from_expected_peer(from: SocketAddr, addr: SocketAddr) -> bool {
    from.port() == addr.port() && from.is_ipv4() == addr.is_ipv4()
}

/// Builds a contact from a query's sender id and datagram source.
fn contact_from_args(args: &QueryArgs, from: SocketAddr) -> Option<Contact> {
    let id = match args {
        QueryArgs::Ping { id }
        | QueryArgs::FindNode { id, .. }
        | QueryArgs::GetPeers { id, .. }
        | QueryArgs::AnnouncePeer { id, .. } => *id,
        QueryArgs::Unknown => return None,
    };
    Some(Contact { id, addr: from })
}

/// Encodes a KRPC error reply datagram.
fn krpc_error_datagram(transaction_id: &[u8], code: u32, message: &str) -> Result<Vec<u8>> {
    Message::Error {
        transaction_id: std::borrow::Cow::Owned(transaction_id.to_vec()),
        code,
        message: message.to_owned(),
    }
    .encode_to_vec()
}

/// Encodes a response datagram.
fn response_datagram(response: &Response<'_>) -> Result<Vec<u8>> {
    Message::Response(response.clone()).encode_to_vec()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn state() -> DhtState {
        DhtState::new(NodeId::from_bytes([0x40; 20]))
    }

    fn contact(byte: u8, port: u16) -> Contact {
        Contact {
            id: NodeId::from_bytes([byte; 20]),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        }
    }

    #[test]
    fn candidates_for_rank_by_distance_and_skip_the_excluded() {
        let mut state = state();
        for byte in [0x41_u8, 0x42, 0x43, 0x44] {
            state.record_contact(contact(byte, u16::from(byte)));
        }
        let target = NodeId::from_bytes([0x41; 20]);
        let candidates = state.candidates_for(&target, &[NodeId::from_bytes([0x43; 20])], 2);
        let ids: Vec<u8> = candidates.iter().map(|c| c.id.as_bytes()[0]).collect();
        assert_eq!(ids, vec![0x41, 0x42], "closest first, 0x43 excluded");
    }

    #[test]
    fn probe_ids_land_in_the_named_bucket() {
        let state = state();
        let filler = [0x13_u8; 20];
        for bucket in [0_u8, 1, 7, 80, 159] {
            let probe = state.probe_id_for_bucket(bucket, filler);
            assert_eq!(
                state.self_id().bucket_index(&probe),
                Some(bucket),
                "probe {probe} sits in bucket {bucket}"
            );
        }
        // Different fillers probe different corners of the same bucket.
        let first = state.probe_id_for_bucket(9, [1; 20]);
        let second = state.probe_id_for_bucket(9, [2; 20]);
        assert_ne!(first, second);
        assert_eq!(state.self_id().bucket_index(&first), Some(9));
        assert_eq!(state.self_id().bucket_index(&second), Some(9));
    }

    #[test]
    fn stale_buckets_flag_occupied_buckets_and_age_out() {
        let mut state = state();
        state.record_contact(contact(0x41, 1));
        state.record_contact(contact(0x42, 2));
        let t0 = Instant::now();
        let max_age = Duration::from_millis(50);
        // Never probed: every occupied bucket is stale immediately.
        let first = state.stale_buckets(t0, max_age, 10, [0; 20]);
        assert_eq!(first.len(), 2, "both occupied buckets are stale");
        // The probes sit in the buckets they probe.
        for (bucket, probe) in &first {
            assert_eq!(state.self_id().bucket_index(probe), Some(*bucket));
        }
        // The limit caps the batch.
        assert_eq!(state.stale_buckets(t0, max_age, 1, [0; 20]).len(), 1);
        // Marked fresh: nothing is stale any more.
        for (bucket, _) in &first {
            state.note_bucket_refresh(*bucket, t0);
        }
        assert_eq!(state.stale_buckets(t0, max_age, 10, [0; 20]), []);
        // Past the budget the buckets go stale again.
        let t1 = t0 + max_age + Duration::from_millis(1);
        assert_eq!(state.stale_buckets(t1, max_age, 10, [0; 20]).len(), 2);
    }
}
