//! # `session` — the async DHT session engine (the plan's M2 async half)
//!
//! The blocking [`crate::node::DhtNode`] is the testable substrate: one
//! datagram in, one answer out, the caller loops. What the plan's **M2** row
//! adds on top is the *session* — its exact words are a *"session state
//! machine behind `&self` + internal tasks"*, and the crate's groundwork
//! docs narrow the capability to three names: *iterative lookups,
//! bootstrap, table refresh*. This module is that engine:
//!
//! - **Behind `&self`**: every public method takes `&self`. The mutable
//!   state ([`DhtState`]: table, store, tokens) lives in one
//!   `Arc<Mutex<DhtState>>` that the internal tasks and the caller's
//!   methods share, so a session is handed around freely while its tasks
//!   run.
//! - **Internal tasks**: [`DhtSession::bind`] spawns two — the responder,
//!   which reads datagrams off the socket and pumps them through
//!   [`DhtState::answer_query`] (routing replies to the waiting client
//!   transactions), and the refresher, which wakes on the configured
//!   interval and re-probes stale buckets through
//!   [`DhtSession::refresh_once`].
//! - **Iterative lookups**: [`DhtSession::lookup`] walks the swarm with
//!   `alpha` concurrent `find_node` rounds (configurable), feeding every
//!   reply's contacts back into the candidate set until the closest
//!   responders are exhausted. [`DhtSession::peers_for`] reuses the same
//!   rounds with `get_peers` to drain swarm endpoints.
//! - **Swarm announce**: [`DhtSession::announce`] completes the BEP 5 loop
//!   the blocking [`crate::node::DhtNode::announce_peer`] starts: the same
//!   `get_peers` rounds collect every responder's announce token, and the
//!   `announce_peer` queries echo them back so the swarm's peer stores list
//!   this endpoint. The claim's outcome is data
//!   ([`AnnounceOutcome`]): per-responder failures are logged, never fatal.
//! - **Bootstrap**: [`DhtSession::bootstrap`] pings the seeds (recording
//!   every answerer), runs the self-lookup that fills the table from the
//!   seeds' neighbors, and marks the contacted buckets fresh.
//! - **Table refresh**: [`DhtSession::refresh_once`] probes up to
//!   `refresh_batch` stale buckets — the refresh seam the routing table's
//!   `BucketFull` groundwork shipped with — and is what the internal
//!   refresher task calls.
//!
//! ## House rules, unchanged from the blocking engine
//!
//! - Adversarial datagrams are *data*: malformed input is dropped and
//!   counted, never fatal — the responder lives on.
//! - One error taxonomy: every failure surfaces as
//!   [`magnetite_core::Error`] with a stable diagnostic code and help text.
//! - `tracing` spans ride the seams (`session::lookup`, `session::bootstrap`,
//!   `session::refresh`); they are no-ops until a subscriber is installed.
//! - The serving semantics come from the same [`DhtState::answer_query`]
//!   the blocking node pumps, so a datagram answered here is byte-for-byte
//!   the answer [`crate::node::DhtNode`] would have given.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use magnetite_core::error::{Error, Result};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

use crate::contact::Contact;
use crate::krpc::{self, Message, Method, QueryArgs, Response, next_transaction_id};
use crate::node_id::NodeId;
use crate::state::DhtState;
use crate::table::KBUCKET_SIZE;

/// The knobs the session engine runs with; defaults follow BEP 5 practice.
///
/// The fields are plain so embedders can tune one without a builder: start
/// from [`SessionConfig::new`] and overwrite what differs.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// This session's Kademlia id.
    pub self_id: NodeId,
    /// How many peers one lookup round asks concurrently (Kademlia's
    /// `alpha`). Defaults to 3.
    pub alpha: usize,
    /// How long one client transaction waits for its reply before the
    /// query is abandoned as data. Defaults to 2 s.
    pub request_timeout: Duration,
    /// How long a bucket counts as fresh after its last probe; the
    /// internal refresher re-probes buckets that age past this. A zero
    /// interval disables the refresher task. Defaults to 15 min.
    pub refresh_interval: Duration,
    /// How many stale buckets one refresh cycle probes, so a long-idle
    /// table is re-spread over cycles instead of bursting. Defaults to 2.
    pub refresh_batch: usize,
}

impl SessionConfig {
    /// The default configuration for `self_id`: `alpha` 3, a 2 s request
    /// timeout, a 15 min refresh interval, 2 buckets per refresh cycle.
    #[must_use]
    pub fn new(self_id: NodeId) -> Self {
        Self {
            self_id,
            alpha: 3,
            request_timeout: Duration::from_secs(2),
            refresh_interval: Duration::from_secs(900),
            refresh_batch: 2,
        }
    }
}

/// One snapshot of the session engine's counters and shared state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStats {
    /// Contacts the routing table holds.
    pub table_len: usize,
    /// How many K-buckets hold at least one contact.
    pub occupied_buckets: usize,
    /// How many swarms have at least one announced endpoint.
    pub swarms: usize,
    /// Queries the responder has answered.
    pub queries_answered: u64,
    /// Response/error datagrams that matched no pending transaction —
    /// data, dropped.
    pub strays_dropped: u64,
    /// Datagrams that failed to parse — data, dropped.
    pub malformed_dropped: u64,
    /// Iterative lookups run (bootstrap's self-lookup and refresh probes
    /// included).
    pub lookups_run: u64,
    /// Refresh cycles run (the internal task's included).
    pub refresh_cycles: u64,
    /// Swarm announces run through [`DhtSession::announce`].
    pub announces_run: u64,
}

/// The reply a waiting client transaction receives: either the response it
/// asked for, or the KRPC error the replier sent back — both data.
enum Reply {
    /// The response the transaction waited for.
    Response(Response<'static>),
    /// The replier refused the query with a KRPC error.
    KrpcError {
        /// The KRPC error code (201-204 in practice).
        code: u32,
        /// The replier's error text.
        message: String,
    },
}

/// The atomics behind [`SessionStats`].
#[derive(Debug, Default)]
struct Counters {
    queries_answered: AtomicU64,
    strays_dropped: AtomicU64,
    malformed_dropped: AtomicU64,
    lookups_run: AtomicU64,
    refresh_cycles: AtomicU64,
    announces_run: AtomicU64,
}

/// What one [`DhtSession::announce`] produced: the claim's per-responder
/// verdicts as data, the way every edge of the stack reports the swarm.
///
/// Per-responder failures live in [`AnnounceOutcome::missed`] — a timeout,
/// a KRPC error reply (a bad token comes back as KRPC 203), or a socket
/// hiccup — because one dead responder must never sink the announce; the
/// method only errors when *no* node responded to the token walk at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnounceOutcome {
    /// The swarm the announce claimed.
    pub info_hash: [u8; 20],
    /// The nodes that answered the `announce_peer` with a plain response —
    /// their peer stores now list this endpoint, and a later `get_peers`
    /// returns it to whoever asks.
    pub accepted: Vec<Contact>,
    /// The nodes that issued a token but whose announce did not land:
    /// timeouts, KRPC error replies, socket failures — data, logged at
    /// debug, never fatal.
    pub missed: Vec<Contact>,
}

/// The state, socket, and in-flight transaction registry every internal
/// task shares; [`DhtSession`] wraps one `Arc` of it.
struct SessionInner {
    config: SessionConfig,
    state: Mutex<DhtState>,
    socket: UdpSocket,
    /// Client transactions waiting for their reply, keyed by transaction id.
    pending: Mutex<HashMap<Vec<u8>, oneshot::Sender<Reply>>>,
    counters: Counters,
}

impl std::fmt::Debug for SessionInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The pending registry's senders carry no debuggable payload; the
        // count is what a debug dump wants anyway.
        f.debug_struct("SessionInner")
            .field("config", &self.config)
            .field("state", &self.state)
            .field("socket", &self.socket)
            .field("pending", &self.pending.lock().map(|p| p.len()))
            .field("counters", &self.counters)
            .finish()
    }
}

/// Locks the shared state, recovering from a poisoned lock: a panicked
/// task must not wedge the whole session — the state stays usable, which
/// is the same "data, not a crash" posture every edge of the stack keeps.
fn lock_state(state: &Mutex<DhtState>) -> std::sync::MutexGuard<'_, DhtState> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Locks the pending-transaction registry, with the same poison recovery.
fn lock_pending(
    pending: &Mutex<HashMap<Vec<u8>, oneshot::Sender<Reply>>>,
) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, oneshot::Sender<Reply>>> {
    pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The async BEP 5 session: one UDP socket, the shared [`DhtState`] behind
/// `&self`, and the internal tasks that answer queries, refresh stale
/// buckets, and drive iterative lookups.
#[derive(Debug, Clone)]
pub struct DhtSession {
    inner: Arc<SessionInner>,
}

impl DhtSession {
    /// Binds an `IPv4` wildcard socket on an ephemeral port and spawns the
    /// internal tasks: the responder (answers queries, routes replies) and
    /// — unless `refresh_interval` is zero — the refresher.
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the socket cannot bind.
    pub async fn bind(config: SessionConfig) -> Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let inner = Arc::new(SessionInner {
            state: Mutex::new(DhtState::new(config.self_id)),
            config,
            socket,
            pending: Mutex::new(HashMap::new()),
            counters: Counters::default(),
        });
        tokio::spawn(responder_loop(inner.clone()));
        if inner.config.refresh_interval > Duration::ZERO {
            tokio::spawn(refresher_loop(inner.clone()));
        }
        Ok(Self { inner })
    }

    /// This session's Kademlia id.
    #[must_use]
    pub fn self_id(&self) -> NodeId {
        self.inner.config.self_id
    }

    /// The bound UDP endpoint (the address peers should reach us on).
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the OS cannot report the local address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.inner.socket.local_addr()?)
    }

    /// One snapshot of the engine's counters and shared state.
    #[must_use]
    pub fn stats(&self) -> SessionStats {
        let state = lock_state(&self.inner.state);
        let counters = &self.inner.counters;
        SessionStats {
            table_len: state.table().len(),
            occupied_buckets: state.table().occupied_buckets(),
            swarms: state.store().len(),
            queries_answered: counters.queries_answered.load(Ordering::Relaxed),
            strays_dropped: counters.strays_dropped.load(Ordering::Relaxed),
            malformed_dropped: counters.malformed_dropped.load(Ordering::Relaxed),
            lookups_run: counters.lookups_run.load(Ordering::Relaxed),
            refresh_cycles: counters.refresh_cycles.load(Ordering::Relaxed),
            announces_run: counters.announces_run.load(Ordering::Relaxed),
        }
    }

    /// The routing-table snapshot this session has built — the same view
    /// [`crate::node::DhtNode::table`] gives the blocking engine, for
    /// embedders that persist or display the table.
    #[must_use]
    pub fn table_contacts(&self) -> Vec<Contact> {
        lock_state(&self.inner.state).table().all_contacts()
    }

    /// Bootstraps from `seeds`: every seed that answers the ping becomes a
    /// table contact, then the iterative self-lookup fills the table from
    /// the seeds' neighbors, and the contacted buckets are marked fresh.
    /// Returns the table length after the bootstrap.
    ///
    /// # Errors
    /// Returns [`Error::Dht`] when no seed answered; seed failures after
    /// the first answer are data (logged, never fatal).
    #[tracing::instrument(level = "debug", skip(self), fields(seeds = seeds.len()))]
    pub async fn bootstrap(&self, seeds: &[SocketAddr]) -> Result<usize> {
        let self_id = self.self_id();
        let mut seeded = 0_usize;
        for &addr in seeds {
            let transaction_id = next_transaction_id().to_vec();
            let query = Message::Query {
                transaction_id: std::borrow::Cow::Owned(transaction_id),
                method: Method::Ping,
                args: QueryArgs::Ping { id: self_id },
            };
            match transact(&self.inner, query, addr).await {
                Ok(_) => seeded += 1,
                Err(err) => tracing::debug!(%err, %addr, "seed did not answer the ping"),
            }
        }
        if seeded == 0 {
            return Err(Error::Dht(
                "bootstrap failed: no seed answered the ping".into(),
            ));
        }
        // The self-lookup pulls the seeds' neighbors into the table; a
        // seed that pinged but has since gone quiet is data, not fatal.
        if let Err(err) = self.lookup(self_id).await {
            tracing::debug!(%err, "the bootstrap self-lookup found no responders");
        }
        // Every bucket the bootstrap contacted counts as fresh from now.
        let mut state = lock_state(&self.inner.state);
        for bucket in 0_u8..=159 {
            if state.table().bucket_len(bucket) > 0 {
                state.note_bucket_refresh(bucket, Instant::now());
            }
        }
        Ok(state.table().len())
    }

    /// The iterative `find_node` lookup the plan names: `alpha` concurrent
    /// rounds walk from the table's closest candidates through every
    /// reply's closer contacts until the candidate set is exhausted, and
    /// the closest responders (up to [`KBUCKET_SIZE`]) come back ranked by
    /// XOR distance.
    ///
    /// # Errors
    /// Returns [`Error::Dht`] when no candidate answered; every per-peer
    /// failure is data.
    #[tracing::instrument(level = "debug", skip(self), fields(target = %target))]
    pub async fn lookup(&self, target: NodeId) -> Result<Vec<Contact>> {
        let walk = self.iterative_lookup(LookupQuery::Neighbors(target)).await;
        if walk.responded.is_empty() {
            return Err(Error::Dht(format!(
                "the lookup for {target} found no responding node"
            )));
        }
        Ok(walk.responded)
    }

    /// The iterative `get_peers` lookup for one swarm: the same
    /// alpha-concurrent rounds, collecting every `values`/`values6`
    /// endpoint the answering nodes hold, deduplicated.
    ///
    /// # Errors
    /// Returns [`Error::Dht`] when no node answered; an empty swarm over
    /// answered nodes is `Ok(vec![])`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn peers_for(&self, info_hash: &[u8; 20]) -> Result<Vec<SocketAddr>> {
        let walk = self.iterative_lookup(LookupQuery::Swarm(*info_hash)).await;
        if walk.responded.is_empty() {
            return Err(Error::Dht(format!(
                "the get_peers lookup for {} found no responding node",
                NodeId::from_bytes(*info_hash)
            )));
        }
        Ok(walk.peers.into_iter().collect())
    }

    /// The swarm announce the plan's BEP 5 loop ends with: an iterative
    /// `get_peers` walk collects every responder's announce token (the same
    /// alpha-concurrent rounds [`DhtSession::peers_for`] drives), then an
    /// `announce_peer` query echoes each token back, claiming `port` as
    /// this endpoint's port for the swarm. A node that answered the walk
    /// but issued no token is skipped as data — the wire's non-compliant
    /// minority — and every announce failure is [`AnnounceOutcome::missed`],
    /// never fatal; the method errors only when no node responded at all.
    ///
    /// The claim is explicit-port (`implied_port` false), matching
    /// [`crate::node::DhtNode::announce_peer`]: the DHT socket's ephemeral
    /// port is not the torrent listen port.
    ///
    /// # Errors
    /// Returns [`Error::Dht`] when the token walk found no responding
    /// node; per-responder announce failures are outcome data.
    #[tracing::instrument(level = "debug", skip(self), fields(info_hash = %NodeId::from_bytes(*info_hash), port))]
    pub async fn announce(&self, info_hash: &[u8; 20], port: u16) -> Result<AnnounceOutcome> {
        self.inner
            .counters
            .announces_run
            .fetch_add(1, Ordering::Relaxed);
        let walk = self.iterative_lookup(LookupQuery::Swarm(*info_hash)).await;
        if walk.responded.is_empty() {
            return Err(Error::Dht(format!(
                "the announce for {} found no responding node",
                NodeId::from_bytes(*info_hash)
            )));
        }
        let mut outcome = AnnounceOutcome {
            info_hash: *info_hash,
            accepted: Vec::new(),
            missed: Vec::new(),
        };
        let self_id = self.self_id();
        for (contact, token) in walk.tokens {
            let transaction_id = next_transaction_id().to_vec();
            let query = Message::Query {
                transaction_id: std::borrow::Cow::Owned(transaction_id),
                method: Method::AnnouncePeer,
                args: QueryArgs::AnnouncePeer {
                    id: self_id,
                    info_hash: *info_hash,
                    port,
                    token,
                    implied_port: false,
                },
            };
            match transact(&self.inner, query, contact.addr).await {
                Ok(_) => outcome.accepted.push(contact),
                Err(err) => {
                    tracing::debug!(%err, addr = %contact.addr, "the announce_peer did not land");
                    outcome.missed.push(contact);
                }
            }
        }
        Ok(outcome)
    }

    /// One refresh cycle: probe up to `refresh_batch` stale buckets with an
    /// iterative lookup of their probe target, and mark the buckets that
    /// got an answer fresh. The internal refresher task calls this on the
    /// configured interval; callers can drive it manually too.
    ///
    /// # Errors
    /// Never fails in practice — every per-bucket failure is data — but
    /// keeps the `Result` shape so the seam can grow fallible bookkeeping.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn refresh_once(&self) -> Result<usize> {
        self.inner
            .counters
            .refresh_cycles
            .fetch_add(1, Ordering::Relaxed);
        let targets = {
            let state = lock_state(&self.inner.state);
            state.stale_buckets(
                Instant::now(),
                self.inner.config.refresh_interval,
                self.inner.config.refresh_batch,
                random_filler(),
            )
        };
        let mut refreshed = 0_usize;
        for (bucket, probe) in targets {
            if self.lookup(probe).await.is_ok() {
                lock_state(&self.inner.state).note_bucket_refresh(bucket, Instant::now());
                refreshed += 1;
            }
        }
        Ok(refreshed)
    }

    /// The one iterative-lookup loop both entry points share: `alpha`
    /// concurrent rounds, replies feeding the candidate pool, per-round
    /// bookkeeping in `responded` (the closest responders), `peers` (the
    /// swarm endpoints `get_peers` rounds collect), and `tokens` (each
    /// responder's announce token, the pair the swarm announce echoes
    /// back).
    async fn iterative_lookup(&self, query: LookupQuery) -> LookupWalk {
        self.inner
            .counters
            .lookups_run
            .fetch_add(1, Ordering::Relaxed);
        let target = query.target();
        let self_id = self.self_id();
        let mut candidates = self.starting_candidates(&target);
        let mut seen: HashSet<NodeId> = candidates.iter().map(|contact| contact.id).collect();
        let mut queried: HashSet<NodeId> = HashSet::new();
        let mut responded: Vec<Contact> = Vec::new();
        let mut peers: BTreeSet<SocketAddr> = BTreeSet::new();
        let mut tokens: Vec<(Contact, Vec<u8>)> = Vec::new();
        loop {
            sort_candidates(&mut candidates, &target);
            let batch: Vec<Contact> = candidates
                .iter()
                .filter(|contact| !queried.contains(&contact.id))
                .take(self.inner.config.alpha)
                .cloned()
                .collect();
            if batch.is_empty() {
                break;
            }
            let handles = batch.iter().map(|contact| {
                let inner = self.inner.clone();
                let addr = contact.addr;
                let message = query.message(self_id);
                tokio::spawn(async move { transact(&inner, message, addr).await })
            });
            for (contact, handle) in batch.iter().zip(handles) {
                queried.insert(contact.id);
                // A timeout, a KRPC error, or a dead task: the candidate is
                // marked queried and simply drops out of the walk.
                if let Ok(Ok(response)) = handle.await {
                    let answerer = Contact {
                        id: response.id,
                        addr: contact.addr,
                    };
                    responded.push(answerer.clone());
                    // The announce token rides the `get_peers` reply; the
                    // swarm announce echoes it back verbatim.
                    if let Some(token) = &response.token {
                        tokens.push((answerer, token.clone().into_owned()));
                    }
                    absorb_reply(&response, &mut peers, &mut candidates, &mut seen, self_id);
                }
            }
            // Bound the pool: the closest unqueried candidates plus
            // headroom are all a later round can ever need.
            sort_candidates(&mut candidates, &target);
            candidates.truncate(KBUCKET_SIZE * 2);
        }
        sort_candidates(&mut responded, &target);
        responded.truncate(KBUCKET_SIZE);
        LookupWalk {
            responded,
            peers,
            tokens,
        }
    }

    /// The lookup's starting candidate set: the table's closest contacts
    /// for the target, before any reply feeds the pool.
    fn starting_candidates(&self, target: &NodeId) -> Vec<Contact> {
        lock_state(&self.inner.state).candidates_for(target, &[], KBUCKET_SIZE)
    }
}

/// What one iterative-lookup walk produced: the closest responders, the
/// swarm endpoints their replies carried, and the announce tokens they
/// issued — the raw material `lookup`, `peers_for`, and `announce` each
/// pick their result from.
struct LookupWalk {
    /// The closest responders (XOR-ranked, capped at `KBUCKET_SIZE`).
    responded: Vec<Contact>,
    /// Swarm endpoints collected from `values`/`values6`, deduplicated.
    peers: BTreeSet<SocketAddr>,
    /// Each responder's announce token, paired with its contact.
    tokens: Vec<(Contact, Vec<u8>)>,
}

/// Which query an iterative lookup drives: `find_node` for the closest
/// contacts, `get_peers` for a swarm's endpoints.
#[derive(Debug, Clone, Copy)]
enum LookupQuery {
    /// A `find_node` walk toward `target`.
    Neighbors(NodeId),
    /// A `get_peers` walk for the swarm this info hash names.
    Swarm([u8; 20]),
}

impl LookupQuery {
    /// The id the rounds rank candidates against.
    fn target(&self) -> NodeId {
        match self {
            Self::Neighbors(target) => *target,
            Self::Swarm(info_hash) => NodeId::from_bytes(*info_hash),
        }
    }
    /// The wire query one candidate gets asked.
    fn message(&self, self_id: NodeId) -> Message<'static> {
        let transaction_id = next_transaction_id().to_vec();
        match self {
            Self::Neighbors(target) => Message::Query {
                transaction_id: std::borrow::Cow::Owned(transaction_id),
                method: Method::FindNode,
                args: QueryArgs::FindNode {
                    id: self_id,
                    target: *target,
                },
            },
            Self::Swarm(info_hash) => Message::Query {
                transaction_id: std::borrow::Cow::Owned(transaction_id),
                method: Method::GetPeers,
                args: QueryArgs::GetPeers {
                    id: self_id,
                    info_hash: *info_hash,
                },
            },
        }
    }
}

/// Feeds one reply's payload into the lookup's bookkeeping: swarm
/// endpoints into `peers`, closer contacts into the candidate pool.
fn absorb_reply(
    response: &Response<'_>,
    peers: &mut BTreeSet<SocketAddr>,
    candidates: &mut Vec<Contact>,
    seen: &mut HashSet<NodeId>,
    self_id: NodeId,
) {
    peers.extend(response.values.iter().copied());
    peers.extend(response.values6.iter().copied());
    for contact in response.nodes.iter().chain(&response.nodes6) {
        if contact.id != self_id && seen.insert(contact.id) {
            candidates.push(contact.clone());
        }
    }
}

/// Candidates rank by XOR distance to the target, ties by id order — the
/// same ranking the routing table's `closest_to` uses.
fn sort_candidates(candidates: &mut [Contact], target: &NodeId) {
    candidates.sort_by(|left, right| {
        left.id
            .distance(target)
            .cmp(&right.id.distance(target))
            .then_with(|| left.id.cmp(&right.id))
    });
}

/// Sends one query and waits for the matching reply through the pending
/// registry: the responder routes the reply by transaction id, so strays
/// and mismatched ids never wake the wrong waiter.
#[tracing::instrument(level = "debug", skip_all, fields(addr = %addr))]
async fn transact(
    inner: &SessionInner,
    query: Message<'static>,
    addr: SocketAddr,
) -> Result<Response<'static>> {
    let transaction_id = match &query {
        Message::Query { transaction_id, .. } => transaction_id.to_vec(),
        _ => Vec::new(),
    };
    let mut datagram = Vec::with_capacity(128);
    query.encode_into(&mut datagram)?;
    let (sender, receiver) = oneshot::channel();
    if lock_pending(&inner.pending)
        .insert(transaction_id.clone(), sender)
        .is_some()
    {
        // A duplicate transaction id is a registry bug: refuse it instead
        // of stealing the earlier waiter's reply.
        return Err(Error::Dht("duplicate transaction id in flight".into()));
    }
    let sent = inner.socket.send_to(&datagram, addr).await;
    if let Err(err) = sent {
        lock_pending(&inner.pending).remove(&transaction_id);
        return Err(err.into());
    }
    let reply = match tokio::time::timeout(inner.config.request_timeout, receiver).await {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(_)) => Err(Error::Dht(
            "the responder dropped the transaction before a reply arrived".into(),
        )),
        Err(_) => Err(Error::Dht(format!(
            "no reply within {:?}",
            inner.config.request_timeout
        ))),
    };
    // The waiter is done either way; a late reply becomes a stray count.
    lock_pending(&inner.pending).remove(&transaction_id);
    match reply? {
        Reply::Response(response) => Ok(response),
        Reply::KrpcError { code, message } => Err(Error::Dht(format!(
            "the node replied with KRPC error {code}: {message}"
        ))),
    }
}

/// The internal responder task: reads datagrams forever, answers queries
/// through the shared [`DhtState`], and routes replies/errors to the
/// waiting client transactions. Malformed datagrams and strays are data —
/// counted, never fatal.
#[tracing::instrument(level = "debug", skip_all)]
async fn responder_loop(inner: Arc<SessionInner>) {
    let mut buf = vec![0_u8; krpc::MAX_DATAGRAM_LEN];
    loop {
        let Ok((n, from)) = inner.socket.recv_from(&mut buf).await else {
            // A hard socket error: back off briefly and keep serving.
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        match krpc::parse(&buf[..n]) {
            Ok(Message::Query {
                transaction_id,
                method,
                args,
            }) => {
                let Ok((_event, reply)) =
                    lock_state(&inner.state).answer_query(&transaction_id, &method, &args, from)
                else {
                    // The one fallible path (encoding) — drop as data.
                    inner
                        .counters
                        .malformed_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                inner
                    .counters
                    .queries_answered
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(bytes) = reply {
                    let _ = inner.socket.send_to(&bytes, from).await;
                }
            }
            Ok(Message::Response(response)) => {
                let waiter = lock_pending(&inner.pending).remove(response.transaction_id.as_ref());
                if let Some(waiter) = waiter {
                    // Every replier becomes a table contact — Kademlia
                    // keeps what answers.
                    let contact = Contact {
                        id: response.id,
                        addr: from,
                    };
                    lock_state(&inner.state).record_contact(contact);
                    let _ = waiter.send(Reply::Response(response));
                } else {
                    inner
                        .counters
                        .strays_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(Message::Error {
                transaction_id,
                code,
                message,
            }) => {
                let waiter = lock_pending(&inner.pending).remove(transaction_id.as_ref());
                if let Some(waiter) = waiter {
                    let _ = waiter.send(Reply::KrpcError { code, message });
                } else {
                    inner
                        .counters
                        .strays_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(_) => {
                inner
                    .counters
                    .malformed_dropped
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// The internal refresher task: on every interval tick, probe the stale
/// buckets. A zero interval never reaches here (the task is not spawned).
#[tracing::instrument(level = "debug", skip_all)]
async fn refresher_loop(inner: Arc<SessionInner>) {
    let mut ticker = tokio::time::interval(inner.config.refresh_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick fires immediately; consume it so the first refresh
    // happens one interval after bind, not at bind time.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let session = DhtSession {
            inner: inner.clone(),
        };
        let _ = session.refresh_once().await;
    }
}

/// Twenty bytes of platform-seeded randomness for refresh probes: the
/// stdlib's per-call `RandomState` seed, mixed into a filler — no new
/// dependency for what is only probe diversity.
fn random_filler() -> [u8; 20] {
    use std::hash::{BuildHasher, Hasher};
    let mut filler = [0_u8; 20];
    let mut cursor = 0_usize;
    while cursor < filler.len() {
        let word = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
            .to_be_bytes();
        let take = word.len().min(filler.len() - cursor);
        filler[cursor..cursor + take].copy_from_slice(&word[..take]);
        cursor += take;
    }
    filler
}
