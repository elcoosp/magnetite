//! # `swarm` — the multi-peer download driver
//!
//! Every shipped seam handles one concern in isolation: the runtime-free
//! [`SessionPump`] routes one connection, [`StreamSession`] adds its
//! `tokio` I/O edge, [`EndgameBoard`] shares the swarm-wide duplicate-
//! request ledger, and [`Storage`] holds verified bytes. What none of them
//! does — what no earlier milestone did — is compose *many* peer
//! connections over *one* storage and *one* board into a driver that runs
//! the torrent to its last piece. That is this module: a [`Swarm`] owns N
//! [`StreamSession`]s plus a shared [`Storage`] backend and a shared
//! [`EndgameBoard`], and [`Swarm::step`] advances one peer per call —
//! routing each [`SessionEvent`] the pump surfaces into storage, the
//! board, and the re-request loop — until [`Swarm::is_complete`].
//!
//! ## Plan fidelity
//!
//! `lib.rs`'s design contract names the seam this driver closes:
//!
//! > the runtime-free swarm-level endgame ledger plus upload serve policy
//! > that let many pumps share one torrent honestly — fresh blocks handed
//! > out without duplicates, a stalled tail duplicated on purpose, and
//! > inbound requests answered only with verified bytes.
//!
//! The ledger and the policy each shipped alone (M1 endgame + upload); the
//! "many pumps share one torrent" half is the swarm driver. [`Swarm::step`]
//! is the single place that wires a peer's [`SessionEvent::PieceVerified`]
//! into the shared [`Storage`], a [`SessionEvent::PieceRejected`] back
//! through [`SessionPump::retry_rejected`] so another connection re-chases
//! the burned piece, a [`SessionEvent::PeerChoked`]'s evictions back
//! through [`EndgameBoard::release_request`] so the freed block is fair
//! game again, and — once [`EndgameBoard::in_endgame`] — each peer's
//! outbound plan through [`StreamSession::step_endgame_with_storage`] so
//! the tail is duplicated on purpose.
//!
//! ## Design contract
//!
//! - `tokio` enters only through the [`StreamSession`]s the swarm holds,
//!   exactly as the M1 remainder specifies; the routing, storage, and
//!   board logic is plain synchronous Rust over the pump's verdicts.
//! - One driver, one task: [`Swarm::step`] is `&mut self`, round-robins
//!   one peer per call, and never spawns. A real deployment may wrap it in
//!   a `tokio::select!` against a peer-readiness future; the library keeps
//!   the pump cooperative so embedders choose the scheduler.
//! - Adversarial input stays *data*: a peer that misbehaves is dropped
//!   from the rotation (its slot is marked dead) and reported as a
//!   [`SwarmEvent::PeerDropped`]; the swarm carries on with the rest.
//! - `tracing` spans ride the step and the per-peer advance; they are
//!   no-ops without a subscriber, so embedders pay nothing for them.
//!
//! [`SessionPump`]: crate::session::SessionPump
//! [`SessionPump::retry_rejected`]: crate::session::SessionPump::retry_rejected

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::endgame::EndgameBoard;
use crate::error::{Error, Result};
use crate::infohash::InfoHash;
use crate::session::SessionEvent;
use crate::session_stream::{StreamConfig, StreamSession};
use crate::storage::Storage;

/// The per-peer stall bound: a peer whose read has no complete frame ready
/// inside this window is skipped for the rest of the step so it cannot wedge
/// the round-robin. One timer tick — long enough for a spawned peer task's
/// write to land, short enough to keep the rotation responsive. A peer with a
/// buffered frame completes its cycle in microseconds, well inside the bound.
const STALL_BOUND: Duration = Duration::from_millis(1);

/// What one [`Swarm::step`] surfaced to the caller.
///
/// The swarm is a *thin* orchestrator: it owns the peer sessions, the
/// shared [`Storage`], and the shared [`EndgameBoard`], but it hands every
/// decision the swarm makes straight to the caller — a piece that landed
/// in storage, a piece the verifier rejected, a peer that misbehaved.
/// `Idle` means one full step advanced a peer but produced nothing the
/// caller must act on (a `KeepAlive`, an `Interested`): the swarm is ready
/// for the next [`Swarm::step`].
///
/// The event set grows with the swarm's responsibilities, so the enum is
/// `#[non_exhaustive]` — match with a catch-all arm so a future step kind
/// is data to log, not a compile error.
#[derive(Debug)]
#[non_exhaustive]
pub enum SwarmEvent {
    /// A piece passed SHA-1 verification and was written to the shared
    /// [`Storage`]. `index` names the piece; the bytes are now held.
    PieceStored {
        /// The verified piece index now held in storage.
        index: u32,
    },
    /// A piece assembled but hashed differently — data, not a crash: the
    /// swarm dropped the bad bytes, reopened the piece for re-chase through
    /// [`SessionPump::retry_rejected`], and will ask another peer (or the
    /// same one) for its blocks again.
    PieceRejected {
        /// The rejected piece index.
        index: u32,
    },
    /// A peer the swarm was driving errored or closed, and was dropped
    /// from the rotation. The download continues with the remaining peers;
    /// `alive` reports how many are still in the rotation.
    PeerDropped {
        /// How many peers remain alive in the rotation after this drop.
        alive: usize,
    },
    /// One full step advanced a peer but surfaced nothing the caller must
    /// act on — the swarm is ready for the next [`Swarm::step`].
    Idle,
}

/// The torrent layout + pump parameters for a [`Swarm`], shared across
/// every peer connection: the borrowed piece digests and the torrent
/// shape, plus the pump's buffering and pipeline caps and its candidate
/// strategy. One struct so [`Swarm::new`] stays a small, named-argument
/// call, and so the caller configures the torrent once and reuses the same
/// `SwarmConfig` across every connection the swarm admits.
///
/// This is the swarm twin of [`StreamConfig`]: identical fields, so each
/// [`StreamSession`] the swarm builds is configured the way a standalone
/// one would be — no hidden divergence between the single-connection and
/// multi-connection paths.
#[derive(Debug, Clone)]
pub struct SwarmConfig<'a> {
    /// The metainfo's concatenated 20-byte SHA-1 digests, borrowed for
    /// every peer's verifier exactly like [`SessionPump::new`].
    pub pieces: &'a [u8],
    /// How many pieces the torrent is laid out for.
    pub piece_count: u32,
    /// The byte length of every piece but the last.
    pub piece_length: u32,
    /// The torrent's total byte length (the last piece is the remainder).
    pub total_length: u64,
    /// The cap on partial pieces buffered in each peer's assembler.
    pub max_buffered: u32,
    /// The per-connection in-flight request cap.
    pub pipeline_depth: u32,
    /// How each peer's pump orders candidate pieces.
    pub strategy: crate::downloader::PieceStrategy,
}

impl<'a> SwarmConfig<'a> {
    /// A `SwarmConfig` with the borrowed digests and the torrent's full
    /// shape, defaulting the pump caps to `max_buffered = 8` and
    /// `pipeline_depth = 250` (BEP 3 practice) and the strategy to
    /// [`PieceStrategy::RarestFirst`].
    #[must_use]
    pub fn new(pieces: &'a [u8], piece_count: u32, piece_length: u32, total_length: u64) -> Self {
        Self {
            pieces,
            piece_count,
            piece_length,
            total_length,
            max_buffered: 8,
            pipeline_depth: crate::session::MAX_PIPELINE_DEPTH,
            strategy: crate::downloader::PieceStrategy::RarestFirst,
        }
    }

    /// Sets the partial-piece buffering cap (per connection).
    #[must_use]
    pub const fn with_max_buffered(mut self, max_buffered: u32) -> Self {
        self.max_buffered = max_buffered;
        self
    }

    /// Sets the per-connection in-flight request cap.
    #[must_use]
    pub const fn with_pipeline_depth(mut self, pipeline_depth: u32) -> Self {
        self.pipeline_depth = pipeline_depth;
        self
    }

    /// Sets the candidate ordering strategy (applied to every peer).
    #[must_use]
    pub const fn with_strategy(mut self, strategy: crate::downloader::PieceStrategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Builds the matching [`StreamConfig`] for one connection — the
    /// internal seam each [`StreamSession`] is constructed against.
    fn stream_config(&self) -> StreamConfig<'a> {
        StreamConfig::new(
            self.pieces,
            self.piece_count,
            self.piece_length,
            self.total_length,
        )
        .with_max_buffered(self.max_buffered)
        .with_pipeline_depth(self.pipeline_depth)
        .with_strategy(self.strategy)
    }
}

/// One peer connection inside the swarm: a [`StreamSession`] plus a liveness
/// flag. A peer that errors or closes is marked `alive = false` and skipped
/// by the rotation; the swarm keeps driving the survivors.
struct PeerSlot<'a, R, W> {
    session: StreamSession<'a, R, W>,
    alive: bool,
}

/// The multi-peer download driver: N [`StreamSession`]s over one shared
/// [`Storage`] backend and one shared [`EndgameBoard`], driven to
/// completion one [`Swarm::step`] at a time.
///
/// Construct it with [`Swarm::new`] (a [`SwarmConfig`], a [`Storage`]
/// backend, the infohash, and our peer id), admit each peer with
/// [`Swarm::add_peer`], then drive [`Swarm::step`] in a loop until
/// [`Swarm::is_complete`]. Each step advances one live peer round-robin:
/// verified pieces land in storage, rejected pieces are re-chased through
/// the re-request loop, choked-evicted requests free the endgame ledger,
/// and once the board enters endgame every peer's outbound plan rides the
/// endgame twin so the tail is duplicated on purpose.
///
/// ```no_run
/// # #[cfg(feature = "stream")] {
/// # use magnetite_core::storage::MemoryStorage;
/// # use magnetite_core::infohash::InfoHash;
/// # use magnetite_core::swarm::{Swarm, SwarmConfig};
/// # async fn demo(hashes: &'static [u8]) -> Result<(), magnetite_core::Error> {
/// let config = SwarmConfig::new(hashes, 8, 16_384, 8 * 16_384);
/// let mut swarm =
///     Swarm::new(config, MemoryStorage::new(), InfoHash::from_bytes([0xAB; 20]), *b"-qB4550-magnetite-x!")?;
/// // swarm.add_peer(reader_a, writer_a).await?;
/// // swarm.add_peer(reader_b, writer_b).await?;
/// while !swarm.is_complete() {
///     swarm.step().await?;
/// }
/// # Ok(())
/// # }
/// # }
/// ```
pub struct Swarm<'a, S: Storage> {
    config: SwarmConfig<'a>,
    storage: S,
    board: EndgameBoard,
    info_hash: InfoHash,
    our_peer_id: [u8; 20],
    peers: Vec<PeerSlot<'a, Box<dyn AsyncRead + Unpin>, Box<dyn AsyncWrite + Unpin>>>,
    /// Round-robin cursor: the index of the peer the next `step` advances.
    cursor: usize,
    /// Whether the swarm has entered the endgame phase: once true, every
    /// peer's outbound plan rides `step_endgame_with_storage`.
    in_endgame: bool,
}

impl<'a, S: Storage> Swarm<'a, S> {
    /// Builds a swarm for one torrent: the shared [`Storage`] backend that
    /// will hold every verified piece, the [`EndgameBoard`] that shares the
    /// duplicate-request ledger across every connection, and the
    /// [`SwarmConfig`] every admitted peer's [`StreamSession`] is built
    /// from. No peers are admitted yet — call [`Swarm::add_peer`] for each.
    ///
    /// # Errors
    /// Returns [`Error::Download`] when the torrent layout is inconsistent
    /// (the same guard [`EndgameBoard::new`] enforces).
    pub fn new(
        config: SwarmConfig<'a>,
        storage: S,
        info_hash: InfoHash,
        our_peer_id: [u8; 20],
    ) -> Result<Self> {
        let board =
            EndgameBoard::new(config.piece_count, config.piece_length, config.total_length)?;
        Ok(Self {
            config,
            storage,
            board,
            info_hash,
            our_peer_id,
            peers: Vec::new(),
            cursor: 0,
            in_endgame: false,
        })
    }

    /// Admits one peer connection: handshakes a [`StreamSession`] over the
    /// caller's read and write halves and adds it to the rotation. The
    /// halves are boxed (`Box<dyn AsyncRead + Unpin>`) so the swarm can hold
    /// heterogeneous connection types (TCP, uTP, duplex) in one `Vec`.
    ///
    /// # Errors
    /// Returns [`Error::Peer`] when the handshake is malformed, and
    /// [`Error::Io`] on a read or write failure (see
    /// [`StreamSession::handshake`]).
    pub async fn add_peer<R, W>(&mut self, reader: R, writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + 'static,
        W: AsyncWrite + Unpin + 'static,
    {
        let span = tracing::debug_span!("swarm::add_peer", peer = self.peers.len());
        let _enter = span.enter();
        let stream_config = self.config.stream_config();
        // Box the halves as trait objects so every connection type — TCP,
        // uTP, duplex — lives in one `Vec` behind a single `StreamSession`
        // generic instantiation.
        let reader: Box<dyn AsyncRead + Unpin> = Box::new(reader);
        let writer: Box<dyn AsyncWrite + Unpin> = Box::new(writer);
        let session = StreamSession::handshake(
            reader,
            writer,
            self.info_hash,
            self.our_peer_id,
            &stream_config,
        )
        .await?;
        self.peers.push(PeerSlot {
            session,
            alive: true,
        });
        Ok(())
    }

    /// Advances the swarm by one pump cycle, routing the resulting
    /// [`SessionEvent`] into storage, the board, and the re-request loop.
    ///
    /// The swarm is cooperative and single-tasked: one `step` **round-robins
    /// the live peers, stepping each under a short stall bound** and returning
    /// the first real [`SwarmEvent`] a peer surfaced. A peer whose socket has
    /// a complete frame ready completes its cycle well inside the bound; a
    /// peer with nothing ready (an empty read) is skipped after the bound so
    /// it never wedges the rotation. That keeps one stalled connection from
    /// starving the rest — the cooperative multi-peer contract. The shared
    /// [`Storage`] is borrowed by one peer's cycle at a time (two cycles
    /// cannot coexist), so the swarm steps peers serially and round-robins
    /// fairness across calls.
    ///
    /// Returns the [`SwarmEvent`] the step surfaced — a piece stored, a piece
    /// rejected, a peer dropped — or [`SwarmEvent::Idle`] when no live peer
    /// produced anything the caller must act on (a `KeepAlive`, an
    /// `Interested`). When the last live peer drops, returns
    /// [`Error::Download`].
    ///
    /// # Errors
    /// Returns [`Error::Peer`] on a malformed frame, [`Error::Download`]
    /// when the pump, board, or storage rejects a layout violation, and
    /// [`Error::Io`] on a read or write failure. A single peer's failure
    /// drops that peer (reported as [`SwarmEvent::PeerDropped`]) rather
    /// than failing the whole step, unless it was the last live peer.
    pub async fn step(&mut self) -> Result<SwarmEvent> {
        let span = tracing::debug_span!("swarm::step", peers = self.peers.len());
        let _enter = span.enter();

        if self.is_complete() {
            return Ok(SwarmEvent::Idle);
        }

        let live_count = self.peers.len();
        if live_count == 0 {
            return Err(Error::Download("the swarm has no peers to drive".into()));
        }

        // Round-robin the live peers, stepping each under a short stall bound.
        // A peer with a ready frame completes instantly; a peer whose read is
        // empty returns `Elapsed` after the bound and is skipped, so a peer
        // that has nothing left to offer never blocks one that does. The bound
        // is one timer tick — long enough for a spawned peer task's write to
        // land, short enough to keep the rotation responsive.
        let mut produced = SwarmEvent::Idle;
        let mut all_idle = true;
        for offset in 0..live_count {
            let index = (self.cursor + offset) % live_count;
            if !self.peers[index].alive {
                continue;
            }
            // Box the per-peer step future so the endgame and normal twins
            // share one type — they are distinct `impl Future` types, and the
            // shared `&mut self.storage` borrow lives only across the poll.
            let step_fut: std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<crate::session_stream::StepEvent>> + '_,
                >,
            > = if self.in_endgame {
                Box::pin(
                    self.peers[index]
                        .session
                        .step_endgame_with_storage(&mut self.board, &mut self.storage),
                )
            } else {
                Box::pin(
                    self.peers[index]
                        .session
                        .step_with_storage(&mut self.storage),
                )
            };
            match tokio::time::timeout(STALL_BOUND, step_fut).await {
                Ok(Ok(step_event)) => {
                    self.cursor = (index + 1) % live_count;
                    produced = self.route_event(index, step_event)?;
                    all_idle = matches!(produced, SwarmEvent::Idle);
                    break;
                }
                Ok(Err(Error::Peer(_) | Error::Io(_))) => {
                    self.drop_peer(index);
                    let alive = self.live_peer_count();
                    if alive == 0 {
                        return Err(Error::Download(
                            "the swarm has no live peers left to drive".into(),
                        ));
                    }
                    produced = SwarmEvent::PeerDropped { alive };
                }
                Ok(Err(other)) => return Err(other),
                Err(_) => {} // No frame ready inside the bound: skip this peer.
            }
        }

        // Re-check endgame after the step: a verification may have brought
        // the swarm to the tail.
        if !self.in_endgame && self.board.in_endgame() {
            self.in_endgame = true;
            tracing::debug!("swarm entered endgame");
        }

        // When every live peer was stalled this step, yield once so the
        // runtime polls the spawned peer tasks' writes before the caller
        // re-enters `step` — without this a tight completion loop would
        // busy-spin against the stall bound.
        if all_idle {
            tokio::task::yield_now().await;
        }
        Ok(produced)
    }

    /// Whether every piece has passed verification and landed in storage.
    /// The swarm's completion signal — the loop condition a caller drives
    /// [`Swarm::step`] against.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.storage.held_count() >= self.config.piece_count
    }

    /// How many verified pieces the shared storage holds.
    #[must_use]
    pub fn held_count(&self) -> u32 {
        self.storage.held_count()
    }

    /// How many peers are still live in the rotation.
    #[must_use]
    pub fn live_peer_count(&self) -> usize {
        self.peers.iter().filter(|p| p.alive).count()
    }

    /// A read-only view of the shared storage, for the caller to inspect
    /// what landed (the bytes, the held count) once the download completes.
    #[must_use]
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// A read-only view of the shared endgame board, for the caller to
    /// inspect the duplicate-request ledger and the endgame state.
    #[must_use]
    pub fn board(&self) -> &EndgameBoard {
        &self.board
    }

    /// Routes one peer's [`crate::session_stream::StepEvent`] into the
    /// shared storage, board, and re-request loop, returning the
    /// [`SwarmEvent`] the caller sees.
    fn route_event(
        &mut self,
        peer: usize,
        step: crate::session_stream::StepEvent,
    ) -> Result<SwarmEvent> {
        use crate::session_stream::StepEvent;
        let event = match step {
            StepEvent::Routed {
                event: SessionEvent::PieceVerified { index, bytes },
                ..
            } => {
                // The piece passed verification: persist it once, mark the
                // board done so no connection chases it again, and announce
                // the stored piece to the caller.
                self.storage.write_piece(index, &bytes)?;
                self.board.mark_piece(index)?;
                SwarmEvent::PieceStored { index }
            }
            StepEvent::Routed {
                event: SessionEvent::PieceRejected { index },
                ..
            } => {
                // The piece hashed wrong: reopen it for re-chase through
                // the re-request loop, and tell the caller it was rejected.
                self.peers[peer].session.pump_mut().retry_rejected()?;
                SwarmEvent::PieceRejected { index }
            }
            StepEvent::Routed {
                event: SessionEvent::PeerChoked { ref evicted },
                ..
            } => {
                // Every evicted in-flight request frees the board's ledger
                // so the released block is fair game for another peer.
                for plan in evicted {
                    let _ = self.board.release_request(plan.index, plan.begin);
                }
                SwarmEvent::Idle
            }
            StepEvent::Routed { .. } | StepEvent::UploadJudged { .. } | StepEvent::Idle => {
                SwarmEvent::Idle
            }
        };
        Ok(event)
    }

    /// Drops a peer that errored or closed from the rotation and returns
    /// the [`SwarmEvent::PeerDropped`] the caller sees.
    fn drop_peer(&mut self, index: usize) -> SwarmEvent {
        self.peers[index].alive = false;
        let alive = self.live_peer_count();
        tracing::warn!(peer = index, alive, "swarm peer dropped");
        SwarmEvent::PeerDropped { alive }
    }
}
