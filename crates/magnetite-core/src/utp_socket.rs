//! # `utp_socket` — the `tokio` UDP edge of the uTP transport
//!
//! The runtime-free [`crate::utp::Connection`] is the whole BEP 29 state
//! machine: sequence and ack bookkeeping with wraparound, window pacing,
//! LEDBAT delay samples, and the handshake — with no socket, no clock, and
//! no executor in sight. What it deliberately never owned was the datagram
//! socket. This module is that socket edge, and *only* that socket edge: a
//! [`UtpSocket`] owns one [`Connection`], one [`tokio::net::UdpSocket`],
//! and a resend queue, and drives the state machine per datagram so
//! `tokio` enters only at the I/O boundary.
//!
//! ## Plan fidelity
//!
//! `crates/magnetite-core/src/utp.rs` module docs pin the acceptance
//! criterion this module lands:
//!
//! > The UDP socket edge that drives it stays future work, exactly like
//! > every other groundwork edge in this crate.
//!
//! and `ARCHITECTURE.md` §9 pins the **M2** row's "uTP (BEP 29)" leg. With
//! this edge every groundwork layer of the stack has its I/O seam: the
//! tracker got its UDP client, the session pump its TCP stream reader, the
//! DHT its blocking node and async session — and uTP its datagram edge,
//! the transport the peer wire session rides (see [`UtpStream`], which
//! wraps this socket in an [`tokio::io::AsyncRead`] + [`AsyncWrite`] shell
//! the `session_stream` reader accepts directly).
//!
//! ## The stream shell
//!
//! [`UtpStream`] is the `tokio::io` shell over one [`UtpSocket`]: it
//! implements [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] so the
//! peer-wire session reader ([`crate::session_stream::StreamSession`])
//! accepts it directly, the way it accepts a `TcpStream` — `tokio::io::
//! split` hands out the read/write halves. The shell owns a driver task
//! that runs the socket's own pump (`send`/`tick`/`try_recv`/`close`) and
//! shuttles bytes through bounded queues, so the wire keeps moving while
//! the caller thinks, routes, or plans: writes queue into a bounded
//! backlog (one MiB) that the driver paces through the connection's
//! window, reads drain a queue bounded by the peer's advertised window
//! (the protocol itself caps what the peer can have in flight), and the
//! caller's `poll_*` methods never touch the socket — they only lock the
//! queue state for the length of a copy. Backpressure is the protocol's
//! own: a full write backlog pends `poll_write`, and a peer whose window
//! fills paces the driver's sends.
//!
//! ## House rules, unchanged from every shipped edge
//!
//! - Adversarial input is *data*: garbage bytes, a foreign connection id,
//!   and repeated sequence numbers are silence ([`crate::utp::Incoming::Stale`])
//!   or a dropped datagram — never an error, never a panic. A datagram the
//!   codec cannot parse at all is dropped too: BEP 29 traffic shares a UDP
//!   port with anything.
//! - `tokio` enters only at the I/O edge: the resend bookkeeping
//!   ([`ResendQueue`]) and the µs clock are plain runtime-free structs, so
//!   the loss-recovery policy is unit-testable without a network and a
//!   different executor can drive the same connection.
//! - Timestamps are µs truncated to `u32` against a start instant, the
//!   BEP 29 convention; every comparison inside the connection wraps, and
//!   the clock reads [`tokio::time::Instant`] so it tracks the runtime's
//!   clock — real time, or tokio's paused clock where a test or an
//!   embedder opts in.
//! - `tracing` spans ride the seams ([`UtpSocket::send`],
//!   [`UtpSocket::recv`], [`UtpSocket::tick`]); they are no-ops until a
//!   subscriber is installed.
//!
//! ## What the edge adds to the connection
//!
//! - **The bytes.** The connection's retransmission timeout pass
//!   ([`Connection::timed_out`]) deliberately drops the packet from its
//!   window bookkeeping — the window must re-arm — so the bytes live here:
//!   every transmitted packet is recorded in the [`ResendQueue`], retired
//!   by the peer's cumulative ack pointer (parsed from inbound `ST_STATE`
//!   headers) plus its selective-ack list, and re-sent with a doubling
//!   per-entry backoff.
//! - **The acks.** A connection answers data, not itself: the edge
//!   transmits a [`Connection::state_packet`] after every inbound
//!   `ST_DATA`, buffered future packet, and `ST_FIN` — and re-answers a
//!   repeated `ST_SYN` (our answer may have been lost) — so both sides
//!   make progress without ack loops (`ST_STATE` packets are never acked).
//! - **The confirmation.** `connect` sends one confirming `ST_STATE`
//!   after the listener's answer, the way TCP's final handshake ack
//!   completes the handshake: without it a quiet initiator would leave the
//!   listener in [`ConnectionState::SynReceived`] forever.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::mpsc;

use crate::error::{Error, Result};
use crate::utp::{Connection, ConnectionState, Packet, PacketType};

/// The largest datagram the edge reads: the UDP maximum, so a peer's
/// legal packet of any shape is never split and a hostile oversized
/// datagram is truncated by the kernel, not unwrapped here.
const MAX_DATAGRAM_LEN: usize = 65_535;

/// How many outstanding datagrams the resend queue may hold. The
/// connection's window bounds this in practice (the receive window alone
/// admits ~256 packets of [`crate::utp::DEFAULT_MSS`]); the cap turns a
/// peer that stopped acking into a typed error instead of unbounded
/// memory.
const MAX_RESEND_ENTRIES: usize = 1024;

/// How long the handshake waits for the peer's answer before the edge
/// gives up: a typed error, not a hang.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one inbound-datagram wait lasts while the connection has
/// outstanding business (resends or pending deliveries): long enough to
/// batch, short enough to run the retransmit pass between waits.
const PUMP_TICK: Duration = Duration::from_millis(10);

/// How long one inbound-datagram wait lasts while the connection is
/// completely idle: no resends owed, nothing pending — the edge sleeps
/// instead of spinning.
const IDLE_TICK: Duration = Duration::from_millis(250);

/// How many retransmit passes `close` grants the FIN before giving up:
/// UDP has no teardown, so a peer that never acks is dropped silently.
const CLOSE_PASSES: u32 = 8;

/// The backoff ceiling a resend entry may reach before the connection is
/// declared dead: six doublings of the RTO (~32 s of ack silence) — the
/// tens-of-seconds connection timeout real uTP clients use.
const MAX_RESEND_BACKOFF_US: u32 = crate::utp::DEFAULT_RTO_US.saturating_mul(64);

/// One datagram awaiting its ack: the wire bytes (the connection's window
/// bookkeeping drops packets on timeout, so the bytes live here), when it
/// last went out, and the backoff the next retransmit waits for.
#[derive(Debug, Clone)]
struct ResendEntry {
    datagram: Vec<u8>,
    last_sent_us: u32,
    backoff_us: u32,
}

/// The runtime-free resend bookkeeping the socket edge keeps for the
/// connection: which datagrams are still owed to the peer, and when each
/// is due again.
///
/// The connection itself never holds bytes — its
/// [`Connection::timed_out`] pass drops timed-out packets from the window
/// so the window re-arms — so this queue is the loss-recovery half of the
/// protocol. Retirement comes from the wire, not from the connection: the
/// peer's cumulative ack pointer (every inbound `ST_STATE` header) and
/// the connection's ack event (which includes selective-ack retirements)
/// both drop entries.
///
/// Every entry's backoff starts at [`crate::utp::DEFAULT_RTO_US`] and
/// doubles per retransmit (saturating), so a dead peer's entries go quiet
/// instead of spinning; the [`MAX_RESEND_ENTRIES`] cap bounds the queue,
/// and a full queue is the embedder's signal that the peer stopped acking.
#[derive(Debug, Default)]
pub struct ResendQueue {
    entries: BTreeMap<u16, ResendEntry>,
}

impl ResendQueue {
    /// Records one transmitted datagram under its sequence number.
    /// Returns `false` (recording nothing) when the queue is at capacity
    /// and the sequence is not already queued.
    pub fn record(&mut self, seq_nr: u16, datagram: &[u8], now_us: u32) -> bool {
        if self.entries.contains_key(&seq_nr) {
            return true;
        }
        if self.entries.len() >= MAX_RESEND_ENTRIES {
            return false;
        }
        self.entries.insert(
            seq_nr,
            ResendEntry {
                datagram: datagram.to_vec(),
                last_sent_us: now_us,
                backoff_us: crate::utp::DEFAULT_RTO_US,
            },
        );
        true
    }

    /// Drains every datagram whose backoff has elapsed: the caller
    /// re-transmits the returned bytes on the wire. Each drained entry
    /// re-arms with its last-sent time and a doubled backoff.
    #[must_use]
    pub fn due(&mut self, now_us: u32) -> Vec<Vec<u8>> {
        let mut due = Vec::new();
        let seqs: Vec<u16> = self.entries.keys().copied().collect();
        for seq_nr in seqs {
            let Some(entry) = self.entries.get_mut(&seq_nr) else {
                continue;
            };
            if now_us.wrapping_sub(entry.last_sent_us) >= entry.backoff_us {
                entry.last_sent_us = now_us;
                entry.backoff_us = entry.backoff_us.saturating_mul(2);
                due.push(entry.datagram.clone());
            }
        }
        due
    }

    /// Retires the sequence numbers the peer acked (the connection's
    /// ack event: cumulative retirements plus selective-ack bits).
    pub fn retire_seqs(&mut self, acked: &[u16]) {
        for seq_nr in acked {
            self.entries.remove(seq_nr);
        }
    }

    /// Retires every entry at or before the peer's cumulative ack pointer,
    /// the wraparound-safe cut `crate::utp` fixes at less than half the
    /// sequence space.
    pub fn retire_through(&mut self, ack_nr: u16) {
        self.entries
            .retain(|seq_nr, _| !crate::utp::seq_at_or_before(*seq_nr, ack_nr));
    }

    /// Whether any entry has backed off past the give-up ceiling: the
    /// peer has been ack-silent through every retransmit pass, and the
    /// connection is dead by real-client practice (uTP's connection
    /// timeout lives in the same tens-of-seconds range).
    #[must_use]
    pub fn stalled(&self) -> bool {
        self.entries
            .values()
            .any(|entry| entry.backoff_us >= MAX_RESEND_BACKOFF_US)
    }

    /// Whether the sequence number is still queued.
    #[must_use]
    pub fn contains(&self, seq_nr: u16) -> bool {
        self.entries.contains_key(&seq_nr)
    }

    /// How many datagrams are still owed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the queue is empty — every transmitted packet is acked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drops everything: the connection is dead (reset), nothing is owed.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// The microsecond clock the edge hands the runtime-free connection: µs
/// truncated to `u32` against a start instant, the BEP 29 convention.
///
/// It reads [`tokio::time::Instant`], so it follows tokio's virtual clock
/// under `start_paused` tests — and the truncation is the protocol's
/// design: every duration comparison inside the connection wraps.
#[derive(Debug)]
struct Microclock {
    start: tokio::time::Instant,
}

impl Microclock {
    fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
        }
    }

    /// The µs since the clock's start, truncated to the low 32 bits.
    fn now_us(&self) -> u32 {
        let masked = self.start.elapsed().as_micros() & u128::from(u32::MAX);
        u32::try_from(masked).unwrap_or_default()
    }
}

/// One end of a uTP transport: a bound UDP socket, the runtime-free
/// [`Connection`], and the resend bookkeeping that owns the bytes the
/// connection's window has already dropped.
///
/// A `UtpSocket` is a 1:1 endpoint: it pins the peer's address at
/// handshake time and drops datagrams from anyone else (a swarm fan-out
/// multiplexes by connection id above this seam, the way the DHT node
/// multiplexes by transaction id). All wire failures are typed
/// [`Error`]s; hostile datagrams are silence.
#[derive(Debug)]
pub struct UtpSocket {
    socket: TokioUdpSocket,
    peer: SocketAddr,
    connection: Connection,
    resends: ResendQueue,
    clock: Microclock,
    pending: VecDeque<Vec<u8>>,
    buffer: Vec<u8>,
    fin_seen: bool,
    reset_seen: bool,
    /// Datagrams waiting for the wire: answers the connection produced
    /// and retransmits the resend queue declared due. Every await point
    /// in this module leaves a datagram here until its send completes,
    /// so a cancelled pump (`recv`, `send`, `tick` raced against anything)
    /// never loses a packet — the head entry only pops after its
    /// `send_to` has finished.
    outbox: VecDeque<Vec<u8>>,
}

impl UtpSocket {
    /// Opens a connection to `peer` from a socket bound at `local` and
    /// completes the BEP 29 handshake: the initiator sends `ST_SYN`
    /// (`send_id` is the caller's connection id, as
    /// [`Connection::connect`] documents), waits for the listener's
    /// `ST_STATE`, and sends one confirming `ST_STATE` — the TCP-style
    /// final ack — so a quiet initiator still completes the listener's
    /// half of the handshake.
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the socket cannot bind or transmit, and
    /// [`Error::Utp`] when the peer does not answer within
    /// [`HANDSHAKE_TIMEOUT`].
    pub async fn connect(local: SocketAddr, peer: SocketAddr, send_id: u16) -> Result<Self> {
        let socket = TokioUdpSocket::bind(local).await.map_err(Error::Io)?;
        let mut this = Self::assemble(socket, peer, Connection::connect(send_id));
        let now = this.clock.now_us();
        let syn = this.connection.syn_packet(now);
        let seq_nr = syn.header.seq_nr;
        let wire = syn.encode();
        if !this.resends.record(seq_nr, &wire, now) {
            return Err(Error::Utp("the uTP resend backlog is full".into()));
        }
        this.queue_wire(&wire);
        this.flush_outbox().await?;
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        while this.connection.state() == ConnectionState::SynSent {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Utp("the uTP handshake timed out".into()));
            }
            // Drain before waiting: an answer that already landed is
            // picked up without arming a pump timer (which, under tokio's
            // paused clock, would race the real datagram and burn
            // virtual time).
            this.tick_pass().await?;
            this.pump_wait().await?;
        }
        // The confirming state packet: the listener connects on any packet
        // after its answer, so a quiet initiator completes its half too.
        this.queue_wire(&this.connection.state_packet(this.clock.now_us()).encode());
        this.flush_outbox().await?;
        tracing::debug!(peer = %this.peer, "uTP handshake complete");
        Ok(this)
    }

    /// Accepts one connection on an already-bound UDP socket: waits for
    /// the peer's `ST_SYN`, answers with `ST_STATE`, and returns the
    /// socket pinned to the peer. Datagrams that are not a parseable
    /// `ST_SYN` are dropped, whatever their source.
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the socket fails, and [`Error::Utp`]
    /// when no `ST_SYN` arrives within [`HANDSHAKE_TIMEOUT`].
    pub async fn accept_from(socket: TokioUdpSocket) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let (syn_header, peer) = loop {
            let mut datagram = vec![0_u8; MAX_DATAGRAM_LEN];
            let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut datagram))
                .await
                .map_err(|_| Error::Utp("the uTP accept timed out".into()))?
                .map_err(Error::Io)?;
            if let Ok(packet) = Packet::parse(&datagram[..received.0]) {
                if packet.header.packet_type == PacketType::Syn {
                    break (packet.header, received.1);
                }
            }
        };
        let mut this = Self::assemble(socket, peer, Connection::accept_syn(&syn_header));
        this.queue_wire(&this.connection.state_packet(this.clock.now_us()).encode());
        this.flush_outbox().await?;
        while this.connection.state() == ConnectionState::SynReceived {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Utp("the uTP handshake timed out".into()));
            }
            this.tick_pass().await?;
            this.pump_wait().await?;
        }
        tracing::debug!(peer = %this.peer, "uTP connection accepted");
        Ok(this)
    }

    /// The local bound address (the port the OS picked, for `local` on
    /// [`UtpSocket::connect`] and [`UtpSocket::accept_from`]).
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the socket reports its address fails.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr().map_err(Error::Io)
    }

    /// The pinned peer address.
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// Where the connection sits in the uTP handshake and teardown.
    #[must_use]
    pub const fn state(&self) -> ConnectionState {
        self.connection.state()
    }

    /// How many outbound packets the connection counts in its window —
    /// the window bookkeeping view; retransmission-cadence truth lives in
    /// the resend queue ([`UtpSocket::owed`]).
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.connection.in_flight()
    }

    /// The bytes the connection may still put on the wire: the peer's
    /// advertised window and the congestion window, minus what is in
    /// flight.
    #[must_use]
    pub fn usable_window(&self) -> u32 {
        self.connection.usable_window()
    }

    /// How many datagrams the resend queue still owes the peer: zero
    /// means every transmitted packet is acked.
    #[must_use]
    pub fn owed(&self) -> usize {
        self.resends.len()
    }

    /// Sends `bytes` through the connection, packetized into
    /// [`crate::utp::DEFAULT_MSS`] datagrams and paced by the usable
    /// window. Returns how many bytes were accepted; a full window
    /// accepts none (`0`) — the caller retries after pumping the
    /// connection ([`UtpSocket::tick`] or the next [`UtpSocket::recv`]).
    ///
    /// # Errors
    /// Returns [`Error::Utp`] when the connection was reset by the peer
    /// or the resend backlog is full (the peer stopped acking), and
    /// [`Error::Io`] when the socket fails.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<usize> {
        self.ensure_alive()?;
        self.tick_pass().await?;
        let now = self.clock.now_us();
        let mut accepted = 0_usize;
        for packet in self.connection.send(bytes, now) {
            accepted += packet.payload.len();
            let seq_nr = packet.header.seq_nr;
            let wire = packet.encode();
            // The resend entry is recorded before the datagram is queued:
            // a cancelled send between the two would strand a wire packet
            // with no loss-recovery entry, so the entry always exists
            // first and the bytes ride the outbox until the wire takes
            // them.
            if !self.resends.record(seq_nr, &wire, now) {
                return Err(Error::Utp(
                    "the uTP resend backlog is full: the peer stopped acking".into(),
                ));
            }
            self.queue_wire(&wire);
        }
        self.flush_outbox().await?;
        tracing::trace!(accepted, "uTP send paced");
        Ok(accepted)
    }

    /// The reliable send: paces the whole `bytes` slice through the
    /// window ([`UtpSocket::send`]) and keeps pumping the connection —
    /// acks, retransmits — until the peer has acked every datagram. The
    /// pump matters: a datagram lost on the wire is re-sent only while
    /// this loop runs, so a caller that drops the socket right after
    /// `send` returns would strand a loss mid-transfer.
    ///
    /// Returns the byte count (all of `bytes`) once every datagram is
    /// acked.
    ///
    /// # Errors
    /// Returns [`Error::Utp`] when the connection was reset, the resend
    /// backlog is full, or the peer's ack silence exhausts the resend
    /// backoff (six doublings, ~32 s — the connection is dead), and
    /// [`Error::Io`] when the socket fails. A peer that parks its window
    /// at zero without a reset parks this call — cancel-safe at the await
    /// points.
    pub async fn send_all(&mut self, bytes: &[u8]) -> Result<usize> {
        let mut sent = 0_usize;
        while sent < bytes.len() || !self.resends.is_empty() {
            if self.resends.stalled() {
                return Err(Error::Utp(
                    "the peer stopped acking: the uTP resend backoff gave up".into(),
                ));
            }
            if sent < bytes.len() {
                let accepted = self.send(&bytes[sent..]).await?;
                sent += accepted;
            }
            self.pump_wait().await?;
        }
        Ok(sent)
    }

    /// Waits for the next in-order delivery: the pending bytes the
    /// connection unlocked, or the datagrams that unlock them. An empty
    /// `Vec` is the peer's EOF (their `ST_FIN` arrived and every pending
    /// byte drained); a reset is a typed error.
    ///
    /// The wait doubles as the connection's heartbeat: each idle pass
    /// retransmits what is due, so a caller that only recvs still keeps
    /// its own sends alive.
    ///
    /// # Errors
    /// Returns [`Error::Utp`] when the peer sent `ST_RESET`, and
    /// [`Error::Io`] when the socket fails.
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(data) = self.pending.pop_front() {
                return Ok(data);
            }
            if self.fin_seen {
                return Ok(Vec::new());
            }
            self.ensure_alive()?;
            self.tick_pass().await?;
            self.pump_wait().await?;
        }
    }

    /// The non-blocking twin of [`UtpSocket::recv`]: the next in-order
    /// delivery already unlocked by prior pumps, without waiting. `None`
    /// means nothing is available right now — keep pumping
    /// ([`UtpSocket::tick`], [`UtpSocket::recv`]); it is not EOF. An
    /// empty `Vec` is the peer's EOF (their `ST_FIN` arrived and every
    /// pending byte drained); a reset is a typed error, exactly like
    /// [`UtpSocket::recv`].
    ///
    /// The stream shell's driver ([`UtpStream`]) lives on this: it pops
    /// whatever the pumps have unlocked without ever blocking the wire.
    ///
    /// # Errors
    /// Returns [`Error::Utp`] when the peer sent `ST_RESET`, exactly like
    /// [`UtpSocket::recv`].
    pub fn try_recv(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(data) = self.pending.pop_front() {
            return Ok(Some(data));
        }
        if self.fin_seen {
            return Ok(Some(Vec::new()));
        }
        self.ensure_alive()?;
        Ok(None)
    }

    /// Whether some resend entry has backed off past the give-up ceiling:
    /// the peer has been ack-silent through every retransmit pass and the
    /// connection is dead by real-client practice — the same verdict
    /// [`UtpSocket::send_all`] reports as an error, offered to pumps that
    /// drive the socket with [`UtpSocket::tick`] instead.
    #[must_use]
    pub fn stalled(&self) -> bool {
        self.resends.stalled()
    }

    /// Runs one retransmit pass: drains every inbound datagram waiting on
    /// the socket (retiring acks, buffering data), then re-sends every
    /// datagram whose backoff elapsed — the connection's own
    /// [`Connection::timed_out`] bookkeeping runs first, so loss also
    /// backs the window off. Returns how many datagrams were re-sent.
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the socket fails.
    pub async fn tick(&mut self) -> Result<usize> {
        self.tick_pass().await
    }

    /// Closes this side of the wire: sends `ST_FIN` and pumps until the
    /// peer acks it (a few passes, best-effort — UDP has no teardown, and
    /// a peer that never acks is dropped silently). Pending deliveries
    /// stay readable on both sides afterwards.
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the socket fails; a peer that never
    /// acks the FIN is not an error.
    pub async fn close(&mut self) -> Result<()> {
        if matches!(self.connection.state(), ConnectionState::Reset) {
            return Ok(());
        }
        // Our FIN goes out even when the peer's FIN already landed (the
        // connection state is `Closed`): the peer's read side waits for
        // it, TCP-style, so both halves of the wire close — not just ours.
        let now = self.clock.now_us();
        let fin = self.connection.fin_packet(now);
        let seq_nr = fin.header.seq_nr;
        let wire = fin.encode();
        if !self.resends.record(seq_nr, &wire, now) {
            return Err(Error::Utp("the uTP resend backlog is full".into()));
        }
        self.queue_wire(&wire);
        self.flush_outbox().await?;
        for _ in 0..CLOSE_PASSES {
            tokio::time::sleep(PUMP_TICK).await;
            self.tick_pass().await?;
            if !self.resends.contains(seq_nr) {
                tracing::debug!(seq_nr, "uTP fin acked");
                return Ok(());
            }
        }
        tracing::debug!(seq_nr, "uTP fin left unacked (peer gone)");
        Ok(())
    }

    fn assemble(socket: TokioUdpSocket, peer: SocketAddr, connection: Connection) -> Self {
        Self {
            socket,
            peer,
            connection,
            resends: ResendQueue::default(),
            clock: Microclock::new(),
            pending: VecDeque::new(),
            buffer: vec![0_u8; MAX_DATAGRAM_LEN],
            fin_seen: false,
            reset_seen: false,
            outbox: VecDeque::new(),
        }
    }

    /// Whether the connection is still worth driving: a reset kills it.
    fn ensure_alive(&self) -> Result<()> {
        if self.reset_seen {
            return Err(Error::Utp("connection reset by peer".into()));
        }
        Ok(())
    }

    /// Waits for one inbound datagram (bounded by the pump tick), feeds it
    /// through the connection, and answers what it produced. Returns
    /// whether a datagram for this peer arrived.
    async fn pump_wait(&mut self) -> Result<bool> {
        let idle = self.resends.is_empty() && self.pending.is_empty();
        let wait = if idle { IDLE_TICK } else { PUMP_TICK };
        let mut datagram = std::mem::take(&mut self.buffer);
        let outcome = tokio::time::timeout(wait, self.socket.recv_from(&mut datagram)).await;
        match outcome {
            Ok(Ok((len, from))) => {
                let wire = datagram[..len].to_vec();
                self.buffer = datagram;
                if from == self.peer {
                    self.inbound(&wire);
                    self.flush_outbox().await?;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            Ok(Err(error)) => {
                self.buffer = datagram;
                Err(Error::Io(error))
            }
            Err(_elapsed) => {
                self.buffer = datagram;
                Ok(false)
            }
        }
    }

    /// The non-blocking retransmit pass: drains everything the socket
    /// already holds, runs the connection's timeout bookkeeping, and
    /// re-sends the datagrams the resend queue declares due. Returns the
    /// re-sent count.
    async fn tick_pass(&mut self) -> Result<usize> {
        loop {
            let mut datagram = std::mem::take(&mut self.buffer);
            let Ok((len, from)) = self.socket.try_recv_from(&mut datagram) else {
                self.buffer = datagram;
                break;
            };
            let wire = datagram[..len].to_vec();
            self.buffer = datagram;
            if from == self.peer {
                self.inbound(&wire);
            }
        }
        let now = self.clock.now_us();
        // The connection's own pass books the loss: the RTO doubles and
        // the congestion window halves, even though the bytes live in the
        // resend queue.
        let _timed = self.connection.timed_out(now);
        let due = self.resends.due(now);
        let mut resent = 0_usize;
        for wire in &due {
            self.queue_wire(wire);
            resent += 1;
        }
        self.flush_outbox().await?;
        Ok(resent)
    }

    /// Feeds one inbound datagram through the connection and queues the
    /// answers it produced. Garbage the codec rejects is silence; a
    /// foreign connection id is the connection's own `Stale` verdict. The
    /// answers ride the outbox — the caller flushes them to the wire at
    /// its next await point, so a cancelled pump leaves nothing stranded.
    fn inbound(&mut self, wire: &[u8]) {
        let now = self.clock.now_us();
        let Ok(events) = self.connection.receive(wire, now) else {
            return;
        };
        // The cumulative ack pointer rides every ST_STATE header; retire
        // through it, then the ack event's selective extras.
        if let Ok(packet) = Packet::parse(wire) {
            if packet.header.packet_type == PacketType::State {
                self.resends.retire_through(packet.header.ack_nr);
            }
            // A repeated ST_SYN means our state answer was lost: answer
            // again (idempotent, and the handshake completes).
            if packet.header.packet_type == PacketType::Syn
                && self.connection.state() != ConnectionState::SynSent
            {
                self.queue_wire(&self.connection.state_packet(now).encode());
            }
        }
        for event in events {
            match event {
                crate::utp::Incoming::Ack { acked } => self.resends.retire_seqs(&acked),
                crate::utp::Incoming::Data { payload, .. } => {
                    self.pending.push_back(payload);
                    self.queue_wire(&self.connection.state_packet(now).encode());
                }
                crate::utp::Incoming::Buffered { .. } => {
                    self.queue_wire(&self.connection.state_packet(now).encode());
                }
                crate::utp::Incoming::Fin { .. } => {
                    self.fin_seen = true;
                    self.queue_wire(&self.connection.state_packet(now).encode());
                }
                crate::utp::Incoming::Reset => {
                    self.reset_seen = true;
                    self.resends.clear();
                }
                crate::utp::Incoming::Stale => {}
            }
        }
    }

    /// Queues one encoded datagram for the wire.
    fn queue_wire(&mut self, wire: &[u8]) {
        self.outbox.push_back(wire.to_vec());
    }

    /// Drains the outbox onto the wire: the head datagram pops only after
    /// its `send_to` has completed, so a cancelled pump leaves it queued
    /// — never lost, worst case re-sent once the caller resumes. The
    /// async send awaits the socket's write readiness — a freshly
    /// registered socket reports `WouldBlock` to the sync `try_send_to`
    /// until its readiness has been probed once, and a silently dropped
    /// handshake SYN costs one full RTO — so the wire never runs on try
    /// semantics. A momentarily full buffer is still not an error: data
    /// packets are queued for retransmission anyway, and the peer's
    /// retransmits re-trigger our acks, so a dropped control packet
    /// self-heals.
    async fn flush_outbox(&mut self) -> Result<()> {
        while let Some(wire) = self.outbox.front().cloned() {
            self.socket
                .send_to(&wire, self.peer)
                .await
                .map_err(Error::Io)?;
            self.outbox.pop_front();
        }
        Ok(())
    }
}

/// How much outbound data the stream shell may queue ahead of the
/// connection's window: `poll_write` queues what the caller hands it
/// (peer-wire frames are bounded by [`crate::peer_wire::MAX_MESSAGE_LEN`])
/// and the driver paces the queue through the window. One MiB absorbs a
/// burst of block plans; past it, `poll_write` pends until the queue
/// drains.
const MAX_WRITE_BACKLOG_BYTES: usize = 1024 * 1024;

/// How long one driver pass parks while the stream has business: queued
/// writes to pace, datagrams the peer still owes acks for, a FIN still
/// closing. Long enough to batch, short enough to keep the wire moving.
const STREAM_PUMP_TICK: Duration = Duration::from_millis(10);

/// How long one driver pass parks while the stream is completely idle:
/// the driver sleeps instead of spinning, and the socket's own pump
/// drains whatever arrived the moment work resumes.
const STREAM_IDLE_TICK: Duration = Duration::from_millis(250);

/// The lock expectation on the shell's shared core: the mutex guards plain
/// queue state, and no await point ever holds it, so it is never poisoned.
const CORE_LOCK: &str = "the uTP stream core lock is never poisoned";

/// What the shell's halves ask the driver to do.
#[derive(Debug)]
enum StreamCmd {
    /// Flush the write backlog, send the uTP `ST_FIN`, and park until the
    /// peer acks it — the stream half of [`UtpSocket::close`].
    Close,
}

/// The shared state the halves and the driver agree on: the byte queues
/// and the wakers each `poll_*` parks on. One `std` mutex guards it, held
/// only for the length of a copy.
#[derive(Debug)]
struct StreamCore {
    local: Option<SocketAddr>,
    peer: SocketAddr,
    /// In-order payloads the pumps unlocked, not yet consumed by a read.
    /// The peer's advertised window bounds what can be in flight, so the
    /// protocol itself bounds this queue.
    read_queue: VecDeque<Vec<u8>>,
    /// The peer sent `ST_FIN` and every pending byte drained: reads past
    /// the queue are EOF.
    eof: bool,
    /// The fatal verdict (a reset, a wire failure, an ack-silent peer):
    /// every read, write, flush, and shutdown surfaces it.
    error: Option<(io::ErrorKind, String)>,
    /// Outbound bytes queued by `poll_write`, paced through the
    /// connection's window by the driver.
    write_backlog: VecDeque<Vec<u8>>,
    backlog_bytes: usize,
    /// `poll_shutdown` asked for the FIN.
    closing: bool,
    /// The FIN was acked: this side of the wire is done.
    closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    flush_waker: Option<Waker>,
    close_waker: Option<Waker>,
}

impl StreamCore {
    /// Records the first fatal verdict and wakes every parked half — a
    /// dead transport must release everything waiting on it.
    fn record_error(&mut self, error: &Error) {
        if self.error.is_none() {
            let (kind, message) = match error {
                Error::Io(io) => (io.kind(), io.to_string()),
                other => (io::ErrorKind::ConnectionReset, other.to_string()),
            };
            self.error = Some((kind, message));
        }
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.flush_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.close_waker.take() {
            waker.wake();
        }
    }
}

fn lock(core: &Mutex<StreamCore>) -> std::sync::MutexGuard<'_, StreamCore> {
    core.lock().expect(CORE_LOCK)
}

/// Advances the write backlog by the bytes one paced send accepted: whole
/// chunks pop, a partially accepted chunk keeps its remainder at the head,
/// and any progress wakes the writers parked on a full queue (plus the
/// flushers parked on a non-empty one, which may have just emptied).
fn advance_backlog(core: &Mutex<StreamCore>, mut accepted: usize) {
    if accepted == 0 {
        return;
    }
    let mut guard = lock(core);
    while accepted > 0 {
        let Some(front) = guard.write_backlog.front_mut() else {
            break;
        };
        let front_len = front.len();
        if accepted >= front_len {
            accepted -= front_len;
            guard.backlog_bytes -= front_len;
            guard.write_backlog.pop_front();
        } else {
            front.drain(..accepted);
            guard.backlog_bytes -= accepted;
            accepted = 0;
        }
    }
    if guard.write_backlog.is_empty() {
        if let Some(waker) = guard.flush_waker.take() {
            waker.wake();
        }
    }
    if let Some(waker) = guard.write_waker.take() {
        waker.wake();
    }
}

/// The `tokio::io` shell over one [`UtpSocket`]: the `AsyncRead` +
/// `AsyncWrite` adapter the peer-wire session reader
/// ([`crate::session_stream::StreamSession::handshake`]) accepts directly,
/// the way it accepts a `TcpStream` — `tokio::io::split` hands out the
/// read/write halves, and `StreamSession::handshake` takes them.
///
/// The shell owns a driver task (spawned by [`UtpStream::new`], which must
/// run inside a tokio runtime) that pumps the socket — paced sends through
/// the connection's window, inbound passes, retransmits, and the FIN —
/// while the halves only lock the queue state for the length of a copy.
/// Every await point in the socket edge is cancel-safe (datagrams ride
/// the outbox until their send completes), so the driver's pumps never
/// strand a packet.
///
/// House rules, unchanged:
///
/// - Bounded memory: writes queue behind a one-MiB backlog, reads behind
///   the protocol's own receive window; a full backlog pends `poll_write`
///   instead of growing.
/// - Backpressure is the protocol's: the driver paces the backlog through
///   the connection's window, so a stalled peer paces the caller.
/// - Adversarial peers are data, not crashes: a reset or an ack-silent
///   peer surfaces as an [`io::ErrorKind::ConnectionReset`] read/write
///   error, never a panic.
///
/// # Example
///
/// ```no_run
/// # async fn demo(mut socket: magnetite_core::utp_socket::UtpSocket) -> tokio::io::Result<()> {
/// use tokio::io::{AsyncReadExt, AsyncWriteExt};
///
/// let stream = magnetite_core::utp_socket::UtpStream::new(socket);
/// let (mut read, mut write) = tokio::io::split(stream);
/// write.write_all(b"peer-wire frames ride here").await?;
/// write.flush().await?;
/// write.shutdown().await?; // the uTP FIN, acked by the peer
/// let mut buf = Vec::new();
/// read.read_to_end(&mut buf).await?; // EOF when the peer's FIN lands
/// # Ok(())
/// # }
/// ```
pub struct UtpStream {
    core: Arc<Mutex<StreamCore>>,
    cmd_tx: mpsc::Sender<StreamCmd>,
    /// A read that consumed part of a queued chunk: the rest is served on
    /// the next `poll_read` before anything else, so every returned byte
    /// counts exactly once.
    remainder: Option<(Vec<u8>, usize)>,
}

impl UtpStream {
    /// Wraps a connected [`UtpSocket`] in the stream shell and spawns its
    /// driver. Must be called inside a tokio runtime (the same requirement
    /// [`UtpSocket::connect`] already implies).
    #[must_use]
    pub fn new(socket: UtpSocket) -> Self {
        let local = socket.local_addr().ok();
        let peer = socket.peer_addr();
        let core = Arc::new(Mutex::new(StreamCore {
            local,
            peer,
            read_queue: VecDeque::new(),
            eof: false,
            error: None,
            write_backlog: VecDeque::new(),
            backlog_bytes: 0,
            closing: false,
            closed: false,
            read_waker: None,
            write_waker: None,
            flush_waker: None,
            close_waker: None,
        }));
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        tokio::spawn(drive_stream(socket, cmd_rx, Arc::clone(&core)));
        Self {
            core,
            cmd_tx,
            remainder: None,
        }
    }

    /// The local bound address (the port the OS picked for the
    /// underlying [`UtpSocket`]).
    ///
    /// # Errors
    /// Returns [`Error::Io`] when the address was never resolved (the
    /// socket failed to bind before the shell existed).
    pub fn local_addr(&self) -> Result<SocketAddr> {
        lock(&self.core).local.ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "the uTP stream has no local address",
            ))
        })
    }

    /// The pinned peer address.
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        lock(&self.core).peer
    }
}

impl AsyncRead for UtpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut core = lock(&this.core);
        if let Some((kind, message)) = &core.error {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        // Finish a partially consumed chunk before touching the queue:
        // `read_exact` and friends rely on every returned byte counting.
        if let Some((chunk, offset)) = &mut this.remainder {
            let slice = &chunk[*offset..];
            let n = slice.len().min(buf.remaining());
            buf.put_slice(&slice[..n]);
            *offset += n;
            if *offset == chunk.len() {
                this.remainder = None;
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(chunk) = core.read_queue.pop_front() {
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            if n < chunk.len() {
                this.remainder = Some((chunk, n));
            }
            return Poll::Ready(Ok(()));
        }
        if core.eof {
            // Every queued byte drained: the peer's FIN reads as EOF.
            return Poll::Ready(Ok(()));
        }
        core.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for UtpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut core = lock(&this.core);
        if let Some((kind, message)) = &core.error {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if core.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the uTP stream's own half is closed",
            )));
        }
        let space = MAX_WRITE_BACKLOG_BYTES.saturating_sub(core.backlog_bytes);
        if space == 0 {
            // The backlog is full: pend until the driver's paced sends
            // open space (they wake this waker on any progress).
            core.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(space);
        core.write_backlog.push_back(buf[..n].to_vec());
        core.backlog_bytes += n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut core = lock(&this.core);
        if let Some((kind, message)) = &core.error {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        // Flush means queued bytes are handed to the transport: the
        // backlog the driver paces through the window. Ack delivery is
        // the connection's own bookkeeping, not this promise.
        if core.write_backlog.is_empty() {
            return Poll::Ready(Ok(()));
        }
        core.flush_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Everything queued goes on the wire before the FIN.
        ready!(Pin::new(&mut *this).poll_flush(cx)?);
        let mut core = lock(&this.core);
        if let Some((kind, message)) = &core.error {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if core.closed {
            return Poll::Ready(Ok(()));
        }
        core.closing = true;
        match this.cmd_tx.try_send(StreamCmd::Close) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                // The command lane is momentarily full (the driver drains
                // it every pass): retry on the next poll.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "the uTP stream driver is gone",
                )));
            }
        }
        core.close_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// The shell's driver: one task per stream, pumping the socket and
/// shuttling bytes through the core's queues. Exits after the caller's
/// FIN is acked and every half is dropped (the command channel closed),
/// dropping the socket with it.
async fn drive_stream(
    mut socket: UtpSocket,
    mut cmd_rx: mpsc::Receiver<StreamCmd>,
    core: Arc<Mutex<StreamCore>>,
) {
    let mut eof_seen = false;
    loop {
        // Commands are drained without blocking: Close arms the teardown,
        // and a channel whose senders are all dropped (the caller dropped
        // the stream) winds the stream down the same way — flush, FIN,
        // exit.
        let mut channel_closed = false;
        loop {
            match cmd_rx.try_recv() {
                Ok(StreamCmd::Close) => lock(&core).closing = true,
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    channel_closed = true;
                    lock(&core).closing = true;
                    break;
                }
            }
        }

        // One paced write step: the backlog head goes through the
        // connection's window (`send` also runs a retransmit pass, so an
        // ack-silent peer's entries keep backing off).
        let head = lock(&core).write_backlog.front().cloned();
        if let Some(bytes) = head {
            match socket.send(&bytes).await {
                Ok(accepted) => advance_backlog(&core, accepted),
                Err(error) => {
                    lock(&core).record_error(&error);
                    return;
                }
            }
        }

        // One inbound pass: drain the datagrams the wire holds, answer
        // what the connection produced, retransmit what is due.
        if let Err(error) = socket.tick().await {
            lock(&core).record_error(&error);
            return;
        }

        // Forward whatever the pumps unlocked, and notice the peer FIN.
        if !eof_seen {
            loop {
                match socket.try_recv() {
                    Ok(Some(chunk)) if chunk.is_empty() => {
                        eof_seen = true;
                        let mut guard = lock(&core);
                        guard.eof = true;
                        if let Some(waker) = guard.read_waker.take() {
                            waker.wake();
                        }
                        break;
                    }
                    Ok(Some(chunk)) => {
                        let mut guard = lock(&core);
                        guard.read_queue.push_back(chunk);
                        if let Some(waker) = guard.read_waker.take() {
                            waker.wake();
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        lock(&core).record_error(&error);
                        return;
                    }
                }
            }
        }

        // Teardown: once the backlog drains, send the FIN and park in
        // `close` until the peer acks it.
        let drained = lock(&core).backlog_bytes == 0;
        let closing = lock(&core).closing;
        let already_closed = lock(&core).closed;
        if closing && drained && !already_closed {
            if let Err(error) = socket.close().await {
                lock(&core).record_error(&error);
                return;
            }
            let mut guard = lock(&core);
            guard.closed = true;
            if let Some(waker) = guard.close_waker.take() {
                waker.wake();
            }
        }

        // The caller dropped every half and the FIN settled: exit, and
        // the socket drops with the driver.
        if channel_closed && lock(&core).closed {
            return;
        }

        // Park between passes. Busy streams tick at the pump cadence;
        // idle ones sleep — a command or the tick wakes the next pass,
        // and cancelling either arm is side-effect-free (the socket's
        // own pump is only ever driven to completion, never cancelled
        // mid-flight).
        let busy = lock(&core).backlog_bytes > 0
            || lock(&core).closing
            || socket.owed() > 0
            || socket.stalled();
        let tick = if busy {
            STREAM_PUMP_TICK
        } else {
            STREAM_IDLE_TICK
        };
        let idle = tokio::time::sleep(tick);
        tokio::pin!(idle);
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                // `None` is the channel closing: every half dropped.
                Some(StreamCmd::Close) | None => lock(&core).closing = true,
            },
            () = idle.as_mut() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runtime-free resend bookkeeping: recorded entries go due once
    /// the RTO passes, re-arm with a doubled backoff, and retire on the
    /// peer's ack pointer — the loss-recovery half of the protocol,
    /// testable without a socket.
    #[test]
    fn resend_entries_go_due_after_the_rto_and_double_backoff() {
        let mut resends = ResendQueue::default();
        assert!(resends.record(2, b"packet-2", 1_000));
        assert_eq!(resends.len(), 1);
        // Nothing is due before the RTO (500 ms) passes…
        assert_eq!(resends.due(400_000), Vec::<Vec<u8>>::new());
        // …then the first pass drains it and doubles the backoff.
        let due = resends.due(600_000);
        assert_eq!(due, vec![b"packet-2".to_vec()]);
        assert!(
            resends.due(1_400_000).is_empty(),
            "the doubled backoff holds"
        );
        assert_eq!(resends.due(1_700_000), vec![b"packet-2".to_vec()]);
    }

    #[test]
    fn resends_retire_by_cumulative_pointer_and_selective_list() {
        let mut resends = ResendQueue::default();
        for seq_nr in [2_u16, 3, 4] {
            assert!(resends.record(seq_nr, b"packet", 0));
        }
        // The cumulative pointer retires everything at or before it —
        // including entries the connection's window already dropped.
        resends.retire_through(3);
        assert!(!resends.contains(2));
        assert!(!resends.contains(3));
        assert!(resends.contains(4));
        // A selective-ack bit retires the one it names.
        resends.retire_seqs(&[4]);
        assert!(resends.is_empty());
    }

    #[test]
    fn the_resend_cap_turns_a_dead_peer_into_data() {
        let mut resends = ResendQueue::default();
        let now = 0_u32;
        for seq_nr in 0..u16::try_from(MAX_RESEND_ENTRIES).expect("cap fits u16") {
            assert!(resends.record(seq_nr, b"packet", now));
        }
        assert_eq!(resends.len(), MAX_RESEND_ENTRIES);
        // One more packet than the cap: recorded nothing, reported it.
        assert!(!resends.record(9_999, b"packet", now));
        // Re-recording a queued sequence stays honest (true, no growth).
        assert!(resends.record(0, b"packet", now));
        assert_eq!(resends.len(), MAX_RESEND_ENTRIES);
        // A reset clears the whole queue.
        resends.clear();
        assert!(resends.is_empty());
    }

    /// The µs clock truncates to the protocol's u32 wraparound: the low
    /// 32 bits of the elapsed microseconds, exactly what every wrapping
    /// comparison inside the connection expects.
    #[test]
    fn the_clock_truncates_to_the_bep_29_u32_window() {
        let clock = Microclock {
            start: tokio::time::Instant::now(),
        };
        // Any u32 is legal (the value wraps by design); the type is the
        // contract the connection's wrapping arithmetic relies on.
        let _u32_window: u32 = clock.now_us();
    }
}
