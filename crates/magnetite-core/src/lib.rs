//! # magnetite-core
//!
//! Magnet-first `BitTorrent` primitives: a zero-copy bencode codec, magnet URI
//! parsing, `.torrent` metainfo handling with raw-slice infohashing — parse
//! and construct alike, through [`metainfo::TorrentBuilder`] — a
//! runtime-free UDP tracker client, the runtime-free peer wire protocol
//! codec (BEP 10 handshake, BEP 3 message framing), the runtime-free piece
//! downloader bookkeeping (piece fields, rarest-first picking, block
//! assembly), the runtime-free piece verification that judges assembled
//! pieces against the metainfo's per-piece SHA-1 hashes, the runtime-free
//! per-connection session pump that turns wire messages into download state
//! (request pipeline, message router) and requeues rejected pieces for a
//! clean retry, the runtime-free swarm-level endgame ledger plus upload
//! serve policy that let many pumps share one torrent honestly — fresh
//! blocks handed out without duplicates, a stalled tail duplicated on
//! purpose, and inbound requests answered only with verified bytes — the
//! runtime-free peer-exchange seam (BEP 10 extended handshake, BEP 11
//! `ut_pex`) that gossips swarm rosters between pumps, the runtime-free
//! uTP transport seam (BEP 29) that sequences packets and paces windows
//! without a socket, the [`storage`] seam where verified piece bytes live,
//! and, behind the `stream` and `utp-socket` features, the `tokio` I/O
//! edges that turn those runtime-free seams into real connections: the
//! stream session's TCP reader and the uTP transport's UDP socket edge,
//! whose `utp_socket::UtpStream` `AsyncRead` + `AsyncWrite` shell the
//! stream session reader accepts directly — peer-wire sessions ride uTP
//! the way they ride TCP — and, behind the `stream` feature, the
//! [`swarm`] driver that composes many stream sessions over one shared
//! [`storage`] backend and one shared endgame ledger into a download that
//! runs to its last piece.
//!
//! ## Design contract
//!
//! - `#![forbid(unsafe_code)]` — enforced through the workspace lint table.
//! - Adversarial input is *data*, never a crash: every decoder bounds its
//!   allocations by the input length and caps nesting depth.
//! - `tokio` enters only at the I/O edge: the codec, bookkeeping, routing,
//!   verification, endgame, peer exchange, uTP, and upload policy are all
//!   runtime-free; the
//!   `stream` feature is opt-in so embedders who only need the codec pay
//!   nothing for the runtime.
//! - Errors are typed ([`Error`]) and carry byte offsets where relevant,
//!   plus stable diagnostic codes and actionable help text via
//!   `miette::Diagnostic`.
//! - Forward compatibility (the M4 hardening seam): public enums whose
//!   variant sets track the ecosystem — the [`Error`] taxonomy, the wire
//!   `Message`, the session/serve/step events, the swarm event,
//!   [`downloader::PieceStrategy`],
//!   and uTP's `Incoming` — are `#[non_exhaustive]`. Consumers match with a
//!   catch-all arm, so a variant a future drop adds is data to handle, not
//!   a compile break. Grammar-pinned enums (the bencode `Value`,
//!   `BencodeErrorKind`, `TorrentInfo`, the tracker `Event`, uTP's
//!   `PacketType`/`ConnectionState`) stay exhaustive-matchable on purpose.
//!
//! See `ARCHITECTURE.md` in the repository for the full design.

pub mod bencode;
pub mod downloader;
pub mod endgame;
pub mod error;
pub mod infohash;
pub mod magnet;
pub mod metainfo;
pub mod peer_wire;
pub mod pex;
pub mod session;
#[cfg(feature = "stream")]
pub mod session_stream;
pub mod storage;
#[cfg(feature = "stream")]
pub mod swarm;
pub mod tracker;
pub mod utp;
#[cfg(feature = "utp-socket")]
pub mod utp_socket;
pub mod verify;

pub use error::{Error, Result};
