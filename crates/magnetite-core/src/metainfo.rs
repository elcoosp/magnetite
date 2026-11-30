//! `.torrent` metainfo parsing (BEP 3) with raw-slice infohashing — and
//! the construction half of the same contract: [`TorrentBuilder`] turns
//! payload bytes into canonical, parseable metainfo, so consumers never
//! hand-assemble `Value` dicts or re-derive piece digests.
//!
//! The infohash is SHA-1 over the bytes of the `info` dictionary exactly as
//! they appear in the file. The decoder records that entry's byte span
//! during its single pass ([`bencode::decode_with_entry_spans`]), so hashing
//! needs no re-encode. For spec-compliant torrents — whose dictionaries are
//! already byte-sorted — the digest is identical to hashing a canonical
//! re-encoding, and for the rare non-canonical ones it is the same value
//! every mainstream client computes. The builder emits exactly those
//! byte-sorted dictionaries, and `build` re-parses its own output through
//! [`MetaInfo::parse`], so construction, validation, and infohashing share
//! one code path instead of three drifting ones.
//!
//! The per-piece digest table is a shared [`Arc<[u8]>`]: the parse
//! allocates it once, clones of the metainfo share it by reference count,
//! and [`MetaInfo::digest_table`] hands the same allocation out for
//! [`crate::verify::PieceVerifier::from_shared`] — the piece-sharing pass
//! `ARCHITECTURE.md` §7 pinned as an open M1 optimization target.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use sha1::{Digest, Sha1};

use crate::bencode::{self, Value};
use crate::downloader::MAX_PIECES;
use crate::error::{Error, Result};
use crate::infohash::InfoHash;
use crate::magnet::MagnetUri;

/// The `info` dictionary of a torrent: single-file or multi-file layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorrentInfo {
    /// A single-file torrent (`length` present).
    Single {
        /// Suggested file name.
        name: String,
        /// File size in bytes.
        length: u64,
        /// Piece size in bytes (the last piece may be shorter).
        piece_length: u64,
        /// Concatenated 20-byte SHA-1 hashes, one per piece. Shared by
        /// reference count: the parse allocates the table once and every
        /// clone of this metainfo hands out the same allocation instead of
        /// deep-copying the bytes (the plan's piece-sharing pass,
        /// `ARCHITECTURE.md` §7).
        pieces: Arc<[u8]>,
        /// `private` flag (BEP 27).
        private: bool,
    },
    /// A multi-file torrent (`files` list present).
    Multi {
        /// Suggested directory name.
        name: String,
        /// Contained files in declaration order.
        files: Vec<TorrentFile>,
        /// Piece size in bytes.
        piece_length: u64,
        /// Concatenated 20-byte SHA-1 hashes, one per piece. Shared by
        /// reference count, like the single-file variant's table.
        pieces: Arc<[u8]>,
        /// `private` flag (BEP 27).
        private: bool,
    },
}

/// One file inside a multi-file torrent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentFile {
    /// Size in bytes.
    pub length: u64,
    /// Path components below the torrent root directory.
    pub path: Vec<String>,
}

/// A parsed `.torrent` metainfo file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaInfo {
    /// Primary announce URL, if any.
    pub announce: Option<String>,
    /// Tiered tracker list (BEP 12).
    pub announce_list: Vec<Vec<String>>,
    /// Free-form comment.
    pub comment: Option<String>,
    /// Name of the application that created the torrent.
    pub created_by: Option<String>,
    /// Unix timestamp of creation.
    pub creation_date: Option<i64>,
    /// Parsed `info` dictionary.
    pub info: TorrentInfo,
    /// SHA-1 over the raw bytes of the `info` dictionary as they appear in
    /// the file.
    pub info_hash: InfoHash,
}

impl MetaInfo {
    /// Decodes a `.torrent` file from raw bencode bytes.
    ///
    /// # Errors
    /// Returns [`Error::Metainfo`] when required keys are missing or have the
    /// wrong shape (e.g. `pieces` length not a multiple of 20), or
    /// [`Error::Bencode`] when the input is not valid bencode at all.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (root, entry_spans) = bencode::decode_with_entry_spans(input)?;
        let Value::Dict(root) = &root else {
            return Err(Error::Metainfo(format!(
                "top-level value must be a dictionary, got {}",
                type_name(&root)
            )));
        };

        let info_value = root
            .get(&b"info"[..])
            .ok_or_else(|| Error::Metainfo("missing `info` dictionary".into()))?;
        let Value::Dict(_) = info_value else {
            return Err(Error::Metainfo(format!(
                "`info` must be a dictionary, got {}",
                type_name(info_value)
            )));
        };

        // Raw-slice infohash: SHA-1 over the bytes of the `info` dictionary
        // exactly as they appear in the file — the digest every mainstream
        // client computes. The span comes from the decoder's single pass, so
        // no canonical re-encode is needed on this path.
        let info_span = entry_spans
            .get(&b"info"[..])
            .ok_or_else(|| Error::Metainfo("missing `info` dictionary".into()))?;
        let digest: [u8; 20] = Sha1::digest(&input[info_span]).into();

        let info = parse_info(info_value)?;
        let announce = opt_string(root.get(&b"announce"[..]));
        let announce_list = parse_announce_list(root.get(&b"announce-list"[..]))?;

        Ok(Self {
            announce,
            announce_list,
            comment: opt_string(root.get(&b"comment"[..])),
            created_by: opt_string(root.get(&b"created by"[..])),
            creation_date: root.get(&b"creation date"[..]).and_then(Value::as_int),
            info,
            info_hash: InfoHash::from_bytes(digest),
        })
    }

    /// Total payload size in bytes across all files.
    #[must_use]
    pub fn total_length(&self) -> u64 {
        match &self.info {
            TorrentInfo::Single { length, .. } => *length,
            TorrentInfo::Multi { files, .. } => files.iter().map(|f| f.length).sum(),
        }
    }

    /// Number of 20-byte SHA-1 entries in `pieces`.
    #[must_use]
    pub fn piece_count(&self) -> u64 {
        let pieces = match &self.info {
            TorrentInfo::Single { pieces, .. } | TorrentInfo::Multi { pieces, .. } => pieces,
        };
        (pieces.len() / 20) as u64
    }

    /// The torrent's digest table — the `pieces` bytes as a shared
    /// `Arc<[u8]>` — handed out by reference count. The parse allocates the
    /// table once; clones of this metainfo and every `digest_table` call
    /// share that one allocation, so a
    /// [`crate::verify::PieceVerifier::from_shared`] (or any number of
    /// sessions on a swarm) can own the digests with zero copies.
    ///
    /// This closes the plan's open optimization target (`ARCHITECTURE.md`
    /// §7): the parse's deliberate `pieces` copy is a shared allocation, and
    /// cloning a metainfo is a reference-count bump instead of a deep copy.
    #[must_use]
    pub fn digest_table(&self) -> Arc<[u8]> {
        match &self.info {
            TorrentInfo::Single { pieces, .. } | TorrentInfo::Multi { pieces, .. } => {
                Arc::clone(pieces)
            }
        }
    }
}

/// A BEP 3 metainfo under construction: payload bytes in, canonical
/// `.torrent` bytes out.
///
/// The builder owns the work every consumer previously hand-rolled — the
/// `Value::Dict` scaffolding, the per-chunk SHA-1 loop that derives the
/// `pieces` table, and the byte-sorted dict order canonical bencode
/// wants. `build` re-parses its own output through [`MetaInfo::parse`],
/// so the infohash, the digest table, and every derived total come from
/// the same validated path parsing uses; a builder whose output failed to
/// parse would be a bug, not a contract.
///
/// Rejections are the parse boundary's own rules, applied one step
/// earlier: a zero piece length, a payload too small to tile into one
/// piece, and paths that cannot address a file are typed
/// [`Error::Metainfo`] values before any bytes are emitted.
///
/// ```no_run
/// use magnetite_core::metainfo::TorrentBuilder;
///
/// let iso_bytes = vec![0_u8; 262_144];
/// let built = TorrentBuilder::single_file("ubuntu.iso", 262_144, iso_bytes)
///     .announce("udp://tracker.example:1337/announce")
///     .build()?;
/// println!("infohash {}", built.info_hash());
/// println!("magnet  {}", built.magnet_uri());
/// std::fs::write("ubuntu.torrent", &built.bytes)?;
/// # Ok::<(), magnetite_core::Error>(())
/// ```
pub struct TorrentBuilder {
    announce: Option<String>,
    announce_list: Vec<Vec<String>>,
    comment: Option<String>,
    created_by: Option<String>,
    creation_date: Option<i64>,
    private: bool,
    layout: BuilderLayout,
}

/// The payload side of a [`TorrentBuilder`]: one blob, or files below a
/// root directory, kept in declaration order — the order BEP 3 digests
/// pieces in.
enum BuilderLayout {
    Single {
        name: String,
        piece_length: u32,
        content: Vec<u8>,
    },
    Multi {
        name: String,
        piece_length: u32,
        files: Vec<BuilderFile>,
    },
}

struct BuilderFile {
    path: Vec<String>,
    content: Vec<u8>,
}

impl TorrentBuilder {
    /// Starts a single-file torrent: `name` is the suggested file name,
    /// `piece_length` the tile size (the last piece may be shorter), and
    /// `content` the whole payload — the digests are computed from it at
    /// [`TorrentBuilder::build`] time.
    #[must_use]
    pub fn single_file(
        name: impl Into<String>,
        piece_length: u32,
        content: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            announce: None,
            announce_list: Vec::new(),
            comment: None,
            created_by: None,
            creation_date: None,
            private: false,
            layout: BuilderLayout::Single {
                name: name.into(),
                piece_length,
                content: content.into(),
            },
        }
    }

    /// Starts a multi-file torrent: `name` is the suggested directory
    /// name; files join with [`TorrentBuilder::file`] in declaration
    /// order — the order pieces are digested across file boundaries.
    #[must_use]
    pub fn multi_file(name: impl Into<String>, piece_length: u32) -> Self {
        Self {
            announce: None,
            announce_list: Vec::new(),
            comment: None,
            created_by: None,
            creation_date: None,
            private: false,
            layout: BuilderLayout::Multi {
                name: name.into(),
                piece_length,
                files: Vec::new(),
            },
        }
    }

    /// Adds one file (path components below the root directory, then the
    /// file's bytes). Components must be non-empty and free of `/` and
    /// `\` — BEP 3 spells paths as component lists, so a separator inside
    /// a component would decode as a different path on another client.
    #[must_use]
    pub fn file(mut self, path: &[&str], content: impl Into<Vec<u8>>) -> Self {
        if let BuilderLayout::Multi { files, .. } = &mut self.layout {
            files.push(BuilderFile {
                path: path.iter().map(ToString::to_string).collect(),
                content: content.into(),
            });
        }
        self
    }

    /// Sets the primary announce URL.
    #[must_use]
    pub fn announce(mut self, url: impl Into<String>) -> Self {
        self.announce = Some(url.into());
        self
    }

    /// Appends one BEP 12 announce tier (tried in order after the
    /// primary announce URL).
    #[must_use]
    pub fn announce_tier(mut self, tier: Vec<String>) -> Self {
        self.announce_list.push(tier);
        self
    }

    /// Sets the free-form comment.
    #[must_use]
    pub fn comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// Sets the creating application's name.
    #[must_use]
    pub fn created_by(mut self, created_by: impl Into<String>) -> Self {
        self.created_by = Some(created_by.into());
        self
    }

    /// Sets the creation timestamp (Unix seconds).
    #[must_use]
    pub const fn creation_date(mut self, creation_date: i64) -> Self {
        self.creation_date = Some(creation_date);
        self
    }

    /// Sets the BEP 27 private flag (trackers only, no DHT/PEX).
    #[must_use]
    pub const fn private(mut self, private: bool) -> Self {
        self.private = private;
        self
    }

    /// Encodes the canonical metainfo and validates it through the parse
    /// path.
    ///
    /// # Errors
    /// Returns [`Error::Metainfo`] when the piece length is zero, the
    /// payload cannot tile into at least one piece, the piece count
    /// exceeds [`MAX_PIECES`], or a path component is empty or carries a
    /// path separator — the same shapes [`MetaInfo::parse`] (and every
    /// mainstream client) rejects, caught before any bytes are emitted.
    pub fn build(self) -> Result<BuiltTorrent> {
        let TorrentBuilder {
            private, layout, ..
        } = self;
        let header = TorrentHeader {
            announce: self.announce,
            announce_list: self.announce_list,
            comment: self.comment,
            created_by: self.created_by,
            creation_date: self.creation_date,
        };
        let info = match layout {
            BuilderLayout::Single {
                name,
                piece_length,
                content,
            } => build_single(&name, piece_length, &content, private)?,
            BuilderLayout::Multi {
                name,
                piece_length,
                files,
            } => build_multi(&name, piece_length, &files, private)?,
        };
        encode_root(header, info)
    }
}

/// The announce-side fields a [`TorrentBuilder`] carries into the root
/// dictionary — everything the root dict holds besides `info`.
struct TorrentHeader {
    announce: Option<String>,
    announce_list: Vec<Vec<String>>,
    comment: Option<String>,
    created_by: Option<String>,
    creation_date: Option<i64>,
}

/// The single-file `info` dict: the parsed shape every mainstream client
/// emits, built from the payload's own digests.
fn build_single(
    name: &str,
    piece_length: u32,
    content: &[u8],
    private: bool,
) -> Result<Value<'static>> {
    validate_piece_length(piece_length)?;
    if content.is_empty() {
        return Err(Error::Metainfo(
            "the payload is empty: a torrent needs at least one piece".into(),
        ));
    }
    let pieces = piece_digests(content, piece_length)?;
    let mut info = single_info_dict(name, content.len(), piece_length, pieces);
    if private {
        info.insert(Cow::Borrowed(b"private".as_slice()), Value::Int(1));
    }
    Ok(Value::Dict(info))
}

/// The multi-file `info` dict: file entries in declaration order, pieces
/// digested across the file boundaries of their concatenation.
fn build_multi(
    name: &str,
    piece_length: u32,
    files: &[BuilderFile],
    private: bool,
) -> Result<Value<'static>> {
    validate_piece_length(piece_length)?;
    if files.is_empty() {
        return Err(Error::Metainfo(
            "the payload is empty: a torrent needs at least one piece".into(),
        ));
    }
    let mut concatenated = Vec::new();
    for file in files {
        validate_path(&file.path)?;
        concatenated.extend_from_slice(&file.content);
    }
    if concatenated.is_empty() {
        return Err(Error::Metainfo(
            "the payload is empty: a torrent needs at least one piece".into(),
        ));
    }
    let pieces = piece_digests(&concatenated, piece_length)?;
    let entries: Vec<Value<'static>> = files
        .iter()
        .map(|file| {
            Value::Dict(BTreeMap::from([
                (
                    Cow::Borrowed(b"length".as_slice()),
                    Value::Int(i64::try_from(file.content.len()).unwrap_or(i64::MAX)),
                ),
                (
                    Cow::Borrowed(b"path".as_slice()),
                    Value::List(
                        file.path
                            .iter()
                            .map(|part| Value::Bytes(Cow::Owned(part.clone().into_bytes())))
                            .collect(),
                    ),
                ),
            ]))
        })
        .collect();
    let mut info = BTreeMap::new();
    info.insert(Cow::Borrowed(b"files".as_slice()), Value::List(entries));
    info.insert(Cow::Borrowed(b"name".as_slice()), owned_bytes(name));
    info.insert(
        Cow::Borrowed(b"piece length".as_slice()),
        Value::Int(i64::from(piece_length)),
    );
    info.insert(
        Cow::Borrowed(b"pieces".as_slice()),
        Value::Bytes(Cow::Owned(pieces)),
    );
    if private {
        info.insert(Cow::Borrowed(b"private".as_slice()), Value::Int(1));
    }
    Ok(Value::Dict(info))
}

/// Encodes the root dict — the announce fields around the `info` dict —
/// and re-parses the output through the validated parse path, so the
/// infohash and every derived total come from the one validated path.
fn encode_root(header: TorrentHeader, info: Value<'static>) -> Result<BuiltTorrent> {
    let TorrentHeader {
        announce,
        announce_list,
        comment,
        created_by,
        creation_date,
    } = header;
    let mut root = BTreeMap::new();
    if let Some(announce) = &announce {
        root.insert(Cow::Borrowed(b"announce".as_slice()), owned_bytes(announce));
    }
    if !announce_list.is_empty() {
        let tiers: Vec<Value<'static>> = announce_list
            .iter()
            .map(|tier| Value::List(tier.iter().map(|url| owned_bytes(url)).collect()))
            .collect();
        root.insert(
            Cow::Borrowed(b"announce-list".as_slice()),
            Value::List(tiers),
        );
    }
    if let Some(comment) = &comment {
        root.insert(Cow::Borrowed(b"comment".as_slice()), owned_bytes(comment));
    }
    if let Some(created_by) = &created_by {
        root.insert(
            Cow::Borrowed(b"created by".as_slice()),
            owned_bytes(created_by),
        );
    }
    if let Some(creation_date) = creation_date {
        root.insert(
            Cow::Borrowed(b"creation date".as_slice()),
            Value::Int(creation_date),
        );
    }
    root.insert(Cow::Borrowed(b"info".as_slice()), info);
    let bytes = bencode::encode_to_vec(&Value::Dict(root))?;
    let metainfo = MetaInfo::parse(&bytes)?;
    Ok(BuiltTorrent { bytes, metainfo })
}

/// A single-file `info` dict: the shape every mainstream client emits.
fn single_info_dict(
    name: &str,
    length: usize,
    piece_length: u32,
    pieces: Vec<u8>,
) -> BTreeMap<Cow<'static, [u8]>, Value<'static>> {
    let mut info = BTreeMap::new();
    info.insert(
        Cow::Borrowed(b"length".as_slice()),
        Value::Int(i64::try_from(length).unwrap_or(i64::MAX)),
    );
    info.insert(Cow::Borrowed(b"name".as_slice()), owned_bytes(name));
    info.insert(
        Cow::Borrowed(b"piece length".as_slice()),
        Value::Int(i64::from(piece_length)),
    );
    info.insert(
        Cow::Borrowed(b"pieces".as_slice()),
        Value::Bytes(Cow::Owned(pieces)),
    );
    info
}

/// The `pieces` table: SHA-1 over each `piece_length` tile of the
/// payload, in order — the digests every client verifies pieces against.
fn piece_digests(content: &[u8], piece_length: u32) -> Result<Vec<u8>> {
    let max_pieces = usize::try_from(MAX_PIECES).unwrap_or(usize::MAX);
    let piece_count = content
        .len()
        .div_ceil(usize::try_from(piece_length).unwrap_or(usize::MAX));
    if piece_count > max_pieces {
        return Err(Error::Metainfo(format!(
            "the payload needs {piece_count} pieces, the shared guard caps piece tables at {MAX_PIECES}"
        )));
    }
    let mut pieces = Vec::with_capacity(piece_count * 20);
    for chunk in content.chunks(usize::try_from(piece_length).unwrap_or(usize::MAX)) {
        let digest: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&digest);
    }
    Ok(pieces)
}

/// The parse boundary's piece-length rule, applied one step earlier so a
/// builder cannot emit a torrent the parser would reject.
fn validate_piece_length(piece_length: u32) -> Result<()> {
    if piece_length == 0 {
        return Err(Error::Metainfo(
            "`piece length` must be at least one byte".into(),
        ));
    }
    Ok(())
}

/// Path components must address a file: non-empty, no separators — BEP 3
/// spells paths as component lists, so a separator would decode as a
/// different path on another client.
fn validate_path(path: &[String]) -> Result<()> {
    for component in path {
        if component.is_empty() {
            return Err(Error::Metainfo("path components must not be empty".into()));
        }
        if component.contains('/') || component.contains('\\') {
            return Err(Error::Metainfo(format!(
                "path component {component:?} must not contain `/` or `\\`; \
                 spell paths as component lists"
            )));
        }
    }
    Ok(())
}

/// An owned byte-string value from a UTF-8 string.
fn owned_bytes(value: &str) -> Value<'static> {
    Value::Bytes(Cow::Owned(value.as_bytes().to_vec()))
}

/// The output of [`TorrentBuilder::build`]: the canonical metainfo bytes
/// and the metainfo parsed back out of them — the parse is the single
/// validation and infohashing path, so the two fields always agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltTorrent {
    /// The canonical bencode of the whole metainfo dictionary: what a
    /// `.torrent` file contains and what trackers and peers hash.
    pub bytes: Vec<u8>,
    /// The same bytes reparsed through [`MetaInfo::parse`] — fields,
    /// digest table, and the raw-slice infohash, validated on the way in.
    pub metainfo: MetaInfo,
}

impl BuiltTorrent {
    /// The torrent's infohash — SHA-1 over the raw `info` dict bytes of
    /// [`BuiltTorrent::bytes`].
    #[must_use]
    pub const fn info_hash(&self) -> InfoHash {
        self.metainfo.info_hash
    }

    /// The canonical BEP 9 magnet URI for this torrent: the infohash, the
    /// display name, and every tracker (the primary announce first),
    /// percent-encoded the way [`crate::magnet::parse`] round-trips.
    #[must_use]
    pub fn magnet_uri(&self) -> String {
        let name = match &self.metainfo.info {
            TorrentInfo::Single { name, .. } | TorrentInfo::Multi { name, .. } => name.clone(),
        };
        let mut trackers = Vec::new();
        if let Some(announce) = &self.metainfo.announce {
            trackers.push(announce.clone());
        }
        for tier in &self.metainfo.announce_list {
            for tracker in tier {
                if !trackers.contains(tracker) {
                    trackers.push(tracker.clone());
                }
            }
        }
        MagnetUri {
            display_name: Some(name),
            info_hash: Some(self.metainfo.info_hash),
            other_xt: Vec::new(),
            trackers,
            web_seeds: Vec::new(),
            peers: Vec::new(),
            length: None,
            extra: Vec::new(),
        }
        .to_string()
    }
}

fn opt_string(field: Option<&Value<'_>>) -> Option<String> {
    match field {
        Some(Value::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}

fn required_string(field: Option<&Value<'_>>, key: &str) -> Result<String> {
    match field {
        Some(Value::Bytes(b)) => Ok(String::from_utf8_lossy(b).into_owned()),
        Some(found) => Err(Error::Metainfo(format!(
            "`{key}` must be a byte string, got {}",
            type_name(found)
        ))),
        None => Err(Error::Metainfo(format!("missing `{key}`"))),
    }
}

fn required_u64(field: Option<&Value<'_>>, key: &str) -> Result<u64> {
    match field {
        Some(Value::Int(n)) => {
            u64::try_from(*n).map_err(|_| Error::Metainfo(format!("`{key}` must be non-negative")))
        }
        Some(found) => Err(Error::Metainfo(format!(
            "`{key}` must be an integer, got {}",
            type_name(found)
        ))),
        None => Err(Error::Metainfo(format!("missing `{key}`"))),
    }
}

/// The bencode type of `value`, spelled out for rejections — a vague
/// "invalid" teaches a hostile torrent nothing.
fn type_name(value: &Value<'_>) -> &'static str {
    match value {
        Value::Int(_) => "an integer",
        Value::Bytes(_) => "a byte string",
        Value::List(_) => "a list",
        Value::Dict(_) => "a dictionary",
    }
}

fn parse_info(info: &Value<'_>) -> Result<TorrentInfo> {
    let name = required_string(info.get(b"name"), "name")?;
    let piece_length = required_u64(info.get(b"piece length"), "piece length")?;
    // The taxonomy's own help text promises a *positive* piece length
    // (`magnetite::metainfo`), and every consumer derives block tiling from
    // it — zero is a contract hole, not a corner case, so it is rejected
    // here at the parse boundary instead of surfacing as a division or an
    // assembler guard downstream.
    if piece_length == 0 {
        return Err(Error::Metainfo(
            "`piece length` must be at least one byte".into(),
        ));
    }

    let pieces: Arc<[u8]> = match info.get(b"pieces") {
        // One allocation per parse: the digest table every clone,
        // `digest_table` call, and `from_shared` verifier shares.
        Some(Value::Bytes(b)) => Arc::from(&b[..]),
        Some(found) => {
            return Err(Error::Metainfo(format!(
                "`pieces` must be a byte string, got {}",
                type_name(found)
            )));
        }
        None => return Err(Error::Metainfo("missing `pieces`".into())),
    };
    if pieces.len() % 20 != 0 {
        return Err(Error::Metainfo(format!(
            "`pieces` length {} is not a multiple of 20",
            pieces.len()
        )));
    }
    let private = info.get(b"private").and_then(Value::as_int) == Some(1);

    if let Some(Value::Int(length)) = info.get(b"length") {
        let length = u64::try_from(*length)
            .map_err(|_| Error::Metainfo("`length` must be non-negative".into()))?;
        return Ok(TorrentInfo::Single {
            name,
            length,
            piece_length,
            pieces,
            private,
        });
    }

    let entries = match info.get(b"files") {
        Some(Value::List(entries)) => entries,
        Some(found) => {
            return Err(Error::Metainfo(format!(
                "`files` must be a list, got {}",
                type_name(found)
            )));
        }
        None => {
            return Err(Error::Metainfo(
                "neither `length` nor `files` present".into(),
            ));
        }
    };

    let mut files = Vec::with_capacity(entries.len());
    for entry in entries {
        let Value::Dict(file) = entry else {
            return Err(Error::Metainfo(format!(
                "each file entry must be a dictionary, got {}",
                type_name(entry)
            )));
        };
        let length = required_u64(file.get(&b"length"[..]), "file `length`")?;
        let path_value = file
            .get(&b"path"[..])
            .ok_or_else(|| Error::Metainfo("file entry missing `path`".into()))?;
        let Value::List(parts) = path_value else {
            return Err(Error::Metainfo(format!(
                "file `path` must be a list, got {}",
                type_name(path_value)
            )));
        };
        let mut path = Vec::with_capacity(parts.len());
        for part in parts {
            let Value::Bytes(component) = part else {
                return Err(Error::Metainfo(format!(
                    "path components must be byte strings, got {}",
                    type_name(part)
                )));
            };
            path.push(String::from_utf8_lossy(component).into_owned());
        }
        files.push(TorrentFile { length, path });
    }

    Ok(TorrentInfo::Multi {
        name,
        files,
        piece_length,
        pieces,
        private,
    })
}

fn parse_announce_list(field: Option<&Value<'_>>) -> Result<Vec<Vec<String>>> {
    let Some(Value::List(tiers)) = field else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(tiers.len());
    for tier in tiers {
        let Value::List(urls) = tier else {
            return Err(Error::Metainfo(format!(
                "`announce-list` tiers must be lists, got {}",
                type_name(tier)
            )));
        };
        let mut tier_out = Vec::with_capacity(urls.len());
        for url in urls {
            let Value::Bytes(b) = url else {
                return Err(Error::Metainfo(format!(
                    "tracker URLs must be byte strings, got {}",
                    type_name(url)
                )));
            };
            tier_out.push(String::from_utf8_lossy(b).into_owned());
        }
        out.push(tier_out);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use super::*;

    /// Canonical single-file `info` dict. The expected infohash below is
    /// computed over this raw slice directly with the sha1 crate — no
    /// round-trip through our own encoder, so encoder bugs cannot mask
    /// infohash bugs.
    const SINGLE_INFO: &[u8] = b"d6:lengthi1024e4:name8:file.bin12:piece lengthi16384e6:pieces20:\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13e";

    fn single_torrent() -> Vec<u8> {
        let mut out = b"d8:announce26:udp://tracker.example:1337".to_vec();
        out.extend_from_slice(b"13:creation datei1700000000e4:info");
        out.extend_from_slice(SINGLE_INFO);
        out.push(b'e');
        out
    }

    fn dict(pairs: Vec<(&'static [u8], Value<'static>)>) -> Value<'static> {
        Value::Dict(
            pairs
                .into_iter()
                .map(|(k, v)| (Cow::Borrowed(k), v))
                .collect(),
        )
    }

    fn bytes(b: &'static [u8]) -> Value<'static> {
        Value::Bytes(Cow::Borrowed(b))
    }

    #[test]
    fn computes_infohash_from_raw_info_slice() {
        let expected: [u8; 20] = Sha1::digest(SINGLE_INFO).into();
        let meta = MetaInfo::parse(&single_torrent()).unwrap();
        assert_eq!(meta.info_hash, InfoHash::from_bytes(expected));
    }

    #[test]
    fn parses_single_file_fields() {
        let meta = MetaInfo::parse(&single_torrent()).unwrap();
        assert_eq!(meta.announce.as_deref(), Some("udp://tracker.example:1337"));
        assert_eq!(meta.creation_date, Some(1_700_000_000));
        match &meta.info {
            TorrentInfo::Single {
                name,
                length,
                piece_length,
                pieces,
                private,
            } => {
                assert_eq!(name, "file.bin");
                assert_eq!(*length, 1024);
                assert_eq!(*piece_length, 16384);
                assert_eq!(pieces.len(), 20);
                assert!(!*private);
            }
            other @ TorrentInfo::Multi { .. } => {
                panic!("expected single-file info, got {other:?}")
            }
        }
        assert_eq!(meta.total_length(), 1024);
        assert_eq!(meta.piece_count(), 1);
    }

    #[test]
    fn parses_multi_file_torrent() {
        let piece = vec![0xAB_u8; 20];
        let info = dict(vec![
            (
                b"files",
                Value::List(vec![
                    dict(vec![
                        (b"length", Value::Int(10)),
                        (b"path", Value::List(vec![bytes(b"foo"), bytes(b"bar.b")])),
                    ]),
                    dict(vec![
                        (b"length", Value::Int(20)),
                        (b"path", Value::List(vec![bytes(b"baz")])),
                    ]),
                ]),
            ),
            (b"name", bytes(b"data")),
            (b"piece length", Value::Int(16384)),
            (b"pieces", Value::Bytes(Cow::Owned(piece))),
            (b"private", Value::Int(1)),
        ]);
        let root = dict(vec![(b"info", info)]);
        let raw = bencode::encode_to_vec(&root).unwrap();

        let meta = MetaInfo::parse(&raw).unwrap();
        match &meta.info {
            TorrentInfo::Multi {
                name,
                files,
                piece_length,
                pieces,
                private,
            } => {
                assert_eq!(name, "data");
                assert_eq!(files.len(), 2);
                assert_eq!(files[0].path, vec!["foo", "bar.b"]);
                assert_eq!(files[1].path, vec!["baz"]);
                assert_eq!(*piece_length, 16384);
                assert_eq!(pieces.len(), 20);
                assert!(*private);
            }
            other @ TorrentInfo::Single { .. } => {
                panic!("expected multi-file info, got {other:?}")
            }
        }
        assert_eq!(meta.total_length(), 30);
    }

    #[test]
    fn parses_announce_list() {
        let mut raw = single_torrent();
        // insert announce-list after announce (decoder accepts any order)
        let insert_at = b"d8:announce26:udp://tracker.example:1337".len();
        let tier = b"13:announce-listll34:udp://backup.example:6969/announceee";
        raw.splice(insert_at..insert_at, tier.iter().copied());
        let meta = MetaInfo::parse(&raw).unwrap();
        assert_eq!(
            meta.announce_list,
            vec![vec!["udp://backup.example:6969/announce"]]
        );
    }

    #[test]
    fn rejects_broken_metainfo() {
        assert!(MetaInfo::parse(b"i42e").is_err());
        assert!(MetaInfo::parse(b"de").is_err());
        assert!(MetaInfo::parse(b"d4:infoi1ee").is_err());
        assert!(MetaInfo::parse(b"").is_err());

        let bad_pieces = b"d4:infod6:lengthi1e4:name1:a12:piece lengthi16e6:pieces4:aaaee";
        assert!(MetaInfo::parse(bad_pieces).is_err());

        let no_files = b"d4:infod4:name1:a12:piece lengthi16e6:pieces20:\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13ee";
        assert!(MetaInfo::parse(no_files).is_err());
    }

    #[test]
    fn infohash_hashes_non_canonical_info_slice_as_is() {
        // `name` sorts after `length`, so this dictionary is NOT in canonical
        // byte-sorted order. Every mainstream client hashes the raw bytes
        // exactly as they appear in the file; the infohash must do the same,
        // otherwise trackers and peers see a different hash than we do.
        let info: &[u8] = b"d4:name8:file.bin6:lengthi1024e12:piece lengthi16384e6:pieces20:\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13e";
        let mut raw = b"d8:announce26:udp://tracker.example:13374:info".to_vec();
        raw.extend_from_slice(info);
        raw.push(b'e');

        let meta = MetaInfo::parse(&raw).unwrap();
        let expected: [u8; 20] = Sha1::digest(info).into();
        assert_eq!(meta.info_hash, InfoHash::from_bytes(expected));

        // Only the hashing contract changed: field extraction still works.
        match meta.info {
            TorrentInfo::Single { name, length, .. } => {
                assert_eq!(name, "file.bin");
                assert_eq!(length, 1024);
            }
            other @ TorrentInfo::Multi { .. } => {
                panic!("expected single-file info, got {other:?}")
            }
        }
    }
    #[test]
    fn rejects_a_zero_piece_length_at_the_parse_boundary() {
        // The taxonomy's help text promises a positive `piece length`; the
        // parse boundary enforces it instead of deferring to consumers.
        let info: &[u8] =
            b"d6:lengthi1024e4:name8:file.bin12:piece lengthi0e6:pieces20:\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13e";
        let mut raw = b"d8:announce26:udp://tracker.example:13374:info".to_vec();
        raw.extend_from_slice(info);
        raw.push(b'e');
        let error = MetaInfo::parse(&raw).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("`piece length` must be at least one byte")
        );
    }

    #[test]
    fn rejections_say_what_is_missing_and_what_was_found() {
        // Missing keys and wrong-typed keys are different rejections; the
        // wrong-typed ones name the found bencode type. The fixtures are
        // encoded through the workspace codec so the wire shape is exact.
        let pieces = || Value::Bytes(Cow::Borrowed(&[0_u8; 20]));
        let raw = bencode::encode_to_vec(&dict(vec![(
            b"info",
            dict(vec![
                (b"length", Value::Int(1024)),
                (b"piece length", Value::Int(16_384)),
                (b"pieces", pieces()),
            ]),
        )]))
        .unwrap();
        let error = MetaInfo::parse(&raw).unwrap_err();
        assert!(error.to_string().contains("missing `name`"));

        let raw = bencode::encode_to_vec(&dict(vec![(
            b"info",
            dict(vec![
                (b"length", Value::Int(1024)),
                (b"name", Value::Int(7)),
                (b"piece length", Value::Int(16_384)),
                (b"pieces", pieces()),
            ]),
        )]))
        .unwrap();
        let error = MetaInfo::parse(&raw).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("`name` must be a byte string, got an integer")
        );

        let raw = bencode::encode_to_vec(&dict(vec![(
            b"info",
            dict(vec![
                (b"length", Value::Int(1024)),
                (b"name", bytes(b"file.bin")),
                (b"piece length", Value::Int(16_384)),
                (b"pieces", Value::List(vec![])),
            ]),
        )]))
        .unwrap();
        let error = MetaInfo::parse(&raw).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("`pieces` must be a byte string, got a list")
        );

        let error = MetaInfo::parse(b"i42e").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("top-level value must be a dictionary, got an integer")
        );

        let raw = bencode::encode_to_vec(&dict(vec![
            (
                b"announce-list",
                Value::List(vec![dict(vec![(b"udp", bytes(b"udp://t:80"))])]),
            ),
            (
                b"info",
                dict(vec![
                    (b"length", Value::Int(1024)),
                    (b"name", bytes(b"file.bin")),
                    (b"piece length", Value::Int(16_384)),
                    (b"pieces", pieces()),
                ]),
            ),
        ]))
        .unwrap();
        let error = MetaInfo::parse(&raw).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("`announce-list` tiers must be lists, got a dictionary")
        );
    }

    /// Pins the plan's open optimization target (`ARCHITECTURE.md` §7):
    /// "an `Arc<[u8]>` piece-sharing pass is still an open M1 optimization
    /// target." The digest table is built once per parse; clones share it
    /// by reference count instead of deep-copying the bytes, and an
    /// independent parse still owns its own table.
    #[test]
    fn cloned_metainfo_shares_the_digest_table() {
        let meta = MetaInfo::parse(&single_torrent()).unwrap();
        let clone = meta.clone();
        let table = meta.digest_table();
        assert!(Arc::ptr_eq(&table, &clone.digest_table()));
        // The table *is* the info dictionary's digest bytes, shared.
        let info_pieces = match &meta.info {
            TorrentInfo::Single { pieces, .. } | TorrentInfo::Multi { pieces, .. } => pieces,
        };
        assert!(Arc::ptr_eq(&table, info_pieces));
        let other = MetaInfo::parse(&single_torrent()).unwrap();
        assert!(!Arc::ptr_eq(&table, &other.digest_table()));
    }

    /// `digest_table` exposes the parsed digests as the zero-copy seam
    /// `PieceVerifier::from_shared` consumes: one allocation per parse,
    /// handed out by reference count.
    #[test]
    fn digest_table_exposes_the_parsed_digests() {
        let meta = MetaInfo::parse(&single_torrent()).unwrap();
        let table = meta.digest_table();
        assert_eq!(table.len(), 20);
        assert_eq!(meta.piece_count(), 1);
        let info_pieces = match &meta.info {
            TorrentInfo::Single { pieces, .. } | TorrentInfo::Multi { pieces, .. } => pieces,
        };
        assert_eq!(&*table, &info_pieces[..]);
    }
}
