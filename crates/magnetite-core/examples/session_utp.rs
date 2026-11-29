//! Consumer demo: a peer-wire stream session riding the uTP transport,
//! end to end.
//!
//! This chains the whole I/O stack the milestones shipped: a torrent built
//! in memory, its magnet URI round-tripped, a seeder half announcing a
//! full bitfield, and a leech whose [`StreamSession`] downloads every
//! piece — not over TCP, but over a real BEP 29 uTP connection (loopback
//! UDP datagrams driven by [`UtpSocket`], wrapped in the [`UtpStream`]
//! shell so the session reader accepts it exactly like a `TcpStream`).
//! The download verifies, the leech turns around and serves one block out
//! of its now-verified bytes through the upload policy seam, and both
//! halves close with acked uTP FINs.
//!
//! Run it with spans visible:
//!
//! ```console
//! $ cargo run -p magnetite-core --features stream,utp-socket --example session_utp
//! $ RUST_LOG=debug cargo run -p magnetite-core --features stream,utp-socket --example session_utp
//! ```

use std::borrow::Cow;
use std::collections::BTreeMap;

use magnetite_core::bencode::{self, Value};
use magnetite_core::downloader::{BLOCK_LEN, PieceField, PieceStrategy};
use magnetite_core::infohash::InfoHash;
use magnetite_core::magnet as magnet_lib;
use magnetite_core::metainfo::MetaInfo;
use magnetite_core::peer_wire::{Handshake, Message};
use magnetite_core::session_stream::{StreamConfig, StreamSession};
use magnetite_core::utp_socket::{UtpSocket, UtpStream};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Bencode-encoded BEP 3 metainfo for a two-piece, 40_000-byte torrent —
/// the same shape the `download_pump` demo builds.
fn metainfo_bytes(content: &[u8]) -> Vec<u8> {
    let piece_length = 20_000_u32;
    let mut pieces = Vec::new();
    for chunk in content.chunks(piece_length as usize) {
        let digest: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&digest);
    }
    let value = Value::Dict(BTreeMap::from([
        (
            Cow::Borrowed(b"announce".as_slice()),
            Value::Bytes(Cow::Borrowed(b"udp://tracker.example:1337/announce")),
        ),
        (
            Cow::Borrowed(b"info".as_slice()),
            Value::Dict(BTreeMap::from([
                (
                    Cow::Borrowed(b"length".as_slice()),
                    Value::Int(i64::try_from(content.len()).unwrap_or(i64::MAX)),
                ),
                (
                    Cow::Borrowed(b"name".as_slice()),
                    Value::Bytes(Cow::Borrowed(b"magnetite-utp-demo.bin")),
                ),
                (
                    Cow::Borrowed(b"piece length".as_slice()),
                    Value::Int(i64::from(piece_length)),
                ),
                (
                    Cow::Borrowed(b"pieces".as_slice()),
                    Value::Bytes(Cow::Owned(pieces)),
                ),
            ])),
        ),
    ]));
    bencode::encode_to_vec(&value).unwrap_or_default()
}

/// The payload the seeder serves: byte `i` is `(i % 251)`.
fn payload(total: u64) -> Vec<u8> {
    (0..total)
        .map(|position| u8::try_from(position % 251).unwrap_or(0))
        .collect()
}

/// The seeder half: raw wire driving on its `UtpStream` halves. It reads
/// the leech's handshake, answers with its own plus a full bitfield, and
/// serves every `Request` with the true block — the same shape the
/// `stream_session` example runs over TCP. After the last expected
/// request it drains whatever the leech still sends (the block the leech
/// serves back once it becomes a seeder) until the leech's FIN reads as
/// EOF.
async fn serve_peer(
    seeder: UtpStream,
    info_hash: InfoHash,
    payload: Vec<u8>,
    piece_count: u32,
    piece_length: u32,
    expected_requests: u32,
) {
    let (mut read, mut write) = tokio::io::split(seeder);
    let mut their_hs = [0_u8; 68];
    read.read_exact(&mut their_hs)
        .await
        .expect("the leech's handshake arrives over uTP");
    let hs = Handshake::new(info_hash, *b"-qB4550-magnetite-y!");
    write
        .write_all(&hs.encode())
        .await
        .expect("the seeder's handshake writes");
    let mut wire = PieceField::new(piece_count).expect("the layout fits");
    for index in 0..piece_count {
        wire.set_have(index).expect("the index is in range");
    }
    let mut frame = Vec::new();
    Message::Bitfield(std::borrow::Cow::Owned(wire.to_bitfield())).encode_into(&mut frame);
    write.write_all(&frame).await.expect("the bitfield writes");
    println!("seeder : handshake + bitfield sent over uTP");

    let mut buf = vec![0_u8; 17];
    for _ in 0..expected_requests {
        read.read_exact(&mut buf)
            .await
            .expect("the request frame arrives over uTP");
        let plan = match magnetite_core::peer_wire::parse_message(&buf)
            .expect("the request frame parses")
        {
            Message::Request {
                index,
                begin,
                length,
            } => magnetite_core::downloader::BlockPlan {
                index,
                begin,
                length,
            },
            _ => panic!("the session only writes Requests"),
        };
        let start = plan.index as usize * piece_length as usize + plan.begin as usize;
        let block = payload[start..start + plan.length as usize].to_vec();
        let mut reply = Vec::new();
        Message::Piece {
            index: plan.index,
            begin: plan.begin,
            block: std::borrow::Cow::Owned(block),
        }
        .encode_into(&mut reply);
        write
            .write_all(&reply)
            .await
            .expect("the piece writes over uTP");
    }
    println!("seeder : every request served; draining until the leech's FIN");
    let mut trailing = Vec::new();
    read.read_to_end(&mut trailing)
        .await
        .expect("the drain reads cleanly to the FIN");
    println!(
        "seeder : leech hung up (FIN acked); {} trailing bytes drained",
        trailing.len()
    );
}

fn main() -> Result<(), magnetite_core::Error> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(demo())
}

/// Drives the session to completion: every planned request rides the uTP
/// transport, every delivered piece is verified against the seeder's
/// bytes, and the verified count is the download half of the story.
async fn download_all(
    session: &mut StreamSession<
        '_,
        tokio::io::ReadHalf<UtpStream>,
        tokio::io::WriteHalf<UtpStream>,
    >,
    content: &[u8],
    piece_length: u32,
) -> u32 {
    let mut verified = 0_u32;
    while !session.is_complete() {
        let step = session
            .step(|_, _, _| None)
            .await
            .expect("the step pumps the routed frame over uTP");
        if let magnetite_core::session_stream::StepEvent::Routed {
            event: magnetite_core::session::SessionEvent::PieceVerified { index, bytes },
            ..
        } = step
        {
            verified += 1;
            assert_eq!(
                bytes,
                &content[index as usize * piece_length as usize
                    ..(index as usize + 1) * piece_length as usize]
            );
            println!("verify : piece {index} verified ({} bytes)", bytes.len());
        }
    }
    verified
}

async fn demo() -> Result<(), magnetite_core::Error> {
    // 1. A tiny torrent in memory; parse it and borrow its digests.
    let (piece_count, piece_length) = (2_u32, 20_000_u32);
    let total = u64::from(piece_count) * u64::from(piece_length);
    let content = payload(total);
    let raw = metainfo_bytes(&content);
    let meta = MetaInfo::parse(&raw).expect("the generated metainfo is valid");
    println!(
        "torrent: {} · {} bytes · {} × {} bytes",
        meta.info_hash,
        meta.total_length(),
        meta.piece_count(),
        piece_length,
    );

    // 2. The magnet URI a swarm would hand around, round-tripped.
    let uri = format!(
        "magnet:?xt=urn:btih:{}&dn=magnetite-utp-demo.bin",
        meta.info_hash
    );
    let magnet = magnet_lib::parse(&uri).expect("the generated magnet URI is valid");
    println!("magnet : {magnet}");

    let hashes = match &meta.info {
        magnetite_core::metainfo::TorrentInfo::Single { pieces, .. }
        | magnetite_core::metainfo::TorrentInfo::Multi { pieces, .. } => pieces.clone(),
    };

    // 3. The uTP pair: the seeder binds and accepts; the leech dials and
    //    completes the BEP 29 handshake over real loopback UDP datagrams.
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let peer: std::net::SocketAddr =
        format!("127.0.0.1:{port}")
            .parse()
            .map_err(|error: std::net::AddrParseError| {
                magnetite_core::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    error.to_string(),
                ))
            })?;
    let seeder_socket = tokio::spawn(async move {
        let socket = UtpSocket::accept_from(listener).await?;
        Ok::<_, magnetite_core::Error>(UtpStream::new(socket))
    });
    let leech_socket = UtpSocket::connect(
        "127.0.0.1:0"
            .parse()
            .map_err(|error: std::net::AddrParseError| {
                magnetite_core::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    error.to_string(),
                ))
            })?,
        peer,
        0x5045,
    )
    .await?;
    let seeder_stream = seeder_socket.await.expect("the seeder task joins")?;
    println!(
        "utp    : connected {} <-> {}",
        leech_socket.peer_addr(),
        peer
    );

    let leech_stream = UtpStream::new(leech_socket);
    println!(
        "shell  : local {} · peer {}",
        leech_stream.local_addr()?,
        leech_stream.peer_addr(),
    );

    // 4. The seeder half drives the raw wire; the leech handshakes and
    //    downloads through the stream session — over uTP, not TCP.
    let info_hash = meta.info_hash;
    let config = StreamConfig::new(&hashes, piece_count, piece_length, total)
        .with_strategy(PieceStrategy::Sequential);
    tokio::spawn(serve_peer(
        seeder_stream,
        info_hash,
        content.clone(),
        piece_count,
        piece_length,
        // The leech's pump plans in BLOCK_LEN steps: two blocks tile each
        // 20_000-byte piece here.
        piece_count * piece_length.div_ceil(BLOCK_LEN),
    ));

    let (leech_read, leech_write) = tokio::io::split(leech_stream);
    let mut session = StreamSession::handshake(
        leech_read,
        leech_write,
        info_hash,
        *b"-qB4550-magnetite-x!",
        &config,
    )
    .await
    .expect("the session handshakes over the uTP transport");
    println!("session: handshake complete over the uTP transport");

    let verified = download_all(&mut session, &content, piece_length).await;
    println!("done   : {verified} pieces verified through the uTP transport");

    // 5. The leech becomes a seeder: serve one block out of the bytes it
    //    just verified — the upload policy seam rides the same shells.
    let served = session
        .serve(0, 0, BLOCK_LEN, |_, _, _| {
            Some(content[..BLOCK_LEN as usize].to_vec())
        })
        .await
        .expect("the upload policy serves the verified block");
    println!("serve  : block served = {served} (the leech answers requests now)");

    // Dropping the session drops its halves, which flushes the write
    // backlog and sends the uTP FIN — the seeder half reads a clean EOF.
    drop(session);
    println!("close  : both halves FIN; the driver retires every resend");
    Ok(())
}
