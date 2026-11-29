//! Benchmarks for the uTP stream shell: the `AsyncRead` + `AsyncWrite`
//! adapter over the socket edge, measured as an end-to-end duplex
//! transfer over real loopback UDP datagrams. The row sits next to the
//! `session_stream` and `utp_socket` benches: the gap to the raw socket
//! edge is the shell's per-chunk queueing cost, and the gap to the TCP
//! stream session is the uTP transport itself.
//!
//! Gated behind the `utp-socket` feature: the shell ships with the
//! feature-gated `utp_socket` module, so the default `cargo bench` run
//! (no features) stays runtime-free.

#![cfg(feature = "utp-socket")]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use magnetite_core::utp_socket::{UtpSocket, UtpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One MiB per direction: large enough to tile into ~730 `DEFAULT_MSS`
/// packets, small enough for a fast bench iteration.
const TRANSFER_BYTES: usize = 1024 * 1024;

/// A patterned payload (not zeros, so no memcpy shortcut applies to the
/// queue copies): byte `i` is `(i % 251)`.
fn payload() -> Vec<u8> {
    (0..TRANSFER_BYTES)
        .map(|byte| u8::try_from(byte % 251).unwrap_or(0))
        .collect()
}

/// A connected `UtpStream` pair over loopback UDP: the initiator dials
/// the spawned listener, both ends wrap their socket in the shell.
async fn utp_stream_pair() -> (UtpStream, UtpStream) {
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let port = listener.local_addr().expect("local addr").port();
    let peer: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("loopback");
    let listener_task = tokio::spawn(async move { UtpSocket::accept_from(listener).await });
    let initiator = UtpSocket::connect("127.0.0.1:0".parse().expect("loopback"), peer, 0x0BE9)
        .await
        .expect("the uTP handshake completes");
    let accepted = listener_task.await.expect("listener task").expect("accept");
    (UtpStream::new(initiator), UtpStream::new(accepted))
}

/// Moves `TRANSFER_BYTES` through the shell in both directions: the
/// initiator writes and the accepted side reads, then the roles swap —
/// the full per-chunk cost of `poll_write` queueing, the driver's paced
/// sends, and `poll_read` reassembly.
fn bench_utp_stream(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let payload = payload();

    let mut group = c.benchmark_group("utp_stream");
    group.throughput(Throughput::Bytes(2 * TRANSFER_BYTES as u64));
    group.bench_function("stream/duplex-transfer-1mib", |b| {
        b.iter_batched(
            || payload.clone(),
            |payload| {
                rt.block_on(async {
                    let payload_back = payload.clone();
                    let (initiator, accepted) = utp_stream_pair().await;
                    let (_a_read, mut a_write) = tokio::io::split(initiator);
                    let (mut b_read, mut b_write) = tokio::io::split(accepted);

                    // Initiator -> accepted, read through a 4 KiB buffer so
                    // the reassembly path works chunk by chunk.
                    let writer = tokio::spawn(async move {
                        a_write.write_all(&payload).await.expect("write");
                        a_write.flush().await.expect("flush");
                    });
                    let mut seen = vec![0_u8; TRANSFER_BYTES];
                    let mut buf = [0_u8; 4 * 1024];
                    let mut got = 0_usize;
                    while got < TRANSFER_BYTES {
                        let n = b_read.read(&mut buf).await.expect("read");
                        assert!(n > 0, "no premature EOF mid-transfer");
                        seen[got..got + n].copy_from_slice(&buf[..n]);
                        got += n;
                    }
                    black_box(&seen);
                    writer.await.expect("writer task");

                    // Accepted -> initiator: the reverse direction through
                    // the same shells.
                    let responder = tokio::spawn(async move {
                        b_write.write_all(&payload_back).await.expect("write");
                        b_write.flush().await.expect("flush");
                    });
                    let mut seen_back = vec![0_u8; TRANSFER_BYTES];
                    b_read.read_exact(&mut seen_back).await.expect("read back");
                    black_box(&seen_back);
                    responder.await.expect("responder task");
                });
            },
            BatchSize::LargeInput,
        );
    });
    group.finish();
}

criterion_group!(benches, bench_utp_stream);
criterion_main!(benches);
