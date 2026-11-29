//! A consumer demo of the uTP socket edge: two `UtpSocket`s complete a
//! real BEP 29 handshake over loopback UDP datagrams, transfer a payload
//! that paces through the congestion window, and close with an acked
//! `ST_FIN` — the transport the peer wire session rides. Run it with:
//!
//! ```console
//! $ cargo run -p magnetite-core --features utp-socket --example utp_socket_pair
//! ```

use std::time::Instant;

use magnetite_core::utp_socket::UtpSocket;

const PAYLOAD_BYTES: usize = 256 * 1024;

fn main() -> Result<(), magnetite_core::Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(demo())
}

async fn demo() -> Result<(), magnetite_core::Error> {
    // The listener binds first; the initiator connects to the port the OS
    // picked. `send_id` is the caller's connection id (the wire's SYN
    // carries it); the listener answers on the next id up.
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let peer: std::net::SocketAddr = format!("127.0.0.1:{port}")
        .parse()
        .expect("loopback literal");
    let accept_task = tokio::spawn(async move { UtpSocket::accept_from(listener).await });
    let mut initiator = UtpSocket::connect(
        "127.0.0.1:0".parse().expect("loopback literal"),
        peer,
        0xBEEF,
    )
    .await?;
    let mut listener = accept_task.await.expect("the accept task")?;
    println!(
        "handshake: initiator {:?}, listener {:?} — one SYN, one state, one confirmation",
        initiator.state(),
        listener.state(),
    );

    // A quarter-mebibyte tiles into ~180 ST_DATA datagrams; the usable
    // window paces them, the listener's recv loop acks each one.
    let payload: Vec<u8> = (0..PAYLOAD_BYTES)
        .map(|byte| u8::try_from(byte % 251).unwrap_or(0))
        .collect();
    let mut received = Vec::with_capacity(PAYLOAD_BYTES);
    let reader = tokio::spawn(async move {
        while received.len() < PAYLOAD_BYTES {
            let chunk = listener.recv().await.expect("in-order data");
            received.extend_from_slice(&chunk);
        }
        (received, listener)
    });
    let started = Instant::now();
    let written = initiator.send_all(&payload).await?;
    let (received, mut listener) = reader.await.expect("the reader task");
    let elapsed = started.elapsed();
    let transferred = f64::from(u32::try_from(PAYLOAD_BYTES).unwrap_or(u32::MAX));
    println!(
        "transfer:  {} bytes out, {} bytes in, in-order match {} — {:?} ({:.1} MiB/s)",
        written,
        received.len(),
        received == payload,
        elapsed,
        transferred / elapsed.as_secs_f64() / (1024.0 * 1024.0),
    );

    // FIN: the initiator closes its side and pumps until the FIN is
    // acked; the listener drains and reads the clean EOF.
    initiator.close().await?;
    let eof = listener.recv().await?;
    println!(
        "teardown:  fin acked, listener EOF {} bytes, states {:?} / {:?}",
        eof.len(),
        initiator.state(),
        listener.state(),
    );
    Ok(())
}
