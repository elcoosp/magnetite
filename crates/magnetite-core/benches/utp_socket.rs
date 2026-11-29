//! Benchmarks for the uTP socket edge's bookkeeping: the resend queue the
//! edge keeps for the runtime-free [`Connection`] — the loss-recovery
//! half the edge drives per datagram (record on transmit, retire on ack,
//! due on the RTO) — measured runtime-free, the way every other bench in
//! this crate stays.
//!
//! Gated behind the `utp-socket` feature: the bookkeeping ships with the
//! feature-gated `utp_socket` module, so the default `cargo bench` run
//! (no features) stays runtime-free.

#![cfg(feature = "utp-socket")]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use magnetite_core::utp::DEFAULT_MSS;
use magnetite_core::utp_socket::ResendQueue;

/// A window-sized flight of datagrams (`RECEIVE_WINDOW` bytes of
/// `DEFAULT_MSS` packets, the most the connection ever has outstanding):
/// the steady-state per-datagram cost of the edge's loss bookkeeping.
const FLIGHT: usize = 256;

/// Records a full window of datagrams, retires them through the peer's
/// cumulative ack pointer, and repeats — the per-datagram transmit/ack
/// cycle the socket edge runs for every packet.
fn bench_resend_queue(c: &mut Criterion) {
    let mut group = c.benchmark_group("utp_socket");
    let bytes = (FLIGHT * DEFAULT_MSS) as u64;
    group.throughput(Throughput::Bytes(bytes));
    group.bench_function("resend/record+retire-window-flight", |b| {
        b.iter_batched(
            ResendQueue::default,
            |resends| {
                let mut resends = resends;
                for seq_nr in 0..FLIGHT {
                    black_box(resends.record(
                        u16::try_from(seq_nr).unwrap_or(u16::MAX),
                        &[0_u8; DEFAULT_MSS],
                        0,
                    ));
                }
                black_box(resends.len());
                // The peer acks everything: one cumulative pointer cut.
                resends.retire_through(u16::try_from(FLIGHT - 1).unwrap_or(u16::MAX));
                black_box(resends.is_empty());
            },
            BatchSize::SmallInput,
        );
    });

    // The loss path: every entry ages past its backoff and the tick pass
    // drains the whole flight for retransmission.
    group.bench_function("resend/due-full-flight-timeout", |b| {
        b.iter_batched(
            ResendQueue::default,
            |resends| {
                let mut resends = resends;
                for seq_nr in 0..FLIGHT {
                    black_box(resends.record(
                        u16::try_from(seq_nr).unwrap_or(u16::MAX),
                        &[0_u8; DEFAULT_MSS],
                        0,
                    ));
                }
                let due = resends.due(magnetite_core::utp::DEFAULT_RTO_US);
                black_box(due.len());
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

criterion_group!(benches, bench_resend_queue);
criterion_main!(benches);
