//! Full receive / full transaction throughput, sweeping thread count
//! under two architectures.
//!
//! This benchmark did not exist in the original standalone package -- the
//! "full receive"/"full transaction" rows in the multicore report came
//! from an external driver not included in this tree. This reconstructs
//! the same two measurements so the fixed scaling behavior can be
//! re-measured on the target machine.
//!
//!   SHARED  -- every thread calls receive() on the SAME
//!              Arc<Block240Receiver>, i.e. one session, one replay-state
//!              mutex every accepted packet must cross. Kept here
//!              deliberately, not as the recommended pattern, to show the
//!              contrast against SHARDED on the same run.
//!   SHARDED -- each thread owns its own Block240Receiver (own replay
//!              state, own cached AES-GCM cipher). This is the topology
//!              OVERFLOW_LANE.md already documents: one lane/session
//!              shard per worker, replay state kept local to that shard.

use doublepulse::{Block240ReceiveStatus, Block240Receiver, Block240Sender, Block240SessionConfig};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

fn make_config(shard: u64) -> Block240SessionConfig {
    let mut encryption_key = [0u8; 32];
    let mut hmac_key_a = [0u8; 32];
    let mut hmac_key_b = [0u8; 32];
    for i in 0..32u64 {
        encryption_key[i as usize] = (i + shard * 7) as u8;
        hmac_key_a[i as usize] = (0x20 + i + shard * 11) as u8;
        hmac_key_b[i as usize] = (0x40 + i + shard * 13) as u8;
    }
    Block240SessionConfig {
        sender_id: 0x0102030405060708 + shard,
        receiver_id: 0x1112131415161718,
        session_id: 0x2122232425262728 + shard,
        aad_flags: 0x3344,
        nonce_prefix: [(0xa1u64 + shard) as u8, 0xb2, 0xc3, 0xd4],
        encryption_key,
        hmac_key_a,
        hmac_key_b,
    }
}

fn make_payload(salt: u64) -> Vec<u8> {
    (0..240u64).map(|i| ((i * 17 + 3 + salt) & 0xff) as u8).collect()
}

fn full_receive_shared(n_threads: usize, total_ops: u64) {
    let cfg = make_config(0);
    let sender = Block240Sender::new(cfg.clone());
    let receiver = Arc::new(Block240Receiver::new(cfg));
    let per_thread = total_ops / n_threads as u64;

    // SHARED mode needs globally distinct sequences across every thread
    // (one session, one replay space): build each thread's slice from
    // its own disjoint sequence range up front, before the timed region.
    let mut per_thread_packets: Vec<Vec<Vec<u8>>> = Vec::with_capacity(n_threads);
    for t in 0..n_threads {
        let mut pkts = Vec::with_capacity(per_thread as usize);
        for i in 0..per_thread {
            let seq = (t as u64) * per_thread + i + 1;
            pkts.push(sender.build(seq, 1000 + seq, &make_payload(seq)).unwrap());
        }
        per_thread_packets.push(pkts);
    }

    let start = Instant::now();
    let handles: Vec<_> = per_thread_packets
        .into_iter()
        .map(|pkts| {
            let receiver = Arc::clone(&receiver);
            thread::spawn(move || {
                for pkt in &pkts {
                    let r = receiver.receive(pkt);
                    assert_eq!(r.status, Block240ReceiveStatus::Accepted, "{}", r.reason);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let ops = (per_thread * n_threads as u64) as f64;
    println!(
        "  [shared ] threads={:<3} {:>14.0} ops/s   {:>9.2} us/op",
        n_threads,
        ops / elapsed,
        elapsed * 1e6 / ops
    );
}

fn full_receive_sharded(n_threads: usize, total_ops: u64) {
    let per_thread = total_ops / n_threads as u64;
    let mut work: Vec<(Block240Receiver, Vec<Vec<u8>>)> = Vec::with_capacity(n_threads);
    for t in 0..n_threads {
        let cfg = make_config(t as u64);
        let sender = Block240Sender::new(cfg.clone());
        let receiver = Block240Receiver::new(cfg);
        let mut pkts = Vec::with_capacity(per_thread as usize);
        for i in 0..per_thread {
            let seq = i + 1;
            pkts.push(sender.build(seq, 1000 + seq, &make_payload((t as u64) * 1_000_003 + seq)).unwrap());
        }
        work.push((receiver, pkts));
    }

    let start = Instant::now();
    let handles: Vec<_> = work
        .into_iter()
        .map(|(receiver, pkts)| {
            thread::spawn(move || {
                for pkt in &pkts {
                    let r = receiver.receive(pkt);
                    assert_eq!(r.status, Block240ReceiveStatus::Accepted, "{}", r.reason);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let ops = (per_thread * n_threads as u64) as f64;
    println!(
        "  [sharded] threads={:<3} {:>14.0} ops/s   {:>9.2} us/op",
        n_threads,
        ops / elapsed,
        elapsed * 1e6 / ops
    );
}

fn full_transaction_shared(n_threads: usize, total_ops: u64) {
    let cfg = make_config(0);
    let sender = Arc::new(Block240Sender::new(cfg.clone()));
    let receiver = Arc::new(Block240Receiver::new(cfg));
    let per_thread = total_ops / n_threads as u64;

    let start = Instant::now();
    let handles: Vec<_> = (0..n_threads)
        .map(|t| {
            let sender = Arc::clone(&sender);
            let receiver = Arc::clone(&receiver);
            let base = (t as u64) * per_thread;
            thread::spawn(move || {
                for i in 0..per_thread {
                    let seq = base + i + 1;
                    let pkt = sender.build(seq, 1000 + seq, &make_payload(seq)).unwrap();
                    let r = receiver.receive(&pkt);
                    assert_eq!(r.status, Block240ReceiveStatus::Accepted, "{}", r.reason);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let ops = (per_thread * n_threads as u64) as f64;
    println!(
        "  [shared ] threads={:<3} {:>14.0} ops/s   {:>9.2} us/op",
        n_threads,
        ops / elapsed,
        elapsed * 1e6 / ops
    );
}

fn full_transaction_sharded(n_threads: usize, total_ops: u64) {
    let per_thread = total_ops / n_threads as u64;
    let mut work: Vec<(Block240Sender, Block240Receiver)> = Vec::with_capacity(n_threads);
    for t in 0..n_threads {
        let cfg = make_config(t as u64);
        work.push((Block240Sender::new(cfg.clone()), Block240Receiver::new(cfg)));
    }

    let start = Instant::now();
    let handles: Vec<_> = work
        .into_iter()
        .map(|(sender, receiver)| {
            thread::spawn(move || {
                for i in 0..per_thread {
                    let seq = i + 1;
                    let pkt = sender.build(seq, 1000 + seq, &make_payload(seq)).unwrap();
                    let r = receiver.receive(&pkt);
                    assert_eq!(r.status, Block240ReceiveStatus::Accepted, "{}", r.reason);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let ops = (per_thread * n_threads as u64) as f64;
    println!(
        "  [sharded] threads={:<3} {:>14.0} ops/s   {:>9.2} us/op",
        n_threads,
        ops / elapsed,
        elapsed * 1e6 / ops
    );
}

fn main() {
    let thread_counts = [1usize, 2, 4, 8, 16, 32, 56];
    const RECEIVE_TOTAL: u64 = 200_000;
    const TRANSACTION_TOTAL: u64 = 100_000;

    println!("=== DualSwitch Rust full receive / full transaction (Block240) ===\n");

    println!("-- full receive (prefilter + AES-GCM decrypt + replay commit) --");
    for &n in &thread_counts {
        full_receive_shared(n, RECEIVE_TOTAL);
    }
    println!();
    for &n in &thread_counts {
        full_receive_sharded(n, RECEIVE_TOTAL);
    }

    println!("\n-- full transaction (build + full receive) --");
    for &n in &thread_counts {
        full_transaction_shared(n, TRANSACTION_TOTAL);
    }
    println!();
    for &n in &thread_counts {
        full_transaction_sharded(n, TRANSACTION_TOTAL);
    }

    println!("\nshared   = one session/replay-state mutex fanned out across N threads (worst case)");
    println!("sharded  = N independent sessions, one per thread (recommended topology)");
}
