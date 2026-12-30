//! Multithreaded throughput benchmark: DualSwitch Rust port.
//!
//! NOTE ON PROVENANCE: earlier passes could not compile or run this
//! file (no Rust toolchain, no network access to install one via
//! rustup). That blocker is resolved: Ubuntu's packaged rustc/cargo
//! (apt install rustc cargo) build and run it directly, no rustup
//! needed. The Cargo.lock dependency chain that separately blocked
//! `cargo build` (a transitive base64ct/zeroize_derive requiring
//! edition2024, newer than packaged Cargo 1.75) was fixed by dropping
//! the unused pbkdf2 "simple" feature in Cargo.toml and pinning
//! zeroize/zeroize_derive to editions Cargo 1.75 supports -- see
//! Cargo.toml's pbkdf2 dependency comment.
//!
//! Mirrors python/benchmark_concurrent.py and c/bench_concurrent.c:
//! sweeps thread count for (a) one FastVerifier per thread (pure
//! compute, no shared state) and (b) one FastVerifier shared via
//! Arc<FastVerifier> across all threads (exercises the nonce-set mutex
//! under real contention). Like Go and C, and unlike CPython, there's
//! no GIL here -- on genuinely multi-core hardware, (a) should show
//! real scaling with thread count, bounded by core count.

use doublepulse::engine::Record;
use doublepulse::{perform_handshake, Engine, FastVerifier, HandshakeError};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

const N: usize = 20_000;

/// Each thread gets its OWN FastVerifier (own nonce set), verifying a
/// disjoint slice of packets -- measures pure HMAC compute throughput
/// under thread contention, deliberately not exercising the shared
/// nonce-set mutex (see run_shared for that).
fn run_per_thread(n_threads: usize, packets: &[Vec<u8>], hmac_key_a: &[u8], hmac_key_b: &[u8]) -> f64 {
    let chunk = packets.len() / n_threads;
    let t0 = Instant::now();
    thread::scope(|scope| {
        for i in 0..n_threads {
            let slice = &packets[i * chunk..(i + 1) * chunk];
            scope.spawn(move || {
                let fv = FastVerifier::new(hmac_key_a, hmac_key_b);
                for pkt in slice {
                    fv.verify_packet(pkt);
                }
            });
        }
    });
    t0.elapsed().as_secs_f64()
}

/// Every thread shares ONE FastVerifier via Arc -- exercises the
/// nonce-set mutex under real thread contention. Builds a fresh
/// verifier per call (not reused across the whole sweep) so every
/// sweep step gets a clean nonce set -- reusing one across the whole
/// sweep would make every packet after the first sweep step register
/// as an (already inserted) replay for that verifier.
fn run_shared(n_threads: usize, packets: &[Vec<u8>], hmac_key_a: &[u8], hmac_key_b: &[u8]) -> f64 {
    let fv = Arc::new(FastVerifier::new(hmac_key_a, hmac_key_b));
    let chunk = packets.len() / n_threads;
    let t0 = Instant::now();
    thread::scope(|scope| {
        for i in 0..n_threads {
            let slice = &packets[i * chunk..(i + 1) * chunk];
            let fv = Arc::clone(&fv);
            scope.spawn(move || {
                for pkt in slice {
                    fv.verify_packet(pkt);
                }
            });
        }
    });
    t0.elapsed().as_secs_f64()
}

fn main() -> Result<(), HandshakeError> {
    println!("=== DualSwitch Rust concurrent throughput benchmark ===");
    println!(
        "std::thread::available_parallelism() = {:?}",
        thread::available_parallelism()
    );

    let (client_keys, _server_keys) = perform_handshake()?;
    let password = "CorrectHorseBatteryStaple";
    let record = Record { user_id: "adel".to_string(), receiver_id: "server".to_string() };

    let mut gen_engine = Engine::new();
    let mut packets: Vec<Vec<u8>> = Vec::with_capacity(N);
    for _ in 0..N {
        let challenge = gen_engine.challenge(&record);
        let (_bundle, raw) = gen_engine
            .build(&record, password, &challenge, &client_keys.enc_key, &client_keys.hmac_key_a, &client_keys.hmac_key_b)
            .unwrap();
        packets.push(raw);
    }

    let thread_counts = [1usize, 2, 4, 8, 16];

    println!("-- one FastVerifier per thread (pure compute) --");
    let mut baseline = 0.0;
    for (i, &n) in thread_counts.iter().enumerate() {
        let elapsed = run_per_thread(n, &packets, &client_keys.hmac_key_a, &client_keys.hmac_key_b);
        let ops = N as f64 / elapsed;
        if i == 0 {
            baseline = ops;
        }
        println!(
            "  threads={:3}  {:12.0} ops/s   {:8.1} ms   speedup vs 1 thread: {:.2}x",
            n,
            ops,
            elapsed * 1000.0,
            ops / baseline
        );
    }

    println!("\n-- ONE shared FastVerifier per step (Arc, contends on nonce-set mutex) --");
    baseline = 0.0;
    for (i, &n) in thread_counts.iter().enumerate() {
        let elapsed = run_shared(n, &packets, &client_keys.hmac_key_a, &client_keys.hmac_key_b);
        let ops = N as f64 / elapsed;
        if i == 0 {
            baseline = ops;
        }
        println!(
            "  threads={:3}  {:12.0} ops/s   {:8.1} ms   speedup vs 1 thread: {:.2}x",
            n,
            ops,
            elapsed * 1000.0,
            ops / baseline
        );
    }
    Ok(())
}
