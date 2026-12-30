//! Benchmark: DualSwitch Rust port.
//! Mirrors python/benchmark.py: measures handshake, PBKDF2 key
//! derivation, packet build, fast verify, and full AES-GCM verify
//! throughput/latency, using the same operations and iteration counts
//! for an apples-to-apples comparison.
//!
//! Run with: cargo run --release --bin benchmark

use doublepulse::engine::Record;
use doublepulse::{derive_encryption_key, perform_handshake, Engine, FastVerifier, HandshakeError};
use std::time::Instant;

fn bench<F: FnMut()>(name: &str, iterations: u32, warmup: u32, mut f: F) {
    for _ in 0..warmup {
        f();
    }
    let t0 = Instant::now();
    for _ in 0..iterations {
        f();
    }
    let total = t0.elapsed();
    let ops_per_sec = iterations as f64 / total.as_secs_f64();
    let avg_us = total.as_secs_f64() / iterations as f64 * 1e6;
    println!(
        "{:<32} {:>15} ops/s   {:>8.2} us/op   ({} iters, {:.3}s)",
        name,
        format_ops(ops_per_sec),
        avg_us,
        iterations,
        total.as_secs_f64()
    );
}

fn format_ops(v: f64) -> String {
    let s = format!("{:.0}", v);
    let n = s.len();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (n - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn main() -> Result<(), HandshakeError> {
    println!("=== DualSwitch Rust benchmark ===\n");

    // 1. Handshake (X25519 keygen x2 + ECDH x2 + HKDF x2)
    bench("Handshake (full, both sides)", 2000, 100, || {
        perform_handshake().expect("local benchmark handshake failed");
    });

    // 2. PBKDF2 key derivation (480,000 iterations)
    let salt = [0u8; 16];
    bench("PBKDF2 key derivation (480k iter)", 20, 2, || {
        derive_encryption_key("CorrectHorseBatteryStaple", &salt).unwrap();
    });

    // Set up a session for build/verify benchmarks
    let (client_keys, _server_keys) = perform_handshake()?;
    let password = "CorrectHorseBatteryStaple";
    let record = Record { user_id: "adel".to_string(), receiver_id: "server".to_string() };

    // 3. Packet build (AES-256-GCM encrypt + HMAC-A + HMAC-B + pack)
    let mut build_engine = Engine::new();
    bench("Build packet (encrypt+2xHMAC)", 20000, 100, || {
        let challenge = build_engine.challenge(&record);
        build_engine
            .build(&record, password, &challenge, &client_keys.enc_key, &client_keys.hmac_key_a, &client_keys.hmac_key_b)
            .unwrap();
    });

    // Pre-generate packets for verify benchmarks (avoid replay-rejection skew)
    const N: usize = 20000;
    let mut gen_engine = Engine::new();
    let mut packets = Vec::with_capacity(N);
    for _ in 0..N {
        let challenge = gen_engine.challenge(&record);
        let (bundle, raw) = gen_engine
            .build(&record, password, &challenge, &client_keys.enc_key, &client_keys.hmac_key_a, &client_keys.hmac_key_b)
            .unwrap();
        packets.push((challenge, bundle, raw));
    }

    // 4. Fast verify (HMAC-only path, no decryption)
    let fast_verifier = FastVerifier::new(&client_keys.hmac_key_a, &client_keys.hmac_key_b);
    let mut idx = 0usize;
    bench("Fast verify (HMAC only)", N as u32, 0, || {
        let (_, _, raw) = &packets[idx % N];
        idx += 1;
        fast_verifier.verify_packet(raw);
    });

    // 5. Full verify (AES-GCM decrypt + replay tracking)
    let full_engine = Engine::new();
    let mut idx2 = 0usize;
    bench("Full verify (AES-GCM decrypt)", N as u32, 0, || {
        let (challenge, bundle, _) = &packets[idx2 % N];
        idx2 += 1;
        full_engine.verify(challenge, bundle, &client_keys.enc_key);
    });

    println!("\nNote: PBKDF2 (480k iterations) is intentionally slow -- it's a");
    println!("security parameter (password stretching), not a perf bug.");
    Ok(())
}

