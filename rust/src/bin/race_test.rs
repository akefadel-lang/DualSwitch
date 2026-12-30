//! Concurrency correctness test: DualSwitch Rust port.
//!
//! NOTE ON PROVENANCE: earlier passes could not compile or run this
//! file (no Rust toolchain, no network access to install one). That
//! blocker is resolved -- see bench_concurrent.rs's top comment for
//! details (same fix applies here, same Cargo.toml/Cargo.lock change).
//!
//! N_THREADS threads race to verify the SAME valid packet/bundle
//! concurrently, repeated N_ROUNDS times. Every thread may pass the
//! stateless prefilter, but exactly one atomic final nonce commit must win. Uses std::sync::Barrier to
//! line every thread up before releasing them together, maximizing the
//! chance of hitting the race window if one exists.

use doublepulse::engine::Record;
use doublepulse::fast_verify::VerifyOutcome;
use doublepulse::{perform_handshake, Engine, FastVerifier, HandshakeError};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

const N_THREADS: usize = 64;
const N_ROUNDS: usize = 200;

fn race_fast_verify() -> Result<usize, HandshakeError> {
    let (client_keys, server_keys) = perform_handshake()?;
    let mut gen_engine = Engine::new();
    let record = Record { user_id: "adel".to_string(), receiver_id: "server".to_string() };

    let mut failures = 0;
    for round in 0..N_ROUNDS {
        let challenge = gen_engine.challenge(&record);
        let (_bundle, raw) = gen_engine
            .build(&record, "race-test-payload", &challenge, &client_keys.enc_key, &client_keys.hmac_key_a, &client_keys.hmac_key_b)
            .unwrap();

        let fv = Arc::new(FastVerifier::new(&server_keys.hmac_key_a, &server_keys.hmac_key_b));
        let barrier = Arc::new(Barrier::new(N_THREADS));
        let accepted_count = Arc::new(Mutex::new(0usize));
        let raw = Arc::new(raw);

        thread::scope(|scope| {
            for _ in 0..N_THREADS {
                let fv = Arc::clone(&fv);
                let barrier = Arc::clone(&barrier);
                let accepted_count = Arc::clone(&accepted_count);
                let raw = Arc::clone(&raw);
                scope.spawn(move || {
                    barrier.wait();
                    let (outcome, nonce) = fv.verify_packet(&raw);
                    if outcome == VerifyOutcome::PrefilterValid {
                        if let Some(nonce) = nonce {
                            if !fv.commit_nonce(nonce) {
                                *accepted_count.lock().unwrap() += 1;
                            }
                        }
                    }
                });
            }
        });

        let count = *accepted_count.lock().unwrap();
        if count != 1 {
            println!("  [FAST] round {round}: {count} threads won the final nonce commit (expected exactly 1)");
            failures += 1;
        }
    }
    Ok(failures)
}

fn race_full_verify() -> Result<usize, HandshakeError> {
    let (client_keys, server_keys) = perform_handshake()?;
    let mut gen_engine = Engine::new();
    let record = Record { user_id: "adel".to_string(), receiver_id: "server".to_string() };

    let rounds = N_ROUNDS / 4; // AES-GCM path is slower; fewer rounds
    let mut failures = 0;
    for round in 0..rounds {
        let challenge = gen_engine.challenge(&record);
        let (bundle, _raw) = gen_engine
            .build(&record, "race-test-payload", &challenge, &client_keys.enc_key, &client_keys.hmac_key_a, &client_keys.hmac_key_b)
            .unwrap();

        let server_engine = Arc::new(Engine::new());
        let barrier = Arc::new(Barrier::new(N_THREADS));
        let accepted_count = Arc::new(Mutex::new(0usize));
        let challenge = Arc::new(challenge);
        let bundle = Arc::new(bundle);
        let enc_key = server_keys.enc_key;

        thread::scope(|scope| {
            for _ in 0..N_THREADS {
                let server_engine = Arc::clone(&server_engine);
                let barrier = Arc::clone(&barrier);
                let accepted_count = Arc::clone(&accepted_count);
                let challenge = Arc::clone(&challenge);
                let bundle = Arc::clone(&bundle);
                scope.spawn(move || {
                    barrier.wait();
                    let result = server_engine.verify(&challenge, &bundle, &enc_key);
                    if result.accepted {
                        *accepted_count.lock().unwrap() += 1;
                    }
                });
            }
        });

        let count = *accepted_count.lock().unwrap();
        if count != 1 {
            println!("  [FULL] round {round}: {count} threads got accepted=true (expected exactly 1)");
            failures += 1;
        }
    }
    Ok(failures)
}

fn main() -> Result<(), HandshakeError> {
    println!("=== Race test (Rust): {N_THREADS} threads x {N_ROUNDS} rounds, same packet each round ===\n");

    println!("Prefilter + atomic final nonce commit:");
    let fast_failures = race_fast_verify()?;
    println!("  {}/{N_ROUNDS} rounds correct\n", N_ROUNDS - fast_failures);

    println!("Full engine (AES-GCM) verify:");
    let full_rounds = N_ROUNDS / 4;
    let full_failures = race_full_verify()?;
    println!("  {}/{full_rounds} rounds correct\n", full_rounds - full_failures);

    let total_failures = fast_failures + full_failures;
    if total_failures == 0 {
        println!("PASS: exactly one final replay commit won under concurrent pressure.");
        Ok(())
    } else {
        println!("FAIL: {total_failures} round(s) allowed more than one accept for the same nonce.");
        std::process::exit(1);
    }
}
