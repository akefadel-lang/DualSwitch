
//! End-to-end demo: handshake -> build packet -> fast verify -> AES-GCM verify.
//! Run with: cargo run --bin demo

use doublepulse::{packet, Engine, HandshakeError};

fn main() -> Result<(), HandshakeError> {
    println!("=== DualSwitch Rust demo ===");

    let mut client = Engine::new();
    let mut server = Engine::new();

    let client_pub = client.handshake_start();
    let server_pub = server.handshake_start();

    let client_keys = client.handshake_finish(&server_pub)?;
    let server_keys = server.handshake_finish(&client_pub)?;

    assert!(client_keys.enc_key == server_keys.enc_key);
    assert!(client_keys.hmac_key_a == server_keys.hmac_key_a);
    assert!(client_keys.hmac_key_b == server_keys.hmac_key_b);
    println!("Handshake OK, derived keys match.");

    let record = client.enroll("adel", "CorrectHorseBatteryStaple", "server", &[0u8; 16]);
    let challenge = client.challenge(&record);

    let (bundle, pkt) = client
        .build(&record, "CorrectHorseBatteryStaple", &challenge, &client_keys.enc_key, &client_keys.hmac_key_a, &client_keys.hmac_key_b)
        .expect("build should succeed");

    println!("Built packet: {} bytes", pkt.len());
    assert_eq!(pkt.len(), packet::PACKET_LEN);

    // Fast-path verify on the server side.
    let outcome = server
        .fast_verifier
        .as_mut()
        .expect("fast_verifier set after handshake")
        .verify_packet(&pkt);
    println!("Fast verify: {:?}", outcome);

    let result = server.verify(&challenge, &bundle, &server_keys.enc_key);
    println!("AES-GCM verify: {} ({})", result.accepted, result.reason);

    let replay = server.verify(&challenge, &bundle, &server_keys.enc_key);
    println!("Replay check: {} ({})", replay.accepted, replay.reason);
    Ok(())
}

