//! DualSwitch v6 standalone Block240 interop tool.
//! Usage: cargo run --release --bin interop -- build|verify <file>

use doublepulse::block240::{
    build_block240_packet, Block240ReceiveStatus, Block240Receiver, Block240SessionConfig,
    BLOCK240_PAYLOAD_LEN,
};
use doublepulse::{HandshakeInitiator, PACKET_LEN};
use std::env;
use std::io::{self, Read, Write};
use std::fs;

const SEQUENCE: u64 = 0x3132333435363738;
const TIMESTAMP: u64 = 0x4142434445464748;

fn config() -> Block240SessionConfig {
    let mut encryption_key = [0u8; 32];
    let mut hmac_key_a = [0u8; 32];
    let mut hmac_key_b = [0u8; 32];
    for i in 0..32 {
        encryption_key[i] = i as u8;
        hmac_key_a[i] = (0x20 + i) as u8;
        hmac_key_b[i] = (0x40 + i) as u8;
    }
    Block240SessionConfig {
        sender_id: 0x0102030405060708,
        receiver_id: 0x1112131415161718,
        session_id: 0x2122232425262728,
        aad_flags: 0x3344,
        nonce_prefix: [0xa1, 0xb2, 0xc3, 0xd4],
        encryption_key,
        hmac_key_a,
        hmac_key_b,
    }
}

fn payload() -> Vec<u8> {
    (0..BLOCK240_PAYLOAD_LEN)
        .map(|i| ((i * 17 + 3) & 0xff) as u8)
        .collect()
}

fn exchange(sender: bool) -> Result<(), Box<dyn std::error::Error>> {
    let h = HandshakeInitiator::new();
    let mut src = io::stdin().lock();
    let mut dst = io::stdout().lock();
    dst.write_all(&h.public_bytes())?;
    dst.flush()?;
    let mut peer = [0; 32];
    src.read_exact(&mut peer)?;
    let keys = h.complete(&peer)?;
    let cfg = Block240SessionConfig {
        encryption_key: keys.enc_key,
        hmac_key_a: keys.hmac_key_a,
        hmac_key_b: keys.hmac_key_b,
        ..config()
    };
    let expected = payload();
    if sender {
        for (i, seq) in [4097, 1, 2, 1 << 63, u64::MAX].into_iter().enumerate() {
            dst.write_all(&build_block240_packet(&cfg, seq, i as u64, &expected)?)?;
        }
        let wrong = Block240SessionConfig {
            receiver_id: cfg.receiver_id ^ 1,
            ..cfg
        };
        dst.write_all(&build_block240_packet(&wrong, 3, 5, &expected)?)?;
    } else {
        let rx = Block240Receiver::new(cfg);
        let mut raw = [0; PACKET_LEN];
        while src.read(&mut raw[..1])? != 0 {
            src.read_exact(&mut raw[1..])?;
            let result = rx.receive(&raw);
            let want = (result.status == Block240ReceiveStatus::Accepted)
                .then_some(expected.as_slice());
            if result.payload.as_deref() != want {
                return Err("unexpected payload".into());
            }
            dst.write_all(&[result.status as u8])?;
        }
    }
    dst.flush()?;
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 2 && matches!(args[1].as_str(), "send" | "receive") {
        if let Err(e) = exchange(args[1] == "send") {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() != 3 {
        eprintln!("usage: interop build|verify <file>");
        std::process::exit(2);
    }
    let mode = &args[1];
    let path = &args[2];
    let cfg = config();
    let expected = payload();

    match mode.as_str() {
        "build" => {
            let raw = build_block240_packet(&cfg, SEQUENCE, TIMESTAMP, &expected)
                .expect("build failed");
            fs::write(path, &raw).expect("write failed");
            println!(
                "[Rust] built byte-identical Block240 packet ({} bytes) -> {}",
                raw.len(), path
            );
        }
        "verify" => {
            let raw = fs::read(path).expect("read failed");
            let result = Block240Receiver::new(cfg).receive(&raw);
            if result.status != Block240ReceiveStatus::Accepted
                || result.payload.as_deref() != Some(expected.as_slice())
            {
                eprintln!("verify failed: {}", result.reason);
                std::process::exit(1);
            }
            println!("[Rust] MATCH: packet and 240-byte payload verified");
        }
        _ => {
            eprintln!("unknown mode: {}", mode);
            std::process::exit(2);
        }
    }
}
