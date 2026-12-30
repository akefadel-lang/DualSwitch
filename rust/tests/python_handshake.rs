//! Local cross-language exchange. Only public keys and the wire packet cross the pipe.
use doublepulse::{
    Block240ReceiveStatus, Block240Receiver, Block240SessionConfig, HandshakeInitiator,
    BLOCK240_PAYLOAD_LEN, PACKET_LEN,
};
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
#[ignore = "requires Python with cryptography; set PYTHON to select the interpreter"]
fn python_sender_rust_receiver() -> Result<(), Box<dyn std::error::Error>> {
    let rust = HandshakeInitiator::new();
    let python = std::env::var_os("PYTHON").unwrap_or_else(|| "python3".into());
    let mut child = Command::new(python)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../python"))
        .args(["-B", "-c", include_str!("python_sender.py")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(&rust.public_bytes())?;
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), 32 + PACKET_LEN);
    let (public, packet) = output.stdout.split_at(32);
    let keys = rust.complete(public.try_into()?)?;
    let receiver = Block240Receiver::new(Block240SessionConfig {
        sender_id: 1,
        receiver_id: 2,
        session_id: 3,
        aad_flags: 4,
        nonce_prefix: *b"test",
        encryption_key: keys.enc_key,
        hmac_key_a: keys.hmac_key_a,
        hmac_key_b: keys.hmac_key_b,
    });
    let received = receiver.receive(packet);
    assert_eq!(received.status, Block240ReceiveStatus::Accepted);
    assert_eq!(received.payload, Some(vec![0x5a; BLOCK240_PAYLOAD_LEN]));
    let replay = receiver.receive(packet);
    assert_eq!(replay.status, Block240ReceiveStatus::Replay);
    assert!(replay.payload.is_none());
    Ok(())
}
