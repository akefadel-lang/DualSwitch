package doublepulse

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

const block240ExpectedSHA256 = "d412a1602eca932c15148c4ea94561bbda91516f4c124a9f5da2094f5c68dca0"
const block240Sequence uint64 = 0x3132333435363738
const block240Timestamp uint64 = 0x4142434445464748

func block240TestConfig() Block240SessionConfig {
	var cfg Block240SessionConfig
	cfg.SenderID = 0x0102030405060708
	cfg.ReceiverID = 0x1112131415161718
	cfg.SessionID = 0x2122232425262728
	cfg.AADFlags = 0x3344
	cfg.NoncePrefix = [4]byte{0xa1, 0xb2, 0xc3, 0xd4}
	for i := 0; i < 32; i++ {
		cfg.EncryptionKey[i] = byte(i)
		cfg.HMACKeyA[i] = byte(0x20 + i)
		cfg.HMACKeyB[i] = byte(0x40 + i)
	}
	return cfg
}

func block240TestPayload() []byte {
	payload := make([]byte, Block240PayloadLen)
	for i := range payload {
		payload[i] = byte((i*17 + 3) & 0xff)
	}
	return payload
}

func TestBlock240DeterministicVectorAndRoundTrip(t *testing.T) {
	cfg := block240TestConfig()
	payload := block240TestPayload()
	raw, err := BuildBlock240Packet(cfg, block240Sequence, block240Timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != block240ExpectedSHA256 {
		t.Fatalf("unexpected vector hash: %x", digest)
	}
	receiver := NewBlock240Receiver(cfg)
	result := receiver.Receive(raw)
	if result.Status != Block240Accepted || string(result.Payload) != string(payload) {
		t.Fatalf("round trip failed: %+v", result)
	}
	if replay := receiver.Receive(raw); replay.Status != Block240Replay {
		t.Fatalf("replay accepted: %+v", replay)
	}
}

func TestBlock240TamperDoesNotConsumeSequence(t *testing.T) {
	cfg := block240TestConfig()
	raw, err := BuildBlock240Packet(cfg, block240Sequence, block240Timestamp, block240TestPayload())
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[18+31] ^= 1
	receiver := NewBlock240Receiver(cfg)
	if got := receiver.Receive(tampered); got.Status != Block240PrefilterRejected {
		t.Fatalf("tamper not rejected: %+v", got)
	}
	if got := receiver.Receive(raw); got.Status != Block240Accepted {
		t.Fatalf("tamper consumed sequence: %+v", got)
	}
}

func TestBlock240ContextAndZeroSequence(t *testing.T) {
	cfg := block240TestConfig()
	raw, err := BuildBlock240Packet(cfg, block240Sequence, block240Timestamp, block240TestPayload())
	if err != nil {
		t.Fatal(err)
	}
	wrong := cfg
	wrong.ReceiverID ^= 1
	if got := NewBlock240Receiver(wrong).Receive(raw); got.Status != Block240GCMFailed {
		t.Fatalf("context mismatch not rejected: %+v", got)
	}
	if _, err := BuildBlock240Packet(cfg, 0, block240Timestamp, block240TestPayload()); err == nil {
		t.Fatal("sequence zero accepted")
	}
	if _, err := BuildBlock240Packet(cfg, block240Sequence, block240Timestamp, make([]byte, Block240PayloadLen-1)); err == nil {
		t.Fatal("short payload accepted")
	}
}
