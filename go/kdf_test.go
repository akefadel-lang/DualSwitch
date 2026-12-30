package doublepulse

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestHKDFSHA256RFC5869Case1(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")
	want := mustHex(t, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
	got, err := hkdfSHA256(ikm, salt, info, len(want))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("HKDF mismatch: %x", got)
	}
}

func TestPBKDF2SHA256Vectors(t *testing.T) {
	vectors := []struct {
		iterations int
		want       string
	}{
		{1, "120fb6cffcf8b32c43e7225256c4f837"},
		{2, "ae4d0c95af6b46d32d0adff928f06dd0"},
	}
	for _, vector := range vectors {
		got, err := pbkdf2SHA256([]byte("password"), []byte("salt"), vector.iterations, 16)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, mustHex(t, vector.want)) {
			t.Fatalf("PBKDF2 iterations=%d mismatch: %x", vector.iterations, got)
		}
	}
}

func TestX25519HandshakeAgreementAndLowOrderReject(t *testing.T) {
	client, err := NewHandshakeInitiator()
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewHandshakeInitiator()
	if err != nil {
		t.Fatal(err)
	}
	clientKeys, err := client.Complete(server.PublicBytes())
	if err != nil {
		t.Fatal(err)
	}
	serverKeys, err := server.Complete(client.PublicBytes())
	if err != nil {
		t.Fatal(err)
	}
	if clientKeys != serverKeys {
		t.Fatal("X25519 peers derived different keys")
	}
	if _, err := client.Complete(server.PublicBytes()); err == nil {
		t.Fatal("successful exchange reused")
	}
	fresh, err := NewHandshakeInitiator()
	if err != nil {
		t.Fatal(err)
	}
	copyOfFresh := *fresh
	if _, err := fresh.Complete([32]byte{}); err == nil {
		t.Fatal("all-zero/low-order X25519 peer was accepted")
	}
	if _, err := copyOfFresh.Complete(server.PublicBytes()); err == nil {
		t.Fatal("failed exchange reused through copy")
	}
}

func TestRejectedRekeyRetiresVerifier(t *testing.T) {
	e := NewEngine()
	peer, err := NewHandshakeInitiator()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.HandshakeStart(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.HandshakeFinish(peer.PublicBytes()); err != nil || e.FastVerifier == nil {
		t.Fatal("initial exchange failed")
	}
	if _, err := e.HandshakeStart(); err != nil || e.FastVerifier != nil {
		t.Fatal("rekey did not retire verifier")
	}
	if _, err := e.HandshakeFinish([32]byte{}); err == nil || e.FastVerifier != nil {
		t.Fatal("failed rekey left a verifier")
	}
	if _, err := e.HandshakeFinish(peer.PublicBytes()); err == nil {
		t.Fatal("failed exchange reused")
	}
}
