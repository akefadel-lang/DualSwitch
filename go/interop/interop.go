package main

import (
	"bytes"
	"fmt"
	"io"
	"os"

	dp "doublepulse"
)

const (
	sequence  uint64 = 0x3132333435363738
	timestamp uint64 = 0x4142434445464748
)

func config() dp.Block240SessionConfig {
	var c dp.Block240SessionConfig
	c.SenderID = 0x0102030405060708
	c.ReceiverID = 0x1112131415161718
	c.SessionID = 0x2122232425262728
	c.AADFlags = 0x3344
	c.NoncePrefix = [4]byte{0xa1, 0xb2, 0xc3, 0xd4}
	for i := 0; i < 32; i++ {
		c.EncryptionKey[i] = byte(i)
		c.HMACKeyA[i] = byte(0x20 + i)
		c.HMACKeyB[i] = byte(0x40 + i)
	}
	return c
}

func payload() []byte {
	p := make([]byte, dp.Block240PayloadLen)
	for i := range p {
		p[i] = byte((i*17 + 3) & 0xff)
	}
	return p
}

func exchange(sender bool) error {
	h, err := dp.NewHandshakeInitiator()
	if err != nil {
		return err
	}
	pub := h.PublicBytes()
	if _, err := os.Stdout.Write(pub[:]); err != nil {
		return err
	}
	var peer [32]byte
	if _, err := io.ReadFull(os.Stdin, peer[:]); err != nil {
		return err
	}
	keys, err := h.Complete(peer)
	if err != nil {
		return err
	}
	cfg, expected := config(), payload()
	cfg.EncryptionKey, cfg.HMACKeyA, cfg.HMACKeyB = keys.EncKey, keys.HMACKeyA, keys.HMACKeyB
	if sender {
		for i, seq := range []uint64{4097, 1, 2, 1 << 63, ^uint64(0)} {
			raw, err := dp.BuildBlock240Packet(cfg, seq, uint64(i), expected)
			if err != nil {
				return err
			}
			if _, err := os.Stdout.Write(raw); err != nil {
				return err
			}
		}
		cfg.ReceiverID ^= 1
		wrong, err := dp.BuildBlock240Packet(cfg, 3, 5, expected)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(wrong)
		return err
	}
	rx := dp.NewBlock240Receiver(cfg)
	var packet [dp.PacketLen]byte
	for {
		if _, err := io.ReadFull(os.Stdin, packet[:]); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		r := rx.Receive(packet[:])
		if (r.Status == dp.Block240Accepted && !bytes.Equal(r.Payload, expected)) ||
			(r.Status != dp.Block240Accepted && r.Payload != nil) {
			return fmt.Errorf("unexpected payload")
		}
		if _, err := os.Stdout.Write([]byte{byte(r.Status)}); err != nil {
			return err
		}
	}
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "send" || os.Args[1] == "receive") {
		if err := exchange(os.Args[1] == "send"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run ./interop build|verify <file>")
		os.Exit(2)
	}
	cfg, expected := config(), payload()
	switch os.Args[1] {
	case "build":
		raw, err := dp.BuildBlock240Packet(cfg, sequence, timestamp, expected)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(os.Args[2], raw, 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("[Go] built byte-identical Block240 packet (%d bytes) -> %s\n", len(raw), os.Args[2])
	case "verify":
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		result := dp.NewBlock240Receiver(cfg).Receive(raw)
		if result.Status != dp.Block240Accepted || string(result.Payload) != string(expected) {
			fmt.Fprintf(os.Stderr, "[Go] verify failed: %s\n", result.Reason)
			os.Exit(1)
		}
		fmt.Println("[Go] MATCH: packet and 240-byte payload verified")
	default:
		fmt.Fprintln(os.Stderr, "unknown mode:", os.Args[1])
		os.Exit(2)
	}
}
