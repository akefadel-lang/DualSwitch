package doublepulse

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

var (
	domainA = []byte("pulseA")
	domainB = []byte("pulseB")
)

const VERSION uint8 = 2
const ALGOSuite uint8 = 2
const ciphertextFieldLen = 256
const commitmentLen = 32
const pulseMessageLen = 46
const PacketLen = 8 + 8 + 1 + 1 + ciphertextFieldLen + 32 + 32

type DPPacket struct {
	Nonce      uint64
	Timestamp  uint64
	Version    uint8
	AlgoSuite  uint8
	Ciphertext [ciphertextFieldLen]byte
	HMACA      [32]byte
	HMACB      [32]byte
}

func packetCommitmentFields(nonce, timestamp uint64, version, suite uint8, ciphertextField []byte) ([32]byte, error) {
	var zero [32]byte
	if len(ciphertextField) != ciphertextFieldLen {
		return zero, errors.New("doublepulse: ciphertext field must be 256 bytes")
	}
	input := make([]byte, 18+ciphertextFieldLen)
	binary.LittleEndian.PutUint64(input[0:8], nonce)
	binary.LittleEndian.PutUint64(input[8:16], timestamp)
	input[16], input[17] = version, suite
	copy(input[18:], ciphertextField)
	return sha256.Sum256(input), nil
}

func PacketCommitmentWire(packet []byte) ([32]byte, error) {
	var zero [32]byte
	if len(packet) != PacketLen {
		return zero, ErrWrongLength
	}
	return sha256.Sum256(packet[:18+ciphertextFieldLen]), nil
}

func pulseMessage(domain []byte, commitment [32]byte, pulseID uint64) []byte {
	msg := make([]byte, 0, pulseMessageLen)
	msg = append(msg, domain...)
	msg = append(msg, commitment[:]...)
	var id [8]byte
	binary.LittleEndian.PutUint64(id[:], pulseID)
	msg = append(msg, id[:]...)
	return msg
}

func BuildDualSwitch(nonce uint64, ciphertext, hmacKeyA, hmacKeyB []byte) []byte {
	pkt, _ := BuildDualSwitchAt(nonce, uint64(time.Now().UnixMilli()), ciphertext, hmacKeyA, hmacKeyB, VERSION, ALGOSuite)
	return pkt
}

func BuildDualSwitchVersioned(nonce uint64, ciphertext, hmacKeyA, hmacKeyB []byte, version, algoSuite uint8) []byte {
	pkt, _ := BuildDualSwitchAt(nonce, uint64(time.Now().UnixMilli()), ciphertext, hmacKeyA, hmacKeyB, version, algoSuite)
	return pkt
}

func BuildDualSwitchAt(nonce, timestamp uint64, ciphertext, hmacKeyA, hmacKeyB []byte, version, algoSuite uint8) ([]byte, error) {
	if len(ciphertext) > ciphertextFieldLen {
		return nil, errors.New("doublepulse: ciphertext exceeds 256 bytes")
	}
	field := make([]byte, ciphertextFieldLen)
	copy(field, ciphertext)
	commitment, err := packetCommitmentFields(nonce, timestamp, version, algoSuite, field)
	if err != nil {
		return nil, err
	}
	macA := hmac.New(sha256.New, hmacKeyA)
	_, _ = macA.Write(pulseMessage(domainA, commitment, 0))
	macB := hmac.New(sha256.New, hmacKeyB)
	_, _ = macB.Write(pulseMessage(domainB, commitment, 1))

	pkt := make([]byte, PacketLen)
	binary.LittleEndian.PutUint64(pkt[0:8], nonce)
	binary.LittleEndian.PutUint64(pkt[8:16], timestamp)
	pkt[16], pkt[17] = version, algoSuite
	copy(pkt[18:18+ciphertextFieldLen], field)
	copy(pkt[18+ciphertextFieldLen:18+ciphertextFieldLen+32], macA.Sum(nil))
	copy(pkt[18+ciphertextFieldLen+32:], macB.Sum(nil))
	return pkt, nil
}

var ErrWrongLength = errors.New("doublepulse: packet must be exactly PacketLen bytes")

func UnpackPacket(b []byte) (*DPPacket, error) {
	if len(b) != PacketLen {
		return nil, ErrWrongLength
	}
	p := &DPPacket{}
	p.Nonce = binary.LittleEndian.Uint64(b[0:8])
	p.Timestamp = binary.LittleEndian.Uint64(b[8:16])
	p.Version = b[16]
	p.AlgoSuite = b[17]
	copy(p.Ciphertext[:], b[18:18+ciphertextFieldLen])
	copy(p.HMACA[:], b[18+ciphertextFieldLen:18+ciphertextFieldLen+32])
	copy(p.HMACB[:], b[18+ciphertextFieldLen+32:])
	return p, nil
}
