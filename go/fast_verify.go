package doublepulse

import (
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"sync"
)

type VerifyOutcome int

const (
	VerifyPrefilterValid VerifyOutcome = iota
	VerifyReplay
	VerifyHMACAFailed
	VerifyHMACBFailed
	VerifyBadLength
	VerifyUnsupportedVersion
	VerifyUnsupportedSuite
	VerifyInternalError
)

type FastVerifier struct {
	poolA, poolB *sync.Pool
	committed    *nonceSet
}

func NewFastVerifier(hmacKeyA, hmacKeyB []byte) *FastVerifier {
	keyA := append([]byte(nil), hmacKeyA...)
	keyB := append([]byte(nil), hmacKeyB...)
	return &FastVerifier{
		poolA:     &sync.Pool{New: func() interface{} { return hmac.New(sha256.New, keyA) }},
		poolB:     &sync.Pool{New: func() interface{} { return hmac.New(sha256.New, keyB) }},
		committed: newNonceSet(),
	}
}

// VerifyPrefilter validates version/suite and both commitment HMACs. It does
// not consume replay state; CommitNonce must be called after GCM + schema.
func (fv *FastVerifier) VerifyPrefilter(pktBytes []byte) (VerifyOutcome, uint64) {
	if len(pktBytes) != PacketLen {
		return VerifyBadLength, 0
	}
	packet, err := UnpackPacket(pktBytes)
	if err != nil {
		return VerifyBadLength, 0
	}
	if packet.Version != VERSION {
		return VerifyUnsupportedVersion, packet.Nonce
	}
	if packet.AlgoSuite != ALGOSuite {
		return VerifyUnsupportedSuite, packet.Nonce
	}
	commitment, err := PacketCommitmentWire(pktBytes)
	if err != nil {
		return VerifyInternalError, packet.Nonce
	}

	ha := fv.poolA.Get().(hash.Hash)
	ha.Reset()
	_, _ = ha.Write(pulseMessage(domainA, commitment, 0))
	sumA := ha.Sum(nil)
	fv.poolA.Put(ha)
	if !hmac.Equal(sumA, packet.HMACA[:]) {
		return VerifyHMACAFailed, packet.Nonce
	}

	hb := fv.poolB.Get().(hash.Hash)
	hb.Reset()
	_, _ = hb.Write(pulseMessage(domainB, commitment, 1))
	sumB := hb.Sum(nil)
	fv.poolB.Put(hb)
	if !hmac.Equal(sumB, packet.HMACB[:]) {
		return VerifyHMACBFailed, packet.Nonce
	}
	return VerifyPrefilterValid, packet.Nonce
}

// VerifyPacket is retained for source compatibility; accepted means only that
// the prefilter is valid, never final replay-safe acceptance.
func (fv *FastVerifier) VerifyPacket(pktBytes []byte) (accepted bool, reason string, nonce uint64) {
	outcome, nonce := fv.VerifyPrefilter(pktBytes)
	switch outcome {
	case VerifyPrefilterValid:
		return true, "Prefilter valid; AES-GCM and replay commit still required", nonce
	case VerifyUnsupportedVersion:
		return false, "Rejected: unsupported version", nonce
	case VerifyUnsupportedSuite:
		return false, "Rejected: unsupported suite", nonce
	case VerifyHMACAFailed:
		return false, "Rejected: HMAC-A failed", nonce
	case VerifyHMACBFailed:
		return false, "Rejected: HMAC-B failed", nonce
	case VerifyBadLength:
		return false, "Rejected: bad packet length", nonce
	default:
		return false, "Rejected: internal error", nonce
	}
}

// CommitNonce returns true for a replay and false for a newly committed nonce.
func (fv *FastVerifier) CommitNonce(nonce uint64) bool {
	return fv.committed.ContainsAndAdd(nonce)
}

func (fv *FastVerifier) NonceCommitted(nonce uint64) bool {
	return fv.committed.Contains(nonce)
}
