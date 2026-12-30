package doublepulse

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

func verifyPacketDomain(pkt *DPPacket, domain []byte, pulseID uint64, sig, key []byte) bool {
	if pkt == nil {
		return false
	}
	commitment, err := packetCommitmentFields(
		pkt.Nonce,
		pkt.Timestamp,
		pkt.Version,
		pkt.AlgoSuite,
		pkt.Ciphertext[:],
	)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(pulseMessage(domain, commitment, pulseID))
	return hmac.Equal(mac.Sum(nil), sig)
}

// VerifyHMACA verifies Pulse A against the v6 packet commitment.
func VerifyHMACA(pkt *DPPacket, key []byte) bool {
	return verifyPacketDomain(pkt, domainA, 0, pkt.HMACA[:], key)
}

// VerifyHMACB verifies Pulse B against the v6 packet commitment.
func VerifyHMACB(pkt *DPPacket, key []byte) bool {
	return verifyPacketDomain(pkt, domainB, 1, pkt.HMACB[:], key)
}

// DPResult is the result of DPMonitorProcess. Accepted means that the
// commitment-HMAC prefilter passed; it is not final replay-safe acceptance.
type DPResult struct {
	Accepted bool
	Reason   string
}

// DPMonitorProcess checks protocol version / suite and both commitment HMACs.
// It deliberately does not commit replay state or perform AES-GCM decryption.
func DPMonitorProcess(pkt *DPPacket, hmacKeyA, hmacKeyB []byte) DPResult {
	if pkt == nil {
		return DPResult{false, "Null packet"}
	}
	if pkt.Version != VERSION {
		return DPResult{false, fmt.Sprintf("Unsupported packet version: %d", pkt.Version)}
	}
	if pkt.AlgoSuite != ALGOSuite {
		return DPResult{false, fmt.Sprintf("Unsupported algo suite: %d", pkt.AlgoSuite)}
	}
	if !VerifyHMACA(pkt, hmacKeyA) {
		return DPResult{false, "HMAC-A failed"}
	}
	if !VerifyHMACB(pkt, hmacKeyB) {
		return DPResult{false, "HMAC-B failed"}
	}
	return DPResult{true, "Prefilter valid; AES-GCM and replay commit still required"}
}
