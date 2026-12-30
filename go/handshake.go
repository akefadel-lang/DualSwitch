package doublepulse

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"sync/atomic"
)

var hkdfInfo = []byte("doublepulse-handshake-v1")

const hkdfOutputLen = 96 // 32 enc_key + 32 hmac_key_a + 32 hmac_key_b

// HandshakeKeys holds the three symmetric keys derived from a handshake.
type HandshakeKeys struct {
	EncKey   [32]byte
	HMACKeyA [32]byte
	HMACKeyB [32]byte
}

func deriveKeys(sharedSecret []byte) (HandshakeKeys, error) {
	okm, err := hkdfSHA256(sharedSecret, nil, hkdfInfo, hkdfOutputLen)
	if err != nil {
		return HandshakeKeys{}, err
	}
	var keys HandshakeKeys
	copy(keys.EncKey[:], okm[0:32])
	copy(keys.HMACKeyA[:], okm[32:64])
	copy(keys.HMACKeyB[:], okm[64:96])
	return keys, nil
}

// HandshakeInitiator is one side of the X25519 handshake.
type HandshakeInitiator struct {
	private *atomic.Pointer[ecdh.PrivateKey]
	public  [32]byte
}

// NewHandshakeInitiator generates a fresh ephemeral X25519 keypair using the
// Go standard library implementation.
func NewHandshakeInitiator() (*HandshakeInitiator, error) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	publicBytes := private.PublicKey().Bytes()
	if len(publicBytes) != 32 {
		return nil, errors.New("doublepulse: unexpected X25519 public key length")
	}
	h := &HandshakeInitiator{private: new(atomic.Pointer[ecdh.PrivateKey])}
	h.private.Store(private)
	copy(h.public[:], publicBytes)
	return h, nil
}

// PublicBytes returns this side's public key (32 bytes) to send to the peer.
func (h *HandshakeInitiator) PublicBytes() [32]byte {
	if h == nil {
		return [32]byte{}
	}
	return h.public
}

// Complete finishes the handshake and derives the three session keys.
func (h *HandshakeInitiator) Complete(peerPublicBytes [32]byte) (HandshakeKeys, error) {
	if h == nil || h.private == nil {
		return HandshakeKeys{}, errors.New("doublepulse: uninitialized handshake initiator")
	}
	// Copies share one single-use slot, including on failure.
	private := h.private.Swap(nil)
	if private == nil {
		return HandshakeKeys{}, errors.New("doublepulse: handshake already consumed")
	}
	peer, err := ecdh.X25519().NewPublicKey(peerPublicBytes[:])
	if err != nil {
		return HandshakeKeys{}, err
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		// crypto/ecdh rejects low-order peers that yield an all-zero secret.
		return HandshakeKeys{}, err
	}
	zero := true
	for _, b := range shared {
		if b != 0 {
			zero = false
			break
		}
	}
	if zero {
		return HandshakeKeys{}, errors.New("doublepulse: handshake produced an all-zero shared secret")
	}
	return deriveKeys(shared)
}

// PerformHandshake simulates both sides of a handshake locally.
func PerformHandshake() (client, server HandshakeKeys, err error) {
	ci, err := NewHandshakeInitiator()
	if err != nil {
		return
	}
	si, err := NewHandshakeInitiator()
	if err != nil {
		return
	}
	client, err = ci.Complete(si.PublicBytes())
	if err != nil {
		return
	}
	server, err = si.Complete(ci.PublicBytes())
	return
}
