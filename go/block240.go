package doublepulse

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

const (
	Block240ProfileVersion = 1
	Block240PayloadLen     = 240
	Block240AADLen         = 56
)

var block240AADMagic = [8]byte{'D', 'P', '6', 'B', '2', '4', '0', 0}

type Block240SessionConfig struct {
	SenderID      uint64
	ReceiverID    uint64
	SessionID     uint64
	AADFlags      uint16
	NoncePrefix   [4]byte
	EncryptionKey [32]byte
	HMACKeyA      [32]byte
	HMACKeyB      [32]byte
}

type Block240ReceiveStatus int

const (
	Block240Accepted Block240ReceiveStatus = iota
	Block240BadLength
	Block240PrefilterRejected
	Block240GCMFailed
	Block240Replay
	Block240InternalError
)

type Block240ReceiveResult struct {
	Status           Block240ReceiveStatus
	Reason           string
	PrefilterOutcome VerifyOutcome
	Payload          []byte
}

func block240Nonce(config Block240SessionConfig, sequence uint64) []byte {
	nonce := make([]byte, 12)
	copy(nonce[:4], config.NoncePrefix[:])
	binary.LittleEndian.PutUint64(nonce[4:12], sequence)
	return nonce
}

func block240AAD(config Block240SessionConfig, sequence, timestamp uint64) []byte {
	aad := make([]byte, Block240AADLen)
	copy(aad[0:8], block240AADMagic[:])
	binary.LittleEndian.PutUint16(aad[8:10], Block240ProfileVersion)
	binary.LittleEndian.PutUint16(aad[10:12], config.AADFlags)
	binary.LittleEndian.PutUint64(aad[12:20], config.SenderID)
	binary.LittleEndian.PutUint64(aad[20:28], config.ReceiverID)
	binary.LittleEndian.PutUint64(aad[28:36], config.SessionID)
	binary.LittleEndian.PutUint64(aad[36:44], sequence)
	binary.LittleEndian.PutUint64(aad[44:52], timestamp)
	aad[52], aad[53] = VERSION, ALGOSuite
	return aad
}

func block240AEAD(config Block240SessionConfig) (cipher.AEAD, error) {
	block, err := aes.NewCipher(config.EncryptionKey[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func BuildBlock240Packet(config Block240SessionConfig, sequence, timestamp uint64, payload []byte) ([]byte, error) {
	if sequence == 0 {
		return nil, errors.New("doublepulse: sequence zero is reserved")
	}
	if len(payload) != Block240PayloadLen {
		return nil, errors.New("doublepulse: payload must be exactly 240 bytes")
	}
	aead, err := block240AEAD(config)
	if err != nil {
		return nil, err
	}
	ciphertext := aead.Seal(nil, block240Nonce(config, sequence), payload, block240AAD(config, sequence, timestamp))
	if len(ciphertext) != ciphertextFieldLen {
		return nil, errors.New("doublepulse: unexpected fixed-block ciphertext length")
	}
	return BuildDualSwitchAt(sequence, timestamp, ciphertext, config.HMACKeyA[:], config.HMACKeyB[:], VERSION, ALGOSuite)
}

// Block240Sender mirrors Block240Receiver for the build/encrypt direction:
// its AEAD is constructed once from the session key and reused for every
// packet, instead of paying an aes.NewCipher+cipher.NewGCM allocation
// per call. Use one per worker/session shard on the build side of a
// throughput benchmark, exactly like Block240Receiver. BuildBlock240Packet
// above is unchanged and remains the simplest entry point for one-off
// builds (tests, interop, demos) where per-call setup cost doesn't matter.
type Block240Sender struct {
	config Block240SessionConfig
	aead   cipher.AEAD
}

func NewBlock240Sender(config Block240SessionConfig) (*Block240Sender, error) {
	aead, err := block240AEAD(config)
	if err != nil {
		return nil, err
	}
	return &Block240Sender{config: config, aead: aead}, nil
}

func (s *Block240Sender) Build(sequence, timestamp uint64, payload []byte) ([]byte, error) {
	if sequence == 0 {
		return nil, errors.New("doublepulse: sequence zero is reserved")
	}
	if len(payload) != Block240PayloadLen {
		return nil, errors.New("doublepulse: payload must be exactly 240 bytes")
	}
	ciphertext := s.aead.Seal(nil, block240Nonce(s.config, sequence), payload, block240AAD(s.config, sequence, timestamp))
	if len(ciphertext) != ciphertextFieldLen {
		return nil, errors.New("doublepulse: unexpected fixed-block ciphertext length")
	}
	return BuildDualSwitchAt(sequence, timestamp, ciphertext, s.config.HMACKeyA[:], s.config.HMACKeyB[:], VERSION, ALGOSuite)
}

type Block240Receiver struct {
	config    Block240SessionConfig
	prefilter *FastVerifier
	replay    *replayWindow
	// aead is constructed once, from this receiver's fixed session key,
	// and reused for every Receive() call. Go's crypto/cipher AEAD
	// implementations (returned by cipher.NewGCM) don't mutate any
	// shared state in Seal/Open, so a single instance is safe to reuse
	// across calls -- including concurrent calls from multiple
	// goroutines on the same receiver. The original code called
	// aes.NewCipher + cipher.NewGCM (an allocation plus GHASH table
	// setup) on every single packet; under concurrent load that extra
	// allocation traffic feeds the garbage collector on every worker
	// goroutine, which is exactly the kind of shared-resource pressure
	// that caps throughput well before the CPU itself would.
	aead cipher.AEAD
}

func NewBlock240Receiver(config Block240SessionConfig) *Block240Receiver {
	aead, err := block240AEAD(config)
	if err != nil {
		// Construction only fails for a malformed key, which
		// aes.NewCipher would already have rejected in the old
		// per-call code path too (as a Receive()-time error). Keeping
		// the constructor's signature unchanged (no error return, to
		// match the original API), the failure is deferred: aead stays
		// nil and Receive() reports it as an internal error instead of
		// panicking here.
		return &Block240Receiver{config: config, prefilter: NewFastVerifier(config.HMACKeyA[:], config.HMACKeyB[:]), replay: newReplayWindow(4096)}
	}
	return &Block240Receiver{
		config:    config,
		prefilter: NewFastVerifier(config.HMACKeyA[:], config.HMACKeyB[:]),
		replay:    newReplayWindow(4096),
		aead:      aead,
	}
}

func (r *Block240Receiver) Receive(raw []byte) Block240ReceiveResult {
	return r.receive(raw, false)
}

// ReceiveOwned removes the replay mutex for the recommended topology where a
// receiver/session shard is permanently owned by one goroutine.
func (r *Block240Receiver) ReceiveOwned(raw []byte) Block240ReceiveResult {
	return r.receive(raw, true)
}

func (r *Block240Receiver) receive(raw []byte, owned bool) Block240ReceiveResult {
	if len(raw) != PacketLen {
		return Block240ReceiveResult{Status: Block240BadLength, Reason: "bad packet length", PrefilterOutcome: VerifyBadLength}
	}
	outcome, nonce := r.prefilter.VerifyPrefilter(raw)
	if outcome != VerifyPrefilterValid {
		return Block240ReceiveResult{Status: Block240PrefilterRejected, Reason: "commitment prefilter rejected", PrefilterOutcome: outcome}
	}
	sequence := binary.LittleEndian.Uint64(raw[0:8])
	timestamp := binary.LittleEndian.Uint64(raw[8:16])
	if sequence == 0 || sequence != nonce {
		return Block240ReceiveResult{Status: Block240GCMFailed, Reason: "reserved or inconsistent sequence", PrefilterOutcome: outcome}
	}
	aead := r.aead
	if aead == nil {
		var err error
		aead, err = block240AEAD(r.config)
		if err != nil {
			return Block240ReceiveResult{Status: Block240InternalError, Reason: err.Error(), PrefilterOutcome: outcome}
		}
	}
	// Decrypt directly from the wire view; no DPPacket allocation/copy.
	payload, err := aead.Open(nil, block240Nonce(r.config, sequence),
		raw[18:18+ciphertextFieldLen], block240AAD(r.config, sequence, timestamp))
	if err != nil {
		return Block240ReceiveResult{Status: Block240GCMFailed, Reason: "AES-GCM authentication failed", PrefilterOutcome: outcome}
	}
	if len(payload) != Block240PayloadLen {
		return Block240ReceiveResult{Status: Block240InternalError, Reason: "unexpected payload length", PrefilterOutcome: outcome}
	}
	var replay bool
	if owned {
		replay = r.replay.commitOwned(sequence)
	} else {
		replay = r.replay.commit(sequence)
	}
	if replay {
		for i := range payload {
			payload[i] = 0
		}
		return Block240ReceiveResult{Status: Block240Replay, Reason: "replay or stale sequence detected after authentication", PrefilterOutcome: outcome}
	}
	return Block240ReceiveResult{Status: Block240Accepted, Reason: "Accepted", PrefilterOutcome: outcome, Payload: payload}
}
