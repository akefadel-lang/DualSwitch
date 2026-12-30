package doublepulse

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// hkdfSHA256 implements RFC 5869 extract-and-expand for SHA-256. It is kept
// local so the Go port has no external module dependency. The output length is
// bounded by the RFC limit of 255 hash blocks.
func hkdfSHA256(ikm, salt, info []byte, length int) ([]byte, error) {
	const hashLen = sha256.Size
	if length < 0 || length > 255*hashLen {
		return nil, errors.New("doublepulse: invalid HKDF output length")
	}
	if salt == nil {
		salt = make([]byte, hashLen)
	}
	extract := hmac.New(sha256.New, salt)
	_, _ = extract.Write(ikm)
	prk := extract.Sum(nil)

	okm := make([]byte, 0, length)
	var previous []byte
	for counter := byte(1); len(okm) < length; counter++ {
		expand := hmac.New(sha256.New, prk)
		_, _ = expand.Write(previous)
		_, _ = expand.Write(info)
		_, _ = expand.Write([]byte{counter})
		previous = expand.Sum(nil)
		remaining := length - len(okm)
		if remaining < len(previous) {
			okm = append(okm, previous[:remaining]...)
		} else {
			okm = append(okm, previous...)
		}
	}
	return okm, nil
}

// pbkdf2SHA256 implements PBKDF2-HMAC-SHA256 as specified by RFC 8018.
func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) ([]byte, error) {
	if iterations <= 0 || keyLen < 0 {
		return nil, errors.New("doublepulse: invalid PBKDF2 parameters")
	}
	if keyLen == 0 {
		return []byte{}, nil
	}
	blocks := (keyLen + sha256.Size - 1) / sha256.Size
	if uint64(blocks) > uint64(^uint32(0)) {
		return nil, errors.New("doublepulse: PBKDF2 output too large")
	}

	out := make([]byte, 0, blocks*sha256.Size)
	input := make([]byte, len(salt)+4)
	copy(input, salt)
	for block := 1; block <= blocks; block++ {
		binary.BigEndian.PutUint32(input[len(salt):], uint32(block))
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(input)
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for round := 1; round < iterations; round++ {
			mac = hmac.New(sha256.New, password)
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for i := range t {
				t[i] ^= u[i]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen], nil
}
