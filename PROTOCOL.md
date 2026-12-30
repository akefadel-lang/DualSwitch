# DualSwitch v6 standalone protocol contract

## 1. Wire packet

The wire packet is fixed at 338 bytes. Integers are little-endian.

| Offset | Length | Field |
|---:|---:|---|
| 0 | 8 | sequence / nonce |
| 8 | 8 | timestamp |
| 16 | 1 | version = 2 |
| 17 | 1 | algorithm suite = 2 |
| 18 | 256 | ciphertext field |
| 274 | 32 | Pulse A HMAC |
| 306 | 32 | Pulse B HMAC |

## 2. Commitment and pulses

```text
commitment_input = wire[0:274]
commitment       = SHA256(commitment_input)
pulseA_message   = "pulseA" || commitment || le64(0)
pulseB_message   = "pulseB" || commitment || le64(1)
```

Both Pulse messages are 46 bytes. The complete ciphertext field, version and suite are authenticated by both pulses.

## 3. Block240 profile

The profile plaintext is exactly 240 bytes. AES-256-GCM appends a 16-byte authentication tag, yielding exactly 256 ciphertext bytes.

### GCM nonce

```text
nonce_prefix[4] || le64(sequence)
```

The same `(encryption_key, nonce_prefix, sequence)` tuple must never be reused. Sequence zero is invalid.

### AAD

AAD is exactly 56 bytes:

| Offset | Length | Field |
|---:|---:|---|
| 0 | 8 | `DP6B240\0` |
| 8 | 2 | profile version = 1 |
| 10 | 2 | application flags |
| 12 | 8 | sender ID |
| 20 | 8 | receiver ID |
| 28 | 8 | session ID |
| 36 | 8 | sequence |
| 44 | 8 | timestamp |
| 52 | 1 | wire version |
| 53 | 1 | algorithm suite |
| 54 | 2 | reserved zero |

## 4. Receive transaction

```text
1. Require exactly 338 bytes.
2. Require supported version and suite.
3. Verify Pulse A and Pulse B over the packet commitment.
4. Do not modify replay state yet.
5. Parse sequence and reject zero.
6. AES-GCM decrypt all 256 ciphertext bytes with profile AAD.
7. Require exactly 240 plaintext bytes.
8. Atomically commit the sequence.
9. Accept only the single commit winner.
```

A packet that fails Pulse or GCM authentication cannot consume replay state.

## 5. Interoperability invariant

The four language ports must produce the exact golden packet stored at `interop/block240_v6_packet.bin`. Its SHA-256 is:

```text
d412a1602eca932c15148c4ea94561bbda91516f4c124a9f5da2094f5c68dca0
```
