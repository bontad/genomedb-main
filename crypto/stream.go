package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ChunkSize is the plaintext size of one sealed chunk.
const ChunkSize = 1 << 20 // 1 MiB

// chunkOverhead is what AES-256-GCM adds per chunk: a 12-byte nonce that
// Encrypt prepends, plus the 16-byte tag.
const chunkOverhead = 12 + 16

// SealStream encrypts a payload as a sequence of fixed-size chunks, each
// authenticated over its own position in the sequence.
//
// Chunking is not only about memory. A single AEAD blob is all-or-nothing:
// you cannot begin verifying it before you hold all of it. Per-chunk sealing
// lets a large payload be processed incrementally — but on its own it would
// open a hole a single blob never had, because an attacker who cannot forge
// a chunk can still drop the last one, or swap two, and every remaining
// chunk still verifies perfectly. Binding the chunk index AND the total
// count into each chunk's additional data is what closes that: a truncated
// or reordered stream fails at the first chunk whose declared position no
// longer matches where it actually sits.
func SealStream(key, plaintext []byte, context string) ([]byte, error) {
	total := chunkCount(len(plaintext))
	out := make([]byte, 0, len(plaintext)+total*chunkOverhead)
	for i := 0; i < total; i++ {
		start := i * ChunkSize
		end := start + ChunkSize
		if end > len(plaintext) {
			end = len(plaintext)
		}
		sealed, err := Encrypt(key, plaintext[start:end], chunkAAD(context, i, total))
		if err != nil {
			return nil, err
		}
		out = append(out, sealed...)
	}
	return out, nil
}

// OpenStream reverses SealStream. plaintextLen is what determines the
// framing, so it must come from an authenticated source — the manifest
// digest covers the result, which is what ultimately catches a wrong value.
func OpenStream(key, ciphertext []byte, context string, plaintextLen int) ([]byte, error) {
	if plaintextLen < 0 {
		return nil, errors.New("crypto: negative plaintext length")
	}
	total := chunkCount(plaintextLen)
	out := make([]byte, 0, plaintextLen)
	offset := 0
	for i := 0; i < total; i++ {
		want := ChunkSize
		if remaining := plaintextLen - i*ChunkSize; remaining < want {
			want = remaining
		}
		sealedLen := want + chunkOverhead
		if offset+sealedLen > len(ciphertext) {
			return nil, fmt.Errorf("crypto: ciphertext troncato al chunk %d/%d", i, total)
		}
		plain, err := Decrypt(key, ciphertext[offset:offset+sealedLen], chunkAAD(context, i, total))
		if err != nil {
			return nil, fmt.Errorf("crypto: chunk %d/%d non autentico: %w", i, total, err)
		}
		out = append(out, plain...)
		Wipe(plain)
		offset += sealedLen
	}
	if offset != len(ciphertext) {
		return nil, errors.New("crypto: byte in eccesso dopo l'ultimo chunk")
	}
	return out, nil
}

// SealedLen is the ciphertext size SealStream produces for a payload.
func SealedLen(plaintextLen int) int {
	return plaintextLen + chunkCount(plaintextLen)*chunkOverhead
}

func chunkCount(plaintextLen int) int {
	if plaintextLen <= 0 {
		return 1 // an empty payload still gets one authenticated chunk
	}
	return (plaintextLen + ChunkSize - 1) / ChunkSize
}

// chunkAAD binds a chunk to its position and to the length of the sequence
// it belongs to. Fields are length-prefixed for the same reason signature
// preimages are: so no two different (context, index, total) triples can
// produce the same bytes.
func chunkAAD(context string, index, total int) []byte {
	aad := make([]byte, 0, 8+len(context)+16)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(context)))
	aad = append(aad, n[:]...)
	aad = append(aad, context...)
	binary.BigEndian.PutUint64(n[:], uint64(index))
	aad = append(aad, n[:]...)
	binary.BigEndian.PutUint64(n[:], uint64(total))
	aad = append(aad, n[:]...)
	return aad
}
