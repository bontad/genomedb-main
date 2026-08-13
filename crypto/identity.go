package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// requestDomain separates signatures made for peer requests from any other
// signature this key might ever produce. Without a domain string, a
// signature harvested from one context could be replayed as authorization
// in another.
const requestDomain = "mutant-db/peer-request/v2"

// RecoverySeedSize is the length of the secret that gets split across
// holders to make a group recoverable after the owner's device is lost.
const RecoverySeedSize = ed25519.SeedSize

// DeriveIdentity derives this node's long-term signing key from its sealed
// root secret. Deterministic on purpose: the key survives a restart with
// nothing extra written to disk, and there stays exactly one secret (the
// sealed root) for a hardware root of trust to protect later.
func DeriveIdentity(rootSecret []byte) (ed25519.PrivateKey, error) {
	if len(rootSecret) == 0 {
		return nil, errors.New("crypto: root secret must not be empty")
	}
	seed, err := hkdfExpand(rootSecret, []byte("node-identity"), []byte("mutant-db/node-identity"))
	if err != nil {
		return nil, err
	}
	defer Wipe(seed) // NewKeyFromSeed copies it; our copy has no reason to survive
	return ed25519.NewKeyFromSeed(seed), nil
}

// NewRecoveryKey generates a group's recovery keypair and returns the seed
// alongside the public half. The seed — never the assembled private key —
// is what gets Shamir-split across the group's holders, so that recovering
// it requires the same threshold that protects the payload itself. The
// owner is expected to wipe the seed as soon as the shares are distributed:
// keeping a copy on the owner's own device would defeat the point, which is
// surviving the loss of exactly that device.
func NewRecoveryKey() (seed []byte, pub ed25519.PublicKey, err error) {
	seed = make([]byte, RecoverySeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	key := ed25519.NewKeyFromSeed(seed)
	return seed, key.Public().(ed25519.PublicKey), nil
}

// RecoveryKeyFromSeed rebuilds a recovery signing key from a reassembled
// seed.
func RecoveryKeyFromSeed(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) != RecoverySeedSize {
		return nil, errors.New("crypto: malformed recovery seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// SeedMatchesPublic reports whether a candidate recovery seed derives the
// expected public key.
//
// This is the integrity check the Shamir layer cannot provide: recombining
// the wrong fragments yields a different seed, not an error, so the only way
// to know the reassembly was correct is to check the key it produces against
// the one the holders reported.
func SeedMatchesPublic(seed, expectedPub []byte) bool {
	if len(seed) != RecoverySeedSize || len(expectedPub) != ed25519.PublicKeySize {
		return false
	}
	derived := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return subtle.ConstantTimeCompare(derived, expectedPub) == 1
}

// RequestPreimage builds the exact digest a peer-request signature covers:
// domain, purpose, group, nonce, expiry and a hash of the request body.
//
// Every field is length-prefixed. Plain concatenation would let two
// different requests produce identical bytes — a group id ending in the
// first character of a nonce being indistinguishable from a shorter id and
// a longer nonce — and a signature over one would authorize the other.
func RequestPreimage(purpose, groupID string, nonce []byte, expiresAt int64, body []byte) []byte {
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	field([]byte(requestDomain))
	field([]byte(purpose))
	field([]byte(groupID))
	field(nonce)
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], uint64(expiresAt))
	field(e[:])
	bodyHash := sha256.Sum256(body)
	field(bodyHash[:])
	return h.Sum(nil)
}

// SignRequest signs a peer request. purpose names the operation being
// authorized ("fetch", "presence", "notice", ...) so a signature obtained
// for a cheap operation cannot be presented for an expensive one.
func SignRequest(key ed25519.PrivateKey, purpose, groupID string, nonce []byte, expiresAt int64, body []byte) []byte {
	return ed25519.Sign(key, RequestPreimage(purpose, groupID, nonce, expiresAt, body))
}

// VerifyRequest checks a signature against any of the accepted public keys
// — a group accepts both its owner's key and its recovery key, which are
// the same authority reached by two different paths.
func VerifyRequest(accepted []ed25519.PublicKey, sig []byte, purpose, groupID string, nonce []byte, expiresAt int64, body []byte) bool {
	preimage := RequestPreimage(purpose, groupID, nonce, expiresAt, body)
	for _, pub := range accepted {
		if len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(pub, preimage, sig) {
			return true
		}
	}
	return false
}
