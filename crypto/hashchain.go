package crypto

import (
	"crypto/rand"
	"crypto/sha256"
)

// BuildChain creates an S/KEY-style hash chain of `length` pre-provisioned
// mutation seeds: chain[i] = H(chain[i+1]), with chain[length] drawn at
// random. chain[0] is the ANCHOR — the only link ever published — and the
// seeds are consumed walking UP, chain[1] then chain[2] ... chain[length].
//
// The direction matters and is the whole security property. Each revealed
// seed hashes DOWN onto the previously trusted one (H(chain[i+1]) ==
// chain[i]), so a verifier can check a seed it could not itself have
// predicted: knowing chain[i] says nothing about chain[i+1], by
// one-wayness of SHA-256. Revealing in the opposite direction would make
// every future seed publicly computable from the anchor, which is exactly
// the property this construction exists to avoid.
//
// Why offline at all: during an actual incident the attacked node may not
// be able to, or should not, wait for a network round trip to the
// orchestrator — the attacker may already control that channel. A chain
// built during a quiet period lets the client pop the next seed and mutate
// immediately, with the orchestrator verifying it after connectivity
// returns (see VerifyStep).
func BuildChain(length int) ([][]byte, error) {
	if length < 1 {
		length = 1
	}
	chain := make([][]byte, length+1)
	chain[length] = make([]byte, 32)
	if _, err := rand.Read(chain[length]); err != nil {
		return nil, err
	}
	for i := length - 1; i >= 0; i-- {
		h := sha256.Sum256(chain[i+1])
		chain[i] = h[:]
	}
	return chain, nil
}

// VerifyStep reports whether `revealed` is the legitimate next step after
// `previouslyTrusted` in a hash chain built by BuildChain — i.e. that
// H(revealed) == previouslyTrusted. The verifier hashes the value being
// presented and checks it collapses onto the value it already trusts; it
// can never compute `revealed` itself in advance (one-wayness of
// SHA-256), which is what makes each step usable exactly once and
// unpredictable ahead of time.
func VerifyStep(revealed, previouslyTrusted []byte) bool {
	if len(revealed) == 0 || len(previouslyTrusted) != sha256.Size {
		return false
	}
	h := sha256.Sum256(revealed)
	var diff byte
	for i := range h {
		diff |= h[i] ^ previouslyTrusted[i]
	}
	return diff == 0
}
