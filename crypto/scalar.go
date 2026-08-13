package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
)

// groupOrder is the order of the Ed25519 prime-order subgroup,
// 2^252 + 27742317777372353535851937790883648493.
//
// Sharing the payload key over this prime field rather than over GF(256) is
// a decision about the future, not the present: Feldman/Pedersen
// commitments — which are what will stop a malicious participant from
// silently destroying a secret during a proactive refresh — need a group
// where the discrete logarithm problem is hard, and GF(256) has no such
// structure. Choosing the field now costs nothing and saves redoing the
// sharing layer later. GF(256) stays where it is genuinely the right tool:
// inside the erasure code (see Coder).
var groupOrder, _ = new(big.Int).SetString(
	"1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)

// ScalarSize is the encoded length of a field element.
const ScalarSize = 32

// ScalarShareSize is the encoded length of one share: x-coordinate byte
// followed by a big-endian field element.
const ScalarShareSize = 1 + ScalarSize

// NOTE ON TIMING: this uses math/big, which is not constant-time, and it
// operates on secret values. That is an accepted limitation at this stage —
// the exposure is a local side channel, not a remote one — and the fix is to
// move to a constant-time scalar type when the sharing layer is next
// touched. It is recorded here rather than left implicit.

// NewScalar draws a uniformly random non-zero field element, the secret that
// a payload key is derived from.
func NewScalar() ([]byte, error) {
	for {
		s, err := rand.Int(rand.Reader, groupOrder)
		if err != nil {
			return nil, err
		}
		if s.Sign() == 0 {
			continue // vanishingly unlikely, but a zero secret is degenerate
		}
		return encodeScalar(s), nil
	}
}

// DeriveKeyFromScalar turns a field element into the symmetric key that
// actually encrypts the payload. The indirection matters: field elements are
// smaller than 2^256 and not uniform over 32 bytes, so using one directly as
// an AES key would feed a biased value to the cipher.
func DeriveKeyFromScalar(scalar []byte) ([]byte, error) {
	if len(scalar) != ScalarSize {
		return nil, errors.New("crypto: malformed scalar")
	}
	return hkdfExpand(scalar, []byte("payload-key"), []byte("mutant-db/payload-key"))
}

func encodeScalar(v *big.Int) []byte {
	out := make([]byte, ScalarSize)
	v.FillBytes(out)
	return out
}

// SplitScalar shares a field element so that any `threshold` shares
// reconstruct it and any fewer reveal nothing.
func SplitScalar(secret []byte, shares, threshold int) ([][]byte, error) {
	if len(secret) != ScalarSize {
		return nil, errors.New("crypto: malformed scalar")
	}
	if threshold < 2 {
		return nil, errors.New("crypto: threshold must be >= 2")
	}
	if shares < threshold {
		return nil, errors.New("crypto: shares must be >= threshold")
	}
	if shares > 255 {
		return nil, errors.New("crypto: shares must be <= 255")
	}
	s := new(big.Int).SetBytes(secret)
	if s.Cmp(groupOrder) >= 0 {
		return nil, errors.New("crypto: scalar out of range")
	}

	coeffs := make([]*big.Int, threshold)
	coeffs[0] = s
	for i := 1; i < threshold; i++ {
		c, err := rand.Int(rand.Reader, groupOrder)
		if err != nil {
			return nil, err
		}
		coeffs[i] = c
	}

	out := make([][]byte, shares)
	for i := 0; i < shares; i++ {
		x := big.NewInt(int64(i + 1))
		// Horner, mod the group order at every step.
		y := new(big.Int).Set(coeffs[threshold-1])
		for j := threshold - 2; j >= 0; j-- {
			y.Mul(y, x)
			y.Add(y, coeffs[j])
			y.Mod(y, groupOrder)
		}
		share := make([]byte, ScalarShareSize)
		share[0] = byte(i + 1)
		y.FillBytes(share[1:])
		out[i] = share
	}
	return out, nil
}

// ZeroShares produces shares of ZERO: the values at x=1..shares of a random
// polynomial of degree threshold-1 whose constant term is nil.
//
// This is the entire mechanism of proactive secret sharing. If every holder
// generates one of these and every holder adds up what it receives, each
// share moves onto a brand-new polynomial while the constant term — the
// secret — is unchanged, because a sum of polynomials that are all zero at
// x=0 is itself zero at x=0. Old shares become useless: they are points of
// the previous polynomial, and mixing them with new ones interpolates to
// nothing meaningful. An attacker who exfiltrated a share last month cannot
// combine it with shares stolen next month, so accumulating shares slowly
// never reaches the threshold.
//
// Note what it is NOT: the secret itself does not change, so this protects
// the sharing of a key, not a key already leaked in full.
func ZeroShares(shares, threshold int) ([][]byte, error) {
	// Literally SplitScalar of zero: the constant term is the secret, so a
	// zero secret is a zero constant term.
	return SplitScalar(make([]byte, ScalarSize), shares, threshold)
}

// AddShares adds two shares of the same x-coordinate, which corresponds to
// adding the polynomials they came from.
func AddShares(a, b []byte) ([]byte, error) {
	if len(a) != ScalarShareSize || len(b) != ScalarShareSize {
		return nil, errors.New("crypto: malformed scalar share")
	}
	if a[0] != b[0] {
		return nil, errors.New("crypto: cannot add shares at different x-coordinates")
	}
	sum := new(big.Int).SetBytes(a[1:])
	sum.Add(sum, new(big.Int).SetBytes(b[1:]))
	sum.Mod(sum, groupOrder)
	out := make([]byte, ScalarShareSize)
	out[0] = a[0]
	sum.FillBytes(out[1:])
	return out, nil
}

// KeyCheck is a one-way commitment to a payload key, small enough to keep in
// a manifest and useless to an attacker.
//
// It exists so a refresh can be VERIFIED without reconstructing anything:
// after a round, the coordinator recombines the new shares, derives the key,
// and checks it still matches. Without this, a participant that contributed a
// malformed update would silently destroy the secret and nobody would find
// out until a restore failed.
func KeyCheck(payloadKey []byte) []byte {
	h := sha256.Sum256(append([]byte("mutant-db/key-check"), payloadKey...))
	return h[:]
}

// CombineScalar interpolates the shared field element back at x=0.
//
// As with Combine, too few or wrong shares yield a different element rather
// than an error: nothing here can tell a correct reconstruction from an
// incorrect one, so the caller must verify what it gets — see
// SeedMatchesPublic for the recovery key, and the manifest digest for a
// payload.
func CombineScalar(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, errors.New("crypto: need at least 2 shares")
	}
	xs := make([]*big.Int, len(shares))
	ys := make([]*big.Int, len(shares))
	seen := make(map[byte]bool, len(shares))
	for i, sh := range shares {
		if len(sh) != ScalarShareSize {
			return nil, errors.New("crypto: malformed scalar share")
		}
		if sh[0] == 0 {
			return nil, errors.New("crypto: invalid scalar share (x=0)")
		}
		if seen[sh[0]] {
			return nil, errors.New("crypto: duplicate scalar share x-coordinate")
		}
		seen[sh[0]] = true
		xs[i] = big.NewInt(int64(sh[0]))
		ys[i] = new(big.Int).SetBytes(sh[1:])
		if ys[i].Cmp(groupOrder) >= 0 {
			return nil, errors.New("crypto: scalar share out of range")
		}
	}

	acc := new(big.Int)
	tmp := new(big.Int)
	for i := range shares {
		num := big.NewInt(1)
		den := big.NewInt(1)
		for j := range shares {
			if i == j {
				continue
			}
			// numerator: product of (0 - x_j); denominator: (x_i - x_j)
			num.Mul(num, tmp.Neg(xs[j]))
			num.Mod(num, groupOrder)
			den.Mul(den, tmp.Sub(xs[i], xs[j]))
			den.Mod(den, groupOrder)
		}
		inv := new(big.Int).ModInverse(den, groupOrder)
		if inv == nil {
			return nil, errors.New("crypto: non-invertible denominator")
		}
		term := new(big.Int).Mul(ys[i], num)
		term.Mul(term, inv)
		term.Mod(term, groupOrder)
		acc.Add(acc, term)
		acc.Mod(acc, groupOrder)
	}
	return encodeScalar(acc), nil
}
