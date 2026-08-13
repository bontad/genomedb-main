package crypto

import (
	"errors"
	"sort"
)

// Coder is a systematic Reed–Solomon (k, n) erasure code over GF(256): it
// turns data into n pieces of len/k bytes each, any k of which rebuild the
// data exactly.
//
// Why this exists next to Split: Shamir hides a secret from anyone holding
// fewer than k shares, and pays for that with shares as large as the secret
// itself — n times the storage. An erasure code makes no secrecy promise at
// all, and costs n/k. The right split of labour is therefore to encrypt the
// payload, erasure-code the *ciphertext* (which needs no secrecy, only
// availability), and spend Shamir only on the 32-byte key. See SplitScalar.
//
// The construction is plain polynomial evaluation, which is why it needs no
// matrix inversion and no new field code. Interpret the k data bytes of a
// stripe as the values of a polynomial P of degree < k at the fixed points
// xs[0..k-1]; piece i carries P(xs[i]). The first k pieces are then the data
// itself (that is what "systematic" means here) and the rest are parity. Any
// k pieces are k points of P, which determine P, which gives back the data —
// the same Lagrange argument Combine already relies on.
type Coder struct {
	k, n int
	xs   []byte   // n distinct evaluation points
	enc  [][]byte // enc[j][i]: weight of data byte i in parity piece j
}

// NewCoder builds a coder for k data pieces out of n total.
func NewCoder(k, n int) (*Coder, error) {
	if k < 1 {
		return nil, errors.New("crypto: k must be >= 1")
	}
	if n < k {
		return nil, errors.New("crypto: n must be >= k")
	}
	if n > 255 {
		return nil, errors.New("crypto: n must be <= 255")
	}
	xs := make([]byte, n)
	for i := range xs {
		xs[i] = byte(i)
	}
	c := &Coder{k: k, n: n, xs: xs}
	c.enc = make([][]byte, n-k)
	for j := range c.enc {
		c.enc[j] = lagrangeWeights(xs[:k], xs[k+j])
	}
	return c, nil
}

func (c *Coder) K() int { return c.k }
func (c *Coder) N() int { return c.n }

// lagrangeWeights returns w such that P(t) == XOR of w[i]*P(points[i]) for
// every polynomial P of degree < len(points).
//
// When t is itself one of the points the weights collapse to an indicator
// vector, which is exactly right and is what makes the systematic pieces
// fall out of the same formula as the parity ones.
func lagrangeWeights(points []byte, t byte) []byte {
	w := make([]byte, len(points))
	for i := range points {
		num, den := byte(1), byte(1)
		for m := range points {
			if m == i {
				continue
			}
			num = gfMul(num, t^points[m])
			den = gfMul(den, points[i]^points[m])
		}
		w[i] = gfDiv(num, den)
	}
	return w
}

// PieceLen is the length of every piece for a payload of dataLen bytes.
func (c *Coder) PieceLen(dataLen int) int {
	if dataLen <= 0 {
		return 0
	}
	return (dataLen + c.k - 1) / c.k
}

// Piece computes one piece on demand rather than materialising all n at
// once. Deliberate: the caller hands pieces to holders one at a time, so
// building the whole set would hold n/k times the payload in memory for no
// reason — which is the very cost this code exists to remove.
func (c *Coder) Piece(idx int, data []byte) ([]byte, error) {
	if idx < 0 || idx >= c.n {
		return nil, errors.New("crypto: piece index out of range")
	}
	stripes := c.PieceLen(len(data))
	out := make([]byte, stripes)
	if idx < c.k {
		for s := 0; s < stripes; s++ {
			if p := s*c.k + idx; p < len(data) {
				out[s] = data[p]
			}
		}
		return out, nil
	}
	w := c.enc[idx-c.k]
	for s := 0; s < stripes; s++ {
		base := s * c.k
		var acc byte
		for i := 0; i < c.k; i++ {
			var d byte
			if p := base + i; p < len(data) {
				d = data[p]
			}
			acc ^= gfMul(w[i], d)
		}
		out[s] = acc
	}
	return out, nil
}

// Reconstruct rebuilds the payload from any k pieces, keyed by their index.
// dataLen is needed because the last stripe is zero-padded and the padding
// is indistinguishable from payload without it.
func (c *Coder) Reconstruct(pieces map[int][]byte, dataLen int) ([]byte, error) {
	if dataLen < 0 {
		return nil, errors.New("crypto: negative data length")
	}
	stripes := c.PieceLen(dataLen)

	chosen := make([]int, 0, len(pieces))
	for idx := range pieces {
		if idx < 0 || idx >= c.n {
			continue
		}
		if len(pieces[idx]) != stripes {
			continue // wrong length for this payload: not usable
		}
		chosen = append(chosen, idx)
	}
	if len(chosen) < c.k {
		return nil, errors.New("crypto: not enough usable pieces to reconstruct")
	}
	sort.Ints(chosen) // deterministic choice, so two callers agree
	chosen = chosen[:c.k]

	avail := make([]byte, c.k)
	for j, idx := range chosen {
		avail[j] = c.xs[idx]
	}
	// One weight row per data position, computed once for the whole payload
	// instead of per stripe.
	rows := make([][]byte, c.k)
	for i := 0; i < c.k; i++ {
		rows[i] = lagrangeWeights(avail, c.xs[i])
	}

	out := make([]byte, dataLen)
	for s := 0; s < stripes; s++ {
		for i := 0; i < c.k; i++ {
			p := s*c.k + i
			if p >= dataLen {
				break
			}
			var acc byte
			for j, idx := range chosen {
				acc ^= gfMul(rows[i][j], pieces[idx][s])
			}
			out[p] = acc
		}
	}
	return out, nil
}
