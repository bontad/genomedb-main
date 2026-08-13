package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// TestCoderEveryKSubsetReconstructs is the property an erasure code lives or
// dies by: not "some k pieces work" but "every k of the n work". A coder that
// only decodes from the systematic pieces would pass a naive round-trip test
// and lose data the first time a holder went away.
func TestCoderEveryKSubsetReconstructs(t *testing.T) {
	for _, tc := range []struct{ k, n int }{{2, 3}, {2, 4}, {3, 5}, {1, 3}, {4, 6}} {
		c, err := NewCoder(tc.k, tc.n)
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, 1000)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		all := make(map[int][]byte, tc.n)
		for i := 0; i < tc.n; i++ {
			p, err := c.Piece(i, data)
			if err != nil {
				t.Fatal(err)
			}
			all[i] = p
		}
		// piece size must actually be len/k — the whole point of the exercise
		if got, want := len(all[0]), c.PieceLen(len(data)); got != want {
			t.Fatalf("k=%d n=%d: piece di %d byte, attesi %d", tc.k, tc.n, got, want)
		}

		var subsets int
		forEachSubset(tc.n, tc.k, func(idx []int) {
			subsets++
			sub := make(map[int][]byte, tc.k)
			for _, i := range idx {
				sub[i] = all[i]
			}
			got, err := c.Reconstruct(sub, len(data))
			if err != nil {
				t.Fatalf("k=%d n=%d subset %v: %v", tc.k, tc.n, idx, err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("k=%d n=%d subset %v: dati ricostruiti errati", tc.k, tc.n, idx)
			}
		})
		if subsets == 0 {
			t.Fatal("nessun sottoinsieme provato")
		}
	}
}

func TestCoderRefusesTooFewPieces(t *testing.T) {
	c, err := NewCoder(3, 5)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("x"), 100)
	sub := map[int][]byte{}
	for i := 0; i < 2; i++ {
		p, _ := c.Piece(i, data)
		sub[i] = p
	}
	if _, err := c.Reconstruct(sub, len(data)); err == nil {
		t.Fatal("due pezzi su una soglia di tre non dovevano bastare")
	}
}

// TestCoderPieceSizeIsTheWholePoint quantifies the reason this code replaced
// Shamir on the payload: total bytes distributed drop from n× to n/k×.
func TestCoderPieceSizeIsTheWholePoint(t *testing.T) {
	const payload = 1 << 20
	c, _ := NewCoder(2, 4)
	piece := c.PieceLen(payload)
	totalRS := piece * 4
	totalShamir := (payload + 1) * 4
	if totalRS >= totalShamir/2 {
		t.Fatalf("atteso un dimezzamento almeno: RS=%d Shamir=%d", totalRS, totalShamir)
	}
}

func TestScalarSplitCombine(t *testing.T) {
	secret, err := NewScalar()
	if err != nil {
		t.Fatal(err)
	}
	shares, err := SplitScalar(secret, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range shares {
		if len(sh) != ScalarShareSize {
			t.Fatalf("share di %d byte, attesi %d", len(sh), ScalarShareSize)
		}
	}
	got, err := CombineScalar([][]byte{shares[4], shares[0], shares[2]})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("scalare non ricostruito:\n got %x\nwant %x", got, secret)
	}
	// a different subset must agree
	got2, err := CombineScalar([][]byte{shares[1], shares[3], shares[4]})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got2, secret) {
		t.Fatal("due sottoinsiemi diversi hanno dato risultati diversi")
	}
	// below threshold must NOT reveal it
	below, err := CombineScalar([][]byte{shares[0], shares[1]})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(below, secret) {
		t.Fatal("due quote su tre hanno ricostruito il segreto: soglia violata")
	}
}

func TestScalarSplitRejectsGarbage(t *testing.T) {
	if _, err := SplitScalar(make([]byte, 8), 3, 2); err == nil {
		t.Fatal("uno scalare di lunghezza errata doveva essere rifiutato")
	}
	shares, err := SplitScalar(mustScalar(t), 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	shares[0][0] = 0
	if _, err := CombineScalar(shares[:2]); err == nil {
		t.Fatal("una quota con x=0 doveva essere rifiutata")
	}
}

func TestStreamRoundTripAcrossChunkBoundaries(t *testing.T) {
	key := bytes.Repeat([]byte{0x7}, KeySize)
	for _, size := range []int{0, 1, 100, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2*ChunkSize + 5} {
		plain := make([]byte, size)
		if _, err := rand.Read(plain); err != nil {
			t.Fatal(err)
		}
		sealed, err := SealStream(key, plain, "gruppo-x")
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if len(sealed) != SealedLen(size) {
			t.Fatalf("size %d: sealed %d byte, SealedLen dice %d", size, len(sealed), SealedLen(size))
		}
		got, err := OpenStream(key, sealed, "gruppo-x", size)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("size %d: round trip errato", size)
		}
	}
}

// TestStreamDetectsTruncationAndReordering is the reason the chunk index and
// total are authenticated: every individual chunk of a truncated or shuffled
// stream still verifies on its own.
func TestStreamDetectsTruncationAndReordering(t *testing.T) {
	key := bytes.Repeat([]byte{0x7}, KeySize)
	plain := make([]byte, 3*ChunkSize)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	sealed, err := SealStream(key, plain, "g")
	if err != nil {
		t.Fatal(err)
	}
	chunkLen := ChunkSize + chunkOverhead

	// drop the last chunk, and declare the shorter length so the framing is
	// self-consistent: only the authenticated total count exposes the lie
	truncated := sealed[:2*chunkLen]
	if _, err := OpenStream(key, truncated, "g", 2*ChunkSize); err == nil {
		t.Fatal("un flusso troncato è stato accettato")
	}

	// swap two chunks, keeping every byte and the total length intact
	shuffled := make([]byte, len(sealed))
	copy(shuffled, sealed)
	copy(shuffled[0:chunkLen], sealed[chunkLen:2*chunkLen])
	copy(shuffled[chunkLen:2*chunkLen], sealed[0:chunkLen])
	if _, err := OpenStream(key, shuffled, "g", len(plain)); err == nil {
		t.Fatal("un flusso riordinato è stato accettato")
	}

	// a different context must not open it either
	if _, err := OpenStream(key, sealed, "altro-gruppo", len(plain)); err == nil {
		t.Fatal("un contesto diverso ha aperto il flusso")
	}
}

func mustScalar(t *testing.T) []byte {
	t.Helper()
	s, err := NewScalar()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// forEachSubset enumerates the k-subsets of [0,n).
func forEachSubset(n, k int, fn func([]int)) {
	if k <= 0 || k > n {
		return
	}
	idx := make([]int, k)
	for i := range idx {
		idx[i] = i
	}
	for {
		fn(idx)
		i := k - 1
		for i >= 0 && idx[i] == i+n-k {
			i--
		}
		if i < 0 {
			return
		}
		idx[i]++
		for j := i + 1; j < k; j++ {
			idx[j] = idx[j-1] + 1
		}
	}
}
