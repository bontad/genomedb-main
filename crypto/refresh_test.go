package crypto

import (
	"bytes"
	"testing"
)

// TestProactiveRefreshKeepsSecretAndInvalidatesOldShares is the property the
// whole of step 4 rests on. After a round: the secret is unchanged, every
// share value is different, and — the part that actually provides the
// security — a share from the old epoch mixed with new ones no longer
// reconstructs anything.
func TestProactiveRefreshKeepsSecretAndInvalidatesOldShares(t *testing.T) {
	const n, k = 4, 2
	secret, err := NewScalar()
	if err != nil {
		t.Fatal(err)
	}
	shares, err := SplitScalar(secret, n, k)
	if err != nil {
		t.Fatal(err)
	}
	old := make([][]byte, n)
	for i := range shares {
		old[i] = append([]byte(nil), shares[i]...)
	}

	// Every holder deals a set of zero-shares; every holder adds what it got.
	updated := make([][]byte, n)
	for j := range updated {
		updated[j] = append([]byte(nil), shares[j]...)
	}
	for dealer := 0; dealer < n; dealer++ {
		deltas, err := ZeroShares(n, k)
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < n; j++ {
			sum, err := AddShares(updated[j], deltas[j])
			if err != nil {
				t.Fatal(err)
			}
			updated[j] = sum
		}
	}

	// 1. the secret survives, from any subset
	for _, pair := range [][2]int{{0, 1}, {1, 3}, {0, 3}, {2, 3}} {
		got, err := CombineScalar([][]byte{updated[pair[0]], updated[pair[1]]})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("subset %v: il segreto è cambiato dopo il rinfresco", pair)
		}
	}

	// 2. every share value is new
	for i := range updated {
		if bytes.Equal(updated[i], old[i]) {
			t.Fatalf("la quota %d non è cambiata: il rinfresco non ha avuto effetto", i)
		}
	}

	// 3. an old share is now worthless — this is the actual defence
	mixed, err := CombineScalar([][]byte{old[0], updated[1]})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(mixed, secret) {
		t.Fatal("una quota vecchia combinata con una nuova ha ricostruito il segreto")
	}
	// ...and two old shares from the same past epoch still would, which is
	// why holders must actually discard them rather than merely stop using
	// them.
	stillOld, err := CombineScalar([][]byte{old[0], old[1]})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stillOld, secret) {
		t.Fatal("presupposto del test errato: due quote della stessa epoca passata devono ancora funzionare")
	}
}

// TestZeroSharesAreSharesOfZero: the constant term must be nil, or a refresh
// would silently change the secret instead of preserving it.
func TestZeroSharesAreSharesOfZero(t *testing.T) {
	deltas, err := ZeroShares(5, 3)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CombineScalar([][]byte{deltas[0], deltas[2], deltas[4]})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, make([]byte, ScalarSize)) {
		t.Fatalf("i delta non ricostruiscono zero: %x", got)
	}
	// but they must not be individually zero, or they would leak the
	// structure and change nothing
	allZero := true
	for _, d := range deltas {
		if !bytes.Equal(d[1:], make([]byte, ScalarSize)) {
			allZero = false
		}
	}
	if allZero {
		t.Fatal("tutti i delta sono zero: il rinfresco non cambierebbe nulla")
	}
}

func TestAddSharesRejectsMismatchedX(t *testing.T) {
	a, err := ZeroShares(3, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddShares(a[0], a[1]); err == nil {
		t.Fatal("sommare quote con x diverse doveva essere rifiutato")
	}
	if _, err := AddShares(a[0], a[0][:10]); err == nil {
		t.Fatal("una quota malformata doveva essere rifiutata")
	}
}

func TestKeyCheckDetectsADifferentKey(t *testing.T) {
	k1 := bytes.Repeat([]byte{1}, KeySize)
	k2 := bytes.Repeat([]byte{2}, KeySize)
	if !bytes.Equal(KeyCheck(k1), KeyCheck(k1)) {
		t.Fatal("KeyCheck non è deterministico")
	}
	if bytes.Equal(KeyCheck(k1), KeyCheck(k2)) {
		t.Fatal("due chiavi diverse hanno lo stesso KeyCheck")
	}
}
