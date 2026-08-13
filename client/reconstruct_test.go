package client

import (
	"bytes"
	"crypto/sha256"
	"testing"

	mcrypto "mutant-db/crypto"
)

// TestCombineVerifiedDetectsTamperedShare is the property that makes a
// reconstruction trustworthy: Shamir alone returns different bytes with no
// error when a share is wrong, so without the digest check a doctored
// share silently becomes a corrupted restore reported as a success.
func TestCombineVerifiedDetectsTamperedShare(t *testing.T) {
	secret := []byte("il contenuto reale del segreto")
	digest := sha256.Sum256(secret)
	shares, err := mcrypto.Split(secret, 3, 2)
	if err != nil {
		t.Fatal(err)
	}

	// Sanity: untouched shares reconstruct and verify.
	got, ok := combineVerified(shares, 2, digest[:])
	if !ok {
		t.Fatal("quote integre: la ricostruzione doveva verificare")
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("segreto errato: %q", got)
	}

	// Every share tampered: verification must refuse rather than return
	// plausible-looking garbage.
	for i := range shares {
		shares[i][1] ^= 0xFF
	}
	if _, ok := combineVerified(shares, 2, digest[:]); ok {
		t.Fatal("quote manomesse: la verifica doveva fallire")
	}
}

// TestCombineVerifiedRoutesAroundOneBadShare: a single malicious or
// corrupted holder must not be able to deny reconstruction while enough
// honest shares are still available.
func TestCombineVerifiedRoutesAroundOneBadShare(t *testing.T) {
	secret := []byte("payload di backup")
	digest := sha256.Sum256(secret)
	shares, err := mcrypto.Split(secret, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	shares[0][1] ^= 0xFF // il primo detentore restituisce spazzatura

	got, ok := combineVerified(shares, 2, digest[:])
	if !ok {
		t.Fatal("con 3 quote buone su 4 la ricostruzione doveva riuscire")
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("segreto errato: %q", got)
	}
}

func TestForEachCombination(t *testing.T) {
	var seen [][]int
	forEachCombination(4, 2, func(idx []int) bool {
		cp := append([]int(nil), idx...)
		seen = append(seen, cp)
		return true
	})
	if len(seen) != 6 { // C(4,2)
		t.Fatalf("attese 6 combinazioni, ottenute %d: %v", len(seen), seen)
	}
	if !bytes.Equal([]byte{byte(seen[0][0]), byte(seen[0][1])}, []byte{0, 1}) {
		t.Fatalf("la prima combinazione deve essere la naturale [0 1], ottenuta %v", seen[0])
	}
	// stop early
	count := 0
	forEachCombination(5, 3, func([]int) bool { count++; return false })
	if count != 1 {
		t.Fatalf("l'enumerazione doveva fermarsi subito, giri=%d", count)
	}
}
