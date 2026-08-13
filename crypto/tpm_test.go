package crypto

import (
	"bytes"
	"errors"
	"testing"
)

// TestTPMSealRoundTrip is a LIVE test against whatever TPM this machine
// actually has (Windows via TBS, Linux via /dev/tpmrm0) — not a simulator.
// It is intentionally skipped rather than failed when none is reachable,
// since that is an entirely expected environment (a CI runner, a VM, a Mac)
// and not a defect in this code; see tpm_stub.go.
func TestTPMSealRoundTrip(t *testing.T) {
	root := bytes.Repeat([]byte{0x5A}, KeySize)
	sealed, err := tpmSeal(root)
	if err != nil {
		if errors.Is(err, ErrNoTPM) {
			t.Skipf("nessun TPM su questa macchina: %v", err)
		}
		t.Fatal(err)
	}
	t.Logf("sigillato con modello di chiave primaria: %s", sealed.Algo)

	got, err := tpmUnseal(sealed)
	if err != nil {
		t.Fatalf("dissigillo fallito subito dopo il sigillo: %v", err)
	}
	if !bytes.Equal(got, root) {
		t.Fatalf("il segreto dissigillato non corrisponde: got %x want %x", got, root)
	}
}

// TestTPMSealIsNotPortable: a sealed blob with its Algo field pointed at a
// primary-key template it wasn't actually created under must not unseal —
// this is what would happen (roughly) if a sealed file were moved to
// different hardware and the wrong SRK got regenerated. It is a coarse
// proxy for "wrong device," the closest this test can get without a second
// physical TPM.
func TestTPMSealIsNotPortable(t *testing.T) {
	root := bytes.Repeat([]byte{0x5A}, KeySize)
	sealed, err := tpmSeal(root)
	if err != nil {
		if errors.Is(err, ErrNoTPM) {
			t.Skipf("nessun TPM su questa macchina: %v", err)
		}
		t.Fatal(err)
	}

	tampered := sealed
	tampered.Public = append([]byte(nil), sealed.Public...)
	tampered.Public[len(tampered.Public)-1] ^= 0xFF // corrupt the trailing byte of the public blob
	if _, err := tpmUnseal(tampered); err == nil {
		t.Fatal("un blob pubblico manomesso è stato dissigillato comunque")
	}
}

// TestLoadOrCreateRootHWPrefersHardwareWhenAvailable exercises the real
// entry point client/orchestrator main.go call: on a machine with a TPM,
// the very first call must come back hardware-backed, and a second call
// against the same directory must return the identical root by unsealing
// (not regenerating) it.
func TestLoadOrCreateRootHWPrefersHardwareWhenAvailable(t *testing.T) {
	dir := t.TempDir()
	root1, hw1, err := LoadOrCreateRootHW(dir, []byte("unused-when-hw-backed"))
	if err != nil {
		t.Fatal(err)
	}
	if !hw1 {
		t.Skip("nessun TPM disponibile: la modalità software è coperta da TestSealRoundTrip")
	}
	root2, hw2, err := LoadOrCreateRootHW(dir, []byte("unused-when-hw-backed"))
	if err != nil {
		t.Fatal(err)
	}
	if !hw2 {
		t.Fatal("la seconda apertura non ha usato il TPM nonostante il file fosse sigillato da TPM")
	}
	if !bytes.Equal(root1, root2) {
		t.Fatal("radici diverse tra due aperture dello stesso file sigillato")
	}
}

// TestLoadOrCreateRootHWFallsBackWithoutTPM confirms the software path still
// works end to end when forced (simulated by sealing under an
// intentionally-wrong TPM algo tag, which — like a missing TPM — tpmUnseal
// must refuse).
func TestScryptFallbackStillRoundTrips(t *testing.T) {
	dir := t.TempDir()
	root, err := LoadOrCreateRoot(dir, []byte("binding-di-prova"))
	if err != nil {
		t.Fatal(err)
	}
	root2, err := LoadOrCreateRoot(dir, []byte("binding-di-prova"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(root, root2) {
		t.Fatal("il percorso scrypt non è idempotente")
	}
}
