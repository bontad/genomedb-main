package client

import (
	"bytes"
	"crypto/rand"
	"net/http/httptest"
	"strings"
	"testing"

	mcrypto "mutant-db/crypto"
	"mutant-db/store"
)

// TestRefreshRotatesSharesAndKeepsPayload is the end-to-end statement of step
// 4: after a coordinated refresh every holder's key share is different, the
// payload still reconstructs, and the payload was never assembled anywhere in
// the process.
func TestRefreshRotatesSharesAndKeepsPayload(t *testing.T) {
	owner, _ := newNodeWithServer(t, "proprietario", 0x71)
	h1, srv1 := newNodeWithServer(t, "h1", 0x72)
	h2, srv2 := newNodeWithServer(t, "h2", 0x73)
	h3, srv3 := newNodeWithServer(t, "h3", 0x74)
	for _, srv := range []*httptest.Server{srv1, srv2, srv3} {
		if err := owner.AddMeshPeer(srv.URL, srv.URL, "pk"); err != nil {
			t.Fatal(err)
		}
	}

	payload := make([]byte, 3000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := owner.Backup("da-rinfrescare", payload, 2); err != nil {
		t.Fatal(err)
	}

	before := map[string][]byte{}
	epochBefore := map[string]uint64{}
	for _, h := range []*Node{h1, h2, h3} {
		frags, err := h.ListLocalFragments()
		if err != nil || len(frags) != 1 {
			t.Fatalf("%s: atteso un frammento: %v", h.NodeID, err)
		}
		before[h.NodeID] = append([]byte(nil), frags[0].KeyShare...)
		epochBefore[h.NodeID] = frags[0].Params.KeyEpoch
	}

	if err := owner.RefreshGroup("da-rinfrescare"); err != nil {
		t.Fatalf("rinfresco fallito: %v", err)
	}

	for _, h := range []*Node{h1, h2, h3} {
		frags, err := h.ListLocalFragments()
		if err != nil || len(frags) != 1 {
			t.Fatalf("%s: frammento perso dopo il rinfresco: %v", h.NodeID, err)
		}
		f := frags[0]
		if bytes.Equal(f.KeyShare, before[h.NodeID]) {
			t.Fatalf("%s: la quota di chiave non è cambiata", h.NodeID)
		}
		if f.Params.KeyEpoch != epochBefore[h.NodeID]+1 {
			t.Fatalf("%s: epoca %d, attesa %d", h.NodeID, f.Params.KeyEpoch, epochBefore[h.NodeID]+1)
		}
		if !bytes.Equal(f.PrevKeyShare, before[h.NodeID]) {
			t.Fatalf("%s: la generazione precedente non è stata conservata", h.NodeID)
		}
	}

	got, err := owner.Reconstruct("da-rinfrescare")
	if err != nil {
		t.Fatalf("dopo il rinfresco il payload deve essere ancora ricostruibile: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload diverso dopo il rinfresco")
	}
}

// TestStaleShareCannotBeMixedIn is the security property, tested at the level
// that matters: a key share captured before the refresh no longer combines
// with the ones that exist after it.
func TestStaleShareCannotBeMixedIn(t *testing.T) {
	owner, _ := newNodeWithServer(t, "proprietario", 0x81)
	h1, srv1 := newNodeWithServer(t, "h1", 0x82)
	h2, srv2 := newNodeWithServer(t, "h2", 0x83)
	for _, srv := range []*httptest.Server{srv1, srv2} {
		if err := owner.AddMeshPeer(srv.URL, srv.URL, "pk"); err != nil {
			t.Fatal(err)
		}
	}
	payload := []byte("contenuto da proteggere nel tempo")
	if err := owner.Backup("perpetua", payload, 2); err != nil {
		t.Fatal(err)
	}

	// The attacker exfiltrates one share now (below threshold: useless alone).
	f1, _ := h1.ListLocalFragments()
	stolen := append([]byte(nil), f1[0].KeyShare...)
	stolenParams := f1[0].Params

	if err := owner.RefreshGroup("perpetua"); err != nil {
		t.Fatal(err)
	}

	// Later it obtains a second share — but from the new epoch.
	f2, _ := h2.ListLocalFragments()
	fresh := f2[0].KeyShare

	scalar, err := mcrypto.CombineScalar([][]byte{stolen, fresh})
	if err != nil {
		t.Fatal(err)
	}
	key, err := mcrypto.DeriveKeyFromScalar(scalar)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(mcrypto.KeyCheck(key), stolenParams.KeyCheck) {
		t.Fatal("una quota di epoca precedente combinata con una nuova ha prodotto la chiave: il rinfresco non protegge")
	}
}

// TestRefreshRefusesLegacyGroups: a group still on the legacy scheme has no
// refreshable key sharing, and must say so instead of appearing to succeed.
func TestRefreshRefusesLegacyGroups(t *testing.T) {
	owner, _ := newNodeWithServer(t, "proprietario", 0x91)
	// A manifest as the old scheme wrote them: token authorization, Shamir on
	// the plaintext, no Params.
	if err := owner.store.PutManifest(store.Manifest{
		SecretName: "vecchio", Kind: "backup", GroupID: "g-vecchio",
		GroupToken: "token", Threshold: 2, Total: 3,
	}); err != nil {
		t.Fatal(err)
	}
	err := owner.RefreshGroup("vecchio")
	if err == nil {
		t.Fatal("il rinfresco di un gruppo legacy doveva essere rifiutato")
	}
	if !strings.Contains(err.Error(), "migrat") {
		t.Fatalf("l'errore deve indirizzare alla migrazione, ottenuto: %v", err)
	}
}
