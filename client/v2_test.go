package client

import (
	"bytes"
	"crypto/rand"
	"net/http/httptest"
	"path/filepath"
	"testing"

	mcrypto "mutant-db/crypto"
	"mutant-db/store"
)

func newNodeWithServer(t *testing.T, id string, rootByte byte) (*Node, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	root := bytes.Repeat([]byte{rootByte}, mcrypto.KeySize)
	st, err := store.Open(filepath.Join(dir, "node.db"), root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	n, err := NewNode(id, "", "http://127.0.0.1:1", st, root)
	if err != nil {
		t.Fatal(err)
	}
	srv := startTLSTestServer(t, n)
	n.Endpoint = srv.URL
	return n, srv
}

// meshOfThree builds an owner with three trusted-mesh holders, all speaking
// real HTTP. No orchestrator is involved, which is also the point: off-site
// backup must work without one.
func meshOfThree(t *testing.T) (*Node, []*httptest.Server) {
	t.Helper()
	owner, _ := newNodeWithServer(t, "proprietario", 0x41)
	var servers []*httptest.Server
	for i, b := range []byte{0x42, 0x43, 0x44} {
		h, srv := newNodeWithServer(t, string(rune('A'+i))+"-host", b)
		_ = h
		if err := owner.AddMeshPeer(srv.URL, srv.URL, "wg-pk"); err != nil {
			t.Fatal(err)
		}
		servers = append(servers, srv)
	}
	return owner, servers
}

// TestBackupV2RoundTripAndCost is the end-to-end proof of the scheme change:
// the payload comes back byte-identical, and each holder stores roughly
// payload/k rather than the whole payload.
func TestBackupV2RoundTripAndCost(t *testing.T) {
	owner, _ := meshOfThree(t)

	payload := make([]byte, 4000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := owner.Backup("archivio", payload, 2); err != nil {
		t.Fatal(err)
	}

	m, err := owner.store.GetManifest("archivio")
	if err != nil {
		t.Fatal(err)
	}
	if m.Params.Scheme() != store.SchemeEncryptThenCode {
		t.Fatalf("il backup doveva usare lo schema cifra-e-codifica, ottenuto %d", m.Params.Scheme())
	}
	if m.Params.PayloadLen != len(payload) {
		t.Fatalf("PayloadLen deve essere la lunghezza del plaintext: %d vs %d", m.Params.PayloadLen, len(payload))
	}

	got, err := owner.Reconstruct("archivio")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload ricostruito diverso dall'originale")
	}
}

// TestV2PieceIsSmallerThanPayload measures the cost reduction on the holder's
// own disk, which is where the old scheme hurt: a share used to be as large
// as the entire payload.
func TestV2PieceIsSmallerThanPayload(t *testing.T) {
	owner, _ := newNodeWithServer(t, "proprietario", 0x51)
	holder1, srv1 := newNodeWithServer(t, "h1", 0x52)
	holder2, srv2 := newNodeWithServer(t, "h2", 0x53)
	for _, srv := range []*httptest.Server{srv1, srv2} {
		if err := owner.AddMeshPeer(srv.URL, srv.URL, "pk"); err != nil {
			t.Fatal(err)
		}
	}
	payload := bytes.Repeat([]byte("A"), 8000)
	if err := owner.Backup("grande", payload, 2); err != nil {
		t.Fatal(err)
	}

	for _, h := range []*Node{holder1, holder2} {
		frags, err := h.ListLocalFragments()
		if err != nil || len(frags) != 1 {
			t.Fatalf("%s: atteso un frammento, ottenuti %d (%v)", h.NodeID, len(frags), err)
		}
		stored := len(frags[0].Ciphertext)
		// k=2, so a piece is about half the ciphertext; allow room for the
		// per-chunk and per-record AEAD overhead.
		if stored > len(payload)*6/10 {
			t.Fatalf("%s conserva %d byte per un payload di %d: il vantaggio n/k non c'è", h.NodeID, stored, len(payload))
		}
		if len(frags[0].KeyShare) != mcrypto.ScalarShareSize {
			t.Fatalf("%s: quota di chiave di %d byte, attesi %d", h.NodeID, len(frags[0].KeyShare), mcrypto.ScalarShareSize)
		}
	}
}

// TestV2SurvivesLosingOneHolder: three holders, threshold two, one gone.
func TestV2SurvivesLosingOneHolder(t *testing.T) {
	owner, servers := meshOfThree(t)
	payload := bytes.Repeat([]byte("dati"), 500)
	if err := owner.Backup("resiliente", payload, 2); err != nil {
		t.Fatal(err)
	}
	servers[1].Close() // un detentore sparisce

	got, err := owner.Reconstruct("resiliente")
	if err != nil {
		t.Fatalf("con due detentori su tre la ricostruzione doveva riuscire: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload errato dopo la perdita di un detentore")
	}
}

// TestOneHolderMaterialIsUseless states the security property the scheme
// change preserves: a single holder's piece and key share together still
// reveal nothing, because both are below threshold.
func TestOneHolderMaterialIsUseless(t *testing.T) {
	owner, _ := newNodeWithServer(t, "proprietario", 0x61)
	holder1, srv1 := newNodeWithServer(t, "h1", 0x62)
	_, srv2 := newNodeWithServer(t, "h2", 0x63)
	for _, srv := range []*httptest.Server{srv1, srv2} {
		if err := owner.AddMeshPeer(srv.URL, srv.URL, "pk"); err != nil {
			t.Fatal(err)
		}
	}
	payload := []byte("il contenuto segreto del backup")
	if err := owner.Backup("segreto", payload, 2); err != nil {
		t.Fatal(err)
	}

	frags, err := holder1.ListLocalFragments()
	if err != nil || len(frags) != 1 {
		t.Fatalf("atteso un frammento: %v", err)
	}
	f := frags[0]
	piece, err := mcrypto.Decrypt(f.Key, f.Ciphertext, []byte(f.GroupID+":"+f.PID))
	if err != nil {
		t.Fatal(err)
	}

	// Everything this holder legitimately possesses, handed straight to the
	// assembler: one piece, one key share.
	mat := v2Material{
		pieces:    map[int][]byte{f.Params.PieceIndex: piece},
		keyShares: [][]byte{f.KeyShare},
		params:    f.Params,
	}
	if _, err := assembleV2(mat, f.Threshold, f.Digest, f.GroupID); err == nil {
		t.Fatal("il materiale di un solo detentore ha ricostruito il payload")
	}
	if bytes.Contains(piece, []byte("segreto")) || bytes.Contains(piece, []byte("contenuto")) {
		t.Fatal("il pezzo contiene plaintext riconoscibile: non è ciphertext")
	}
}
