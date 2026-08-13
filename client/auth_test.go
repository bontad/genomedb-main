package client

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	mcrypto "mutant-db/crypto"
	"mutant-db/peer"
	"mutant-db/store"
)

// twoNodes builds an owner and a holder, each with its own store, identity
// and running peer server. This is the smallest setup that can express the
// property that matters: what one holder can do to another.
func twoNodes(t *testing.T) (owner, holder *Node, ownerSrv, holderSrv *httptest.Server) {
	t.Helper()
	mk := func(id string, rootByte byte) (*Node, *httptest.Server) {
		dir := t.TempDir()
		st, err := store.Open(filepath.Join(dir, "node.db"), bytes.Repeat([]byte{rootByte}, mcrypto.KeySize))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		n, err := NewNode(id, "", "http://127.0.0.1:1", st, bytes.Repeat([]byte{rootByte}, mcrypto.KeySize))
		if err != nil {
			t.Fatal(err)
		}
		srv := startTLSTestServer(t, n)
		n.Endpoint = srv.URL
		return n, srv
	}
	owner, ownerSrv = mk("owner", 0x31)
	holder, holderSrv = mk("holder", 0x32)
	return
}

// deliverSigned hands the holder a share the modern way: public keys, a
// recovery fragment, and no shared secret of any kind.
func deliverSigned(t *testing.T, owner, holder *Node, holderSrv *httptest.Server, groupID string, share []byte, recoveryShare []byte, recoveryPub []byte, threshold, total int) {
	t.Helper()
	key := bytes.Repeat([]byte{0x5A}, mcrypto.KeySize)
	pid := "pid-" + holder.NodeID
	ct, err := mcrypto.Encrypt(key, share, []byte(groupID+":"+pid))
	if err != nil {
		t.Fatal(err)
	}
	req := peer.DeliverShareRequest{
		GroupID: groupID, PID: pid, Threshold: threshold, Total: total,
		Key: key, Ciphertext: ct,
		Members: []peer.Member{
			{PID: "pid-owner", NodeID: owner.NodeID, Endpoint: owner.Endpoint, PubKey: owner.PublicKey()},
			{PID: pid, NodeID: holder.NodeID, Endpoint: holder.Endpoint, PubKey: holder.PublicKey()},
		},
		Label: "prova", Kind: "backup",
		OwnerKey: owner.PublicKey(), RecoveryKey: recoveryPub, RecoveryShare: recoveryShare,
	}
	body, _ := json.Marshal(req)
	resp, err := attackerHTTPClient(t).Post(holderSrv.URL+"/peer/deliver", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("consegna firmata rifiutata: %s: %s", resp.Status, b)
	}
}

// TestHolderCannotFetchSiblingShare is the whole point of this phase. Under
// the shared-token scheme any holder could present the token it was given
// and pull every sibling's plaintext share, defeating the threshold. A
// holder now has no credential that a sibling accepts.
func TestHolderCannotFetchSiblingShare(t *testing.T) {
	owner, holder, _, holderSrv := twoNodes(t)
	_, recPub, err := mcrypto.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	deliverSigned(t, owner, holder, holderSrv, "g-1", []byte("quota-del-detentore"), []byte("rec-frag"), recPub, 2, 2)

	// The owner can read it: that is the authorized path.
	if _, err := owner.peer.FetchGroupShareSigned(holderSrv.URL, "g-1", owner.Signer()); err != nil {
		t.Fatalf("il proprietario doveva poter leggere la quota: %v", err)
	}

	// The holder, signing as itself, must not — even though it legitimately
	// holds a share of this very group and knows every sibling's address.
	if _, err := holder.peer.FetchGroupShareSigned(holderSrv.URL, "g-1", holder.Signer()); err == nil {
		t.Fatal("un detentore ha ottenuto una quota firmando con la propria identità: la soglia è aggirabile")
	}
}

// TestLegacyTokenRefusedOnSignedGroup: the weaker scheme must not remain
// available as an alternative door once a group is on signatures. The empty
// token is the dangerous case — an empty string compares equal to an empty
// string.
func TestLegacyTokenRefusedOnSignedGroup(t *testing.T) {
	owner, holder, _, holderSrv := twoNodes(t)
	_, recPub, _ := mcrypto.NewRecoveryKey()
	deliverSigned(t, owner, holder, holderSrv, "g-2", []byte("quota"), []byte("rec"), recPub, 2, 2)

	for _, tok := range []string{"", "qualunque-token"} {
		req, _ := http.NewRequest(http.MethodGet, holderSrv.URL+"/peer/group/g-2", nil)
		req.Header.Set("X-Group-Token", tok)
		resp, err := attackerHTTPClient(t).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("token %q accettato su un gruppo firmato (%s)", tok, resp.Status)
		}
	}
}

// TestSignedRequestIsNotReplayable: a captured envelope stays valid until it
// expires, so the nonce cache is what stops anyone who saw it from reusing
// it.
func TestSignedRequestIsNotReplayable(t *testing.T) {
	owner, holder, _, holderSrv := twoNodes(t)
	_, recPub, _ := mcrypto.NewRecoveryKey()
	deliverSigned(t, owner, holder, holderSrv, "g-3", []byte("quota"), []byte("rec"), recPub, 2, 2)

	nonce := bytes.Repeat([]byte{0x11}, 16)
	expires := time.Now().Add(30 * time.Second).Unix()
	env := peer.SignedRequest{
		GroupID: "g-3", Purpose: peer.PurposeFetch, Nonce: nonce, ExpiresAt: expires,
		Signature: owner.Signer().SignRequest(peer.PurposeFetch, "g-3", nonce, expires, nil),
	}
	post := func() int {
		body, _ := json.Marshal(env)
		resp, err := attackerHTTPClient(t).Post(holderSrv.URL+"/peer/group/g-3/share", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(); code != http.StatusOK {
		t.Fatalf("la prima richiesta doveva riuscire, ottenuto %d", code)
	}
	if code := post(); code == http.StatusOK {
		t.Fatal("la stessa busta è stata accettata due volte: replay possibile")
	}
}

// TestPurposeCannotBeSwapped: a signature obtained for the cheap no-reveal
// presence check must not open the share itself.
func TestPurposeCannotBeSwapped(t *testing.T) {
	owner, holder, _, holderSrv := twoNodes(t)
	_, recPub, _ := mcrypto.NewRecoveryKey()
	deliverSigned(t, owner, holder, holderSrv, "g-4", []byte("quota"), []byte("rec"), recPub, 2, 2)

	nonce := bytes.Repeat([]byte{0x22}, 16)
	expires := time.Now().Add(30 * time.Second).Unix()
	env := peer.SignedRequest{
		GroupID: "g-4", Purpose: peer.PurposeFetch, Nonce: nonce, ExpiresAt: expires,
		// signed for presence, presented as a fetch
		Signature: owner.Signer().SignRequest(peer.PurposePresence, "g-4", nonce, expires, nil),
	}
	body, _ := json.Marshal(env)
	resp, err := attackerHTTPClient(t).Post(holderSrv.URL+"/peer/group/g-4/share", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("una firma per 'presence' ha aperto una 'fetch'")
	}
}

// TestExpiredRequestRefused pins the validity window.
func TestExpiredRequestRefused(t *testing.T) {
	owner, holder, _, holderSrv := twoNodes(t)
	_, recPub, _ := mcrypto.NewRecoveryKey()
	deliverSigned(t, owner, holder, holderSrv, "g-5", []byte("quota"), []byte("rec"), recPub, 2, 2)

	nonce := bytes.Repeat([]byte{0x33}, 16)
	expires := time.Now().Add(-5 * time.Minute).Unix()
	env := peer.SignedRequest{
		GroupID: "g-5", Purpose: peer.PurposeFetch, Nonce: nonce, ExpiresAt: expires,
		Signature: owner.Signer().SignRequest(peer.PurposeFetch, "g-5", nonce, expires, nil),
	}
	body, _ := json.Marshal(env)
	resp, err := attackerHTTPClient(t).Post(holderSrv.URL+"/peer/group/g-5/share", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("una busta scaduta è stata accettata")
	}
}

// TestRecoveryMaterialNeedsHumanApproval: the recovery share is what
// reassembles the credential, so handing it out on demand would recreate the
// hole this phase closes — a caller on the network could gather k fragments
// and then authorize everything.
func TestRecoveryMaterialNeedsHumanApproval(t *testing.T) {
	owner, holder, _, holderSrv := twoNodes(t)
	_, recPub, _ := mcrypto.NewRecoveryKey()
	deliverSigned(t, owner, holder, holderSrv, "g-6", []byte("quota"), []byte("frammento-di-recupero"), recPub, 2, 2)

	if _, err := owner.peer.FetchRecoveryShare(holderSrv.URL, "g-6"); err == nil {
		t.Fatal("frammento di recupero consegnato senza finestra di approvazione")
	}
	descr, err := owner.DiscoverGroups(holderSrv.URL)
	if err == nil && len(descr) > 0 {
		t.Fatal("descrittori esposti senza finestra di approvazione")
	}

	holder.ApproveRecovery("g-6", time.Minute)

	resp, err := owner.peer.FetchRecoveryShare(holderSrv.URL, "g-6")
	if err != nil {
		t.Fatalf("con la finestra aperta il frammento doveva essere consegnato: %v", err)
	}
	if !bytes.Equal(resp.Share, []byte("frammento-di-recupero")) {
		t.Fatalf("frammento errato: %q", resp.Share)
	}
	groups, err := owner.DiscoverGroups(holderSrv.URL)
	if err != nil || len(groups) != 1 || groups[0].GroupID != "g-6" {
		t.Fatalf("descrittori non esposti con la finestra aperta: %+v (%v)", groups, err)
	}
}

// TestRecoverySeedReassemblyIsVerified: Shamir cannot report a wrong
// recombination, so a reassembled seed is only trustworthy because it is
// checked against the recovery public key.
func TestRecoverySeedReassemblyIsVerified(t *testing.T) {
	seed, pub, err := mcrypto.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if !mcrypto.SeedMatchesPublic(seed, pub) {
		t.Fatal("il seme originale doveva corrispondere alla sua chiave pubblica")
	}
	shares, err := mcrypto.Split(seed, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := mcrypto.Combine([]mcrypto.Share{shares[0], shares[2]})
	if err != nil {
		t.Fatal(err)
	}
	if !mcrypto.SeedMatchesPublic(rebuilt, pub) {
		t.Fatal("due frammenti su tre dovevano ricostruire il seme")
	}
	// A single share must not, and must be detected as not having done so.
	tampered, err := mcrypto.Combine([]mcrypto.Share{shares[0], shares[1]})
	if err != nil {
		t.Fatal(err)
	}
	tampered[0] ^= 0xFF
	if mcrypto.SeedMatchesPublic(tampered, pub) {
		t.Fatal("un seme manomesso è stato accettato")
	}
}
