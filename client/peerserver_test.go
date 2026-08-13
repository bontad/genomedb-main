package client

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	mcrypto "mutant-db/crypto"
	"mutant-db/peer"
	"mutant-db/store"
)

// startTLSTestServer serves n's peer mux the same way cmd/client/main.go
// really does: TLS, mutual, with the node's own identity as its
// certificate. Using plain httptest.NewServer here would test nothing
// about the mTLS layer at all — a client dialing a plain http:// URL never
// even attempts a TLS handshake, so the pinning and client-certificate
// requirements this package relies on would silently never run.
func startTLSTestServer(t *testing.T, n *Node) *httptest.Server {
	t.Helper()
	cert, err := mcrypto.SelfSignedCert(n.identity)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(n.PeerMux())
	srv.TLS = mcrypto.ServerTLSConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// attackerHTTPClient returns a plain HTTP client carrying SOME valid,
// freshly generated identity — enough to clear the mTLS handshake every
// server here requires of anyone at all — but no relationship whatsoever to
// the node or group under test. It is what every "unauthenticated attacker"
// test in this package dials with: without it, a raw http.Post against an
// mTLS server fails at the transport layer before the application-level
// rejection this package actually means to test ever runs (that transport
// rejection is real and already covered by
// crypto.TestServerRequiresAClientCertificate — this helper gets PAST it on
// purpose, to isolate what the signed-request / token checks decide).
func attackerHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := mcrypto.SelfSignedCert(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: mcrypto.ClientTLSConfig(cert, nil)}}
}

// newTestNode builds a node backed by a throwaway store and pointed at an
// orchestrator that does not exist. That is deliberate: custody of a share
// must work for a node with no reachable orchestrator (a family member's
// backup host), so the P2P surface has to be testable without one.
func newTestNode(t *testing.T) (*Node, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	root := bytes.Repeat([]byte{0x11}, mcrypto.KeySize)
	st, err := store.Open(filepath.Join(dir, "node.db"), root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	n, err := NewNode("test-node", "http://127.0.0.1:0", "http://127.0.0.1:1", st, root)
	if err != nil {
		t.Fatal(err)
	}
	srv := startTLSTestServer(t, n)
	return n, srv
}

const (
	testGroupID = "group-under-test"
	testToken   = "token-di-gruppo-corretto"
	testPID     = "pid-locale"
)

func deliverTestShare(t *testing.T, srv *httptest.Server, plaintext []byte) {
	t.Helper()
	key := bytes.Repeat([]byte{0x22}, mcrypto.KeySize)
	ct, err := mcrypto.Encrypt(key, plaintext, []byte(testGroupID+":"+testPID))
	if err != nil {
		t.Fatal(err)
	}
	req := peer.DeliverShareRequest{
		GroupID: testGroupID, GroupToken: testToken, PID: testPID,
		Threshold: 2, Total: 2, Key: key, Ciphertext: ct,
		Members: []peer.Member{
			{PID: testPID, NodeID: "test-node", Endpoint: srv.URL},
			{PID: "pid-remoto", NodeID: "altro", Endpoint: "http://127.0.0.1:2"},
		},
	}
	body, _ := json.Marshal(req)
	resp, err := attackerHTTPClient(t).Post(srv.URL+"/peer/deliver", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("consegna rifiutata: %s: %s", resp.Status, b)
	}
}

func getWithToken(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Group-Token", token)
	resp, err := attackerHTTPClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestFetchShareRequiresGroupToken(t *testing.T) {
	_, srv := newTestNode(t)
	plaintext := []byte("questa e' la quota shamir")
	deliverTestShare(t, srv, plaintext)

	resp := getWithToken(t, srv.URL+"/peer/group/"+testGroupID, testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("il token corretto doveva essere accettato, ottenuto %s", resp.Status)
	}
	var out peer.ShareResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Share, plaintext) {
		t.Fatalf("quota restituita errata: %q", out.Share)
	}

	bad := getWithToken(t, srv.URL+"/peer/group/"+testGroupID, "token-sbagliato")
	defer bad.Body.Close()
	if bad.StatusCode != http.StatusForbidden {
		t.Fatalf("il token errato doveva essere rifiutato con 403, ottenuto %s", bad.Status)
	}
}

// TestUnknownGroupIsIndistinguishableFromWrongToken pins the property that
// an unauthenticated caller cannot enumerate which groups this node holds
// by comparing responses.
func TestUnknownGroupIsIndistinguishableFromWrongToken(t *testing.T) {
	_, srv := newTestNode(t)
	deliverTestShare(t, srv, []byte("quota"))

	wrongToken := getWithToken(t, srv.URL+"/peer/group/"+testGroupID+"/status", "token-sbagliato")
	defer wrongToken.Body.Close()
	wrongBody, _ := io.ReadAll(wrongToken.Body)

	unknown := getWithToken(t, srv.URL+"/peer/group/gruppo-inesistente/status", "token-sbagliato")
	defer unknown.Body.Close()
	unknownBody, _ := io.ReadAll(unknown.Body)

	if wrongToken.StatusCode != unknown.StatusCode {
		t.Fatalf("status distinguibili: gruppo noto %s vs sconosciuto %s", wrongToken.Status, unknown.Status)
	}
	if !bytes.Equal(wrongBody, unknownBody) {
		t.Fatalf("corpi distinguibili: %q vs %q", wrongBody, unknownBody)
	}
}

// TestMutationNoticeRequiresGroupToken is the regression test for an
// unauthenticated caller being able to redirect a group member to a host
// it controls.
func TestMutationNoticeRequiresGroupToken(t *testing.T) {
	n, srv := newTestNode(t)
	deliverTestShare(t, srv, []byte("quota"))

	notice := peer.MutationNoticeRequest{
		GroupID: testGroupID, GroupToken: "token-forgiato",
		OldPID: "pid-remoto", NewPID: "pid-attaccante",
		NewEndpoint: "http://attaccante.example:6666", Epoch: 1,
	}
	body, _ := json.Marshal(notice)
	resp, err := attackerHTTPClient(t).Post(srv.URL+"/peer/mutation-notice", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("una notifica non autenticata doveva essere rifiutata, ottenuto %s", resp.Status)
	}

	frag, err := n.store.GetFragmentByGroup(testGroupID)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range frag.Members {
		if m.Endpoint == notice.NewEndpoint || m.PID == notice.NewPID {
			t.Fatalf("il membro e' stato dirottato malgrado il rifiuto: %+v", m)
		}
	}

	// ...and the same notice with the right token must still work, or the
	// check would have broken legitimate gossip.
	notice.GroupToken = testToken
	body, _ = json.Marshal(notice)
	ok, err := attackerHTTPClient(t).Post(srv.URL+"/peer/mutation-notice", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer ok.Body.Close()
	if ok.StatusCode != http.StatusNoContent {
		t.Fatalf("la notifica legittima doveva essere accettata, ottenuto %s", ok.Status)
	}
	frag, err = n.store.GetFragmentByGroup(testGroupID)
	if err != nil {
		t.Fatal(err)
	}
	var rotated bool
	for _, m := range frag.Members {
		if m.PID == notice.NewPID && m.Endpoint == notice.NewEndpoint {
			rotated = true
		}
	}
	if !rotated {
		t.Fatalf("la rotazione legittima non e' stata applicata: %+v", frag.Members)
	}
}

func TestDeliverRejectsMalformedCustody(t *testing.T) {
	_, srv := newTestNode(t)
	valid := peer.DeliverShareRequest{
		GroupID: "g", GroupToken: "t", PID: "p", Threshold: 2, Total: 2,
		Key: bytes.Repeat([]byte{1}, mcrypto.KeySize), Ciphertext: []byte("ct"),
		Members: []peer.Member{{PID: "p"}, {PID: "q"}},
	}
	cases := map[string]func(r *peer.DeliverShareRequest){
		"chiave corta":      func(r *peer.DeliverShareRequest) { r.Key = []byte{1, 2, 3} },
		"senza token":       func(r *peer.DeliverShareRequest) { r.GroupToken = "" },
		"soglia 1":          func(r *peer.DeliverShareRequest) { r.Threshold = 1 },
		"totale < soglia":   func(r *peer.DeliverShareRequest) { r.Total = 1 },
		"membri incoerenti": func(r *peer.DeliverShareRequest) { r.Members = r.Members[:1] },
		"ciphertext vuoto":  func(r *peer.DeliverShareRequest) { r.Ciphertext = nil },
	}
	for name, mangle := range cases {
		t.Run(name, func(t *testing.T) {
			req := valid
			req.Members = append([]peer.Member(nil), valid.Members...)
			mangle(&req)
			body, _ := json.Marshal(req)
			resp, err := attackerHTTPClient(t).Post(srv.URL+"/peer/deliver", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("custodia malformata accettata (%s)", resp.Status)
			}
		})
	}
}
