package orchestrator

import (
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	mcrypto "mutant-db/crypto"
	"mutant-db/protocol"
)

// mustNonce returns a fresh random nonce. Every signed call in these tests
// needs its own — the orchestrator's replay guard rejects a reused one by
// design (see TestSignedRequestIsNotReplayable's peer-layer equivalent), so
// a fixed or zero-filled nonce here would make every SECOND signed call in a
// test fail with "already used" for reasons that have nothing to do with
// what the test is actually checking.
func mustNonce(t *testing.T) []byte {
	t.Helper()
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		t.Fatal(err)
	}
	return n
}

// openRegister registers a node the way an open-mode deployment (no admin
// keys configured) accepts: any identity, any node_id, signed by that
// identity. Kept as a helper because every test needs a node on file before
// it can exercise the rest of the orchestrator's authorization checks.
func openRegister(t *testing.T, o *Orchestrator, nodeID, endpoint string) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	nonce := mustNonce(t)
	expires := time.Now().Add(time.Minute).Unix()
	req := protocol.RegisterRequest{
		NodeID: nodeID, Endpoint: endpoint, PubKey: []byte(pub),
		Request: protocol.SignedRequest{
			NodeID: nodeID, Nonce: nonce, ExpiresAt: expires,
			Signature: mcrypto.SignRequest(priv, protocol.PurposeRegister, nodeID, nonce, expires, []byte(endpoint)),
		},
	}
	if err := o.Register(req); err != nil {
		t.Fatalf("registrazione fallita: %v", err)
	}
	return priv
}

func signedFor(priv ed25519.PrivateKey, purpose, nodeID string, body []byte) protocol.SignedRequest {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		panic(err) // test helper: crypto/rand failing here means the environment is broken, not the test
	}
	expires := time.Now().Add(time.Minute).Unix()
	return protocol.SignedRequest{
		NodeID: nodeID, Nonce: nonce, ExpiresAt: expires,
		Signature: mcrypto.SignRequest(priv, purpose, nodeID, nonce, expires, body),
	}
}

// TestUnsubscribeDoesNotPanicUnderBroadcast reproduces the shape of the
// crash it guards against: broadcastDelta copies the subscriber list under
// the lock and sends after releasing it, so a subscriber tearing down
// concurrently must not leave a closed channel behind for that send to hit.
// Before the fix this panicked and took the whole control plane with it.
func TestUnsubscribeDoesNotPanicUnderBroadcast(t *testing.T) {
	o := New()
	priv := openRegister(t, o, "node", "http://localhost:1")
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		_, unsubscribe, err := o.Subscribe(signedFor(priv, protocol.PurposeEvents, "node", nil))
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(2)
		go func() {
			defer wg.Done()
			body := protocol.RouteAnnounce{NodeID: "node", PID: "pid", ChainID: "chain"}
			raw, _ := marshalBody(body)
			o.AnnounceRoute(protocol.SignedRouteAnnounce{
				Request: signedFor(priv, protocol.PurposeAnnounce, "node", raw), Body: body,
			})
		}()
		go func() {
			defer wg.Done()
			unsubscribe()
		}()
	}
	wg.Wait()
}

// TestUnsubscribeKeepsNewerSubscription: a node that reconnects installs a
// fresh channel under the same id, and the teardown of the older stream
// must not evict it — otherwise the reconnected node goes silently deaf.
func TestUnsubscribeKeepsNewerSubscription(t *testing.T) {
	o := New()
	priv := openRegister(t, o, "node", "http://localhost:1")
	_, unsubscribeOld, err := o.Subscribe(signedFor(priv, protocol.PurposeEvents, "node", nil))
	if err != nil {
		t.Fatal(err)
	}
	newCh, _, err := o.Subscribe(signedFor(priv, protocol.PurposeEvents, "node", nil))
	if err != nil {
		t.Fatal(err)
	}

	unsubscribeOld()

	o.pushSeed("node", protocol.MutationSeed{PID: "pid", Reason: "scheduled"})
	select {
	case ev := <-newCh:
		if ev.Type != "mutation_seed" {
			t.Fatalf("evento inatteso: %s", ev.Type)
		}
	default:
		t.Fatal("la sottoscrizione piu' recente e' stata rimossa dalla vecchia unsubscribe")
	}
}

// TestEventSubscriptionRequiresSignatureWhenGated is the regression test for
// the pentest finding: subscribing under a victim's node_id used to require
// no proof at all, silently starving the real node of every future push
// (map deltas and mutation seeds alike) with no error on either side.
func TestEventSubscriptionRequiresSignatureWhenGated(t *testing.T) {
	admin := mustAdmin(t)
	o := New()
	o.SetAdminKeys([]ed25519.PublicKey{admin.pub})
	invitedRegister(t, o, admin, "vittima", "http://localhost:1")

	// The attacker has no key for "vittima" and cannot produce one.
	attackerPub, attackerPriv, _ := ed25519.GenerateKey(nil)
	_ = attackerPub
	forged := signedFor(attackerPriv, protocol.PurposeEvents, "vittima", nil)
	if _, _, err := o.Subscribe(forged); err == nil {
		t.Fatal("sottoscrizione accettata senza la chiave reale del nodo")
	}
}

// TestGatedRegistrationRejectsUnknownIdentity is the regression test for the
// live-demonstrated Sybil attack: with an admin key configured, an attacker
// with no invite cannot occupy a node_id at all, however plausible the name.
func TestGatedRegistrationRejectsUnknownIdentity(t *testing.T) {
	admin := mustAdmin(t)
	o := New()
	o.SetAdminKeys([]ed25519.PublicKey{admin.pub})

	_, attackerPriv, _ := ed25519.GenerateKey(nil)
	nodeID := "vittima-fake"
	nonce := mustNonce(t)
	expires := time.Now().Add(time.Minute).Unix()
	req := protocol.RegisterRequest{
		NodeID: nodeID, Endpoint: "http://attaccante:9999",
		PubKey: []byte(attackerPriv.Public().(ed25519.PublicKey)),
		// no Invite at all
		Request: protocol.SignedRequest{
			NodeID: nodeID, Nonce: nonce, ExpiresAt: expires,
			Signature: mcrypto.SignRequest(attackerPriv, protocol.PurposeRegister, nodeID, nonce, expires, []byte("http://attaccante:9999")),
		},
	}
	if err := o.Register(req); err == nil {
		t.Fatal("registrazione senza invito accettata in modalità con lista di ammissione")
	}
	for _, n := range o.Nodes() {
		if n.NodeID == nodeID {
			t.Fatal("il nodo non invitato compare comunque nella rubrica pubblica")
		}
	}
}

// TestInviteCannotBeReplayedForADifferentKey: an invite binds a specific
// pubkey to a specific node_id. Presenting the same invite while proving
// possession of a DIFFERENT key must fail — otherwise stealing one invite
// off the wire would let an attacker occupy the name with a key of its own
// choosing.
func TestInviteCannotBeReplayedForADifferentKey(t *testing.T) {
	admin := mustAdmin(t)
	o := New()
	o.SetAdminKeys([]ed25519.PublicKey{admin.pub})

	invitedPub, _, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	inv := protocol.Invite{
		NodeID: "dispositivo-vero", PubKey: []byte(invitedPub), IssuedAt: now, ExpiresAt: now + 3600,
		Signature: mcrypto.SignInvite(admin.priv, "dispositivo-vero", []byte(invitedPub), now, now+3600),
	}

	// An attacker captures the invite but signs the registration with its
	// OWN key instead of the invited one.
	_, attackerPriv, _ := ed25519.GenerateKey(nil)
	nonce := mustNonce(t)
	expires := time.Now().Add(time.Minute).Unix()
	req := protocol.RegisterRequest{
		NodeID: "dispositivo-vero", Endpoint: "http://attaccante:9999",
		PubKey: []byte(attackerPriv.Public().(ed25519.PublicKey)), // NOT invitedPub
		Invite: &inv,
		Request: protocol.SignedRequest{
			NodeID: "dispositivo-vero", Nonce: nonce, ExpiresAt: expires,
			Signature: mcrypto.SignRequest(attackerPriv, protocol.PurposeRegister, "dispositivo-vero", nonce, expires, []byte("http://attaccante:9999")),
		},
	}
	if err := o.Register(req); err == nil {
		t.Fatal("registrazione con chiave diversa da quella invitata accettata")
	}
}

// TestGatedRegistrationAcceptsValidInvite is the positive-path counterpart:
// gating must not break legitimate onboarding of a genuinely invited device.
func TestGatedRegistrationAcceptsValidInvite(t *testing.T) {
	admin := mustAdmin(t)
	o := New()
	o.SetAdminKeys([]ed25519.PublicKey{admin.pub})
	priv := invitedRegister(t, o, admin, "dispositivo-vero", "http://localhost:2")

	found := false
	for _, n := range o.Nodes() {
		if n.NodeID == "dispositivo-vero" {
			found = true
		}
	}
	if !found {
		t.Fatal("il dispositivo invitato non compare nella rubrica dopo la registrazione")
	}

	// And it can now use its identity for a signed call.
	if _, _, err := o.Subscribe(signedFor(priv, protocol.PurposeEvents, "dispositivo-vero", nil)); err != nil {
		t.Fatalf("il dispositivo invitato non può sottoscriversi con la propria chiave: %v", err)
	}
}

// TestAckNeverPublishesANodeIDAsEndpoint: a route whose predecessor is
// unknown must fall back to the node's registered address, never to its
// identifier, which is not routable.
func TestAckNeverPublishesANodeIDAsEndpoint(t *testing.T) {
	o := New()
	priv := openRegister(t, o, "nodeA", "http://localhost:9001")

	ack := protocol.MutationAck{NodeID: "nodeA", OldPID: "sconosciuto", NewPID: "nuovo", Epoch: 1}
	raw, err := marshalBody(ack)
	if err != nil {
		t.Fatal(err)
	}
	// Every registration now carries a real identity key (the client always
	// has one), so this call must be properly signed regardless of whether
	// the orchestrator is gated — see authorize()'s doc comment for why
	// "open mode" only affects admission, not per-call verification.
	if err := o.Ack(protocol.SignedMutationAck{
		Request: signedFor(priv, protocol.PurposeAck, "nodeA", raw), Body: ack,
	}); err != nil {
		t.Fatal(err)
	}

	for _, e := range o.Snapshot() {
		if e.PID != "nuovo" {
			continue
		}
		if e.Endpoint == "nodeA" {
			t.Fatal("l'identificativo del nodo e' finito nel campo endpoint")
		}
		if e.Endpoint != "http://localhost:9001" {
			t.Fatalf("endpoint atteso dalla registrazione, ottenuto %q", e.Endpoint)
		}
		return
	}
	t.Fatal("rotta non trovata dopo l'ack")
}

type adminIdentity struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func mustAdmin(t *testing.T) adminIdentity {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return adminIdentity{pub: pub, priv: priv}
}



// invitedRegister issues an invite as the given admin and registers a node
// with it, returning that node's private key for further signed calls.
func invitedRegister(t *testing.T, o *Orchestrator, admin adminIdentity, nodeID, endpoint string) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	inv := protocol.Invite{
		NodeID: nodeID, PubKey: []byte(pub), IssuedAt: now, ExpiresAt: now + 3600,
		Signature: mcrypto.SignInvite(admin.priv, nodeID, []byte(pub), now, now+3600),
	}
	nonce := mustNonce(t)
	expires := time.Now().Add(time.Minute).Unix()
	req := protocol.RegisterRequest{
		NodeID: nodeID, Endpoint: endpoint, PubKey: []byte(pub), Invite: &inv,
		Request: protocol.SignedRequest{
			NodeID: nodeID, Nonce: nonce, ExpiresAt: expires,
			Signature: mcrypto.SignRequest(priv, protocol.PurposeRegister, nodeID, nonce, expires, []byte(endpoint)),
		},
	}
	if err := o.Register(req); err != nil {
		t.Fatalf("registrazione con invito valido fallita: %v", err)
	}
	return priv
}
