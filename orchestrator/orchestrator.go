// Package orchestrator implements the Server-Orchestrator: it holds a
// blind routing table (pseudo-ID -> endpoint), hands out random mutation
// seeds, and gossips small deltas — and never anything else. It has no
// concept of "secret", "group", "share content" or "key"; those never
// appear in this package.
package orchestrator

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"math/big"
	"sync"
	"time"

	mcrypto "mutant-db/crypto"
	"mutant-db/protocol"
)

type nodeInfo struct {
	Endpoint string
	LastSeen time.Time
	// PubKey is set only for a node that registered under gated mode (an
	// admin key configured on this orchestrator). Every subsequent call
	// carrying that node_id must then be signed by it — see authorize. A
	// node with no PubKey on file is a legacy/open registration, and calls
	// on its behalf are accepted unsigned, exactly as before this file
	// existed.
	PubKey []byte
}

type Orchestrator struct {
	mu     sync.Mutex
	nodes  map[string]nodeInfo
	routes map[string]protocol.RouteEntry // pid -> entry
	epoch  uint64

	subs map[string]chan protocol.Event // node_id -> subscriber channel

	alertBucket  map[string]time.Time // node_id -> last accepted alert, for rate limiting
	chainAnchors map[string][]byte    // chain_id -> last-trusted hash-chain link, for cold-mutation verification

	// adminKeys are the identities trusted to invite new nodes into this
	// deployment. Empty means open registration: anyone can register under
	// any node_id, which is convenient for a demo and is exactly the gap a
	// live pentest of this system demonstrated — a Sybil-registered node
	// gets treated as a legitimate share holder by any real node's Split().
	// Configuring at least one admin key (see cmd/orchestrator -admin-keys)
	// closes that: only identities the admin explicitly invited (see
	// crypto.Invite) may ever occupy a node_id.
	adminKeys []ed25519.PublicKey

	// seenNonces guards SignedRequest replay across every gated endpoint —
	// registration, heartbeat, announce, ack, alert, and the events
	// subscription all share one cache, since a nonce is unique regardless of
	// which purpose it was minted for.
	seenNonces map[string]int64 // hex(nonce) -> unix expiry

	MutationInterval time.Duration
	MutationJitter   time.Duration
}

func New() *Orchestrator {
	return &Orchestrator{
		nodes:            make(map[string]nodeInfo),
		routes:           make(map[string]protocol.RouteEntry),
		subs:             make(map[string]chan protocol.Event),
		alertBucket:      make(map[string]time.Time),
		chainAnchors:     make(map[string][]byte),
		seenNonces:       make(map[string]int64),
		MutationInterval: 20 * time.Second,
		MutationJitter:   15 * time.Second,
	}
}

// SetAdminKeys switches the orchestrator into gated mode: from this point on,
// Register requires a valid Invite signed by one of these keys, and every
// other node-scoped call requires a signature from the pubkey that node
// registered with. Called once at startup, before the HTTP server accepts
// any connection — see cmd/orchestrator/main.go.
func (o *Orchestrator) SetAdminKeys(keys []ed25519.PublicKey) {
	o.mu.Lock()
	o.adminKeys = keys
	o.mu.Unlock()
}

const (
	requestTTL  = 60 * time.Second // matches the peer layer's requestTTL
	clockSkew   = 30 * time.Second
	maxNonceLog = 20000
)

// acceptNonce is the same replay guard used on the peer layer (see
// client/auth.go's nonceCache), duplicated rather than shared across
// packages: orchestrator must not import client, and the cache is ~15 lines,
// well under the cost of an awkward shared package for this.
func (o *Orchestrator) acceptNonce(nonce []byte, expiresAt int64) bool {
	if len(nonce) < 8 {
		return false
	}
	key := hex.EncodeToString(nonce)
	now := time.Now().Unix()
	for k, exp := range o.seenNonces {
		if exp <= now {
			delete(o.seenNonces, k)
		}
	}
	if len(o.seenNonces) >= maxNonceLog {
		return false
	}
	if _, used := o.seenNonces[key]; used {
		return false
	}
	o.seenNonces[key] = expiresAt
	return true
}

// authorize verifies a SignedRequest against the pubkey on file for its
// claimed node_id. Call under o.mu.
//
// In practice a real client always registers with its real identity key —
// signing is intrinsic to the client, not optional configuration — so this
// check applies to essentially every node regardless of whether the
// orchestrator itself is gated. "Open mode" (no admin keys configured) only
// relaxes ADMISSION: who may occupy a node_id at all. It does not relax
// verification of calls from a node once it has one. The empty-pubkey
// bypass below exists only for a hand-rolled registration that omits a key
// entirely, which no real client does; it does not weaken anything for a
// node that registered normally, gated or not.
func (o *Orchestrator) authorize(req protocol.SignedRequest, purpose string, body []byte) error {
	n, known := o.nodes[req.NodeID]
	if !known {
		return errors.New("orchestrator: nodo sconosciuto")
	}
	if len(n.PubKey) == 0 {
		return nil // legacy/open registration: nothing to verify against
	}
	now := time.Now()
	expires := time.Unix(req.ExpiresAt, 0)
	if !now.Before(expires.Add(clockSkew)) {
		return errors.New("orchestrator: richiesta scaduta")
	}
	if expires.After(now.Add(requestTTL + clockSkew)) {
		return errors.New("orchestrator: scadenza troppo lontana")
	}
	if !o.acceptNonce(req.Nonce, req.ExpiresAt) {
		return errors.New("orchestrator: nonce già usato o non valido")
	}
	if !mcrypto.VerifyRequest([]ed25519.PublicKey{ed25519.PublicKey(n.PubKey)}, req.Signature,
		purpose, req.NodeID, req.Nonce, req.ExpiresAt, body) {
		return errors.New("orchestrator: firma non valida")
	}
	return nil
}

// Register admits a node into the deployment. In gated mode (adminKeys
// configured) it requires a valid Invite naming exactly this node_id and
// pubkey, plus proof the caller holds that pubkey's private key. In open
// mode it behaves exactly as before this file existed: any node_id/endpoint
// pair is accepted, with the Sybil exposure that implies.
func (o *Orchestrator) Register(req protocol.RegisterRequest) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	if len(o.adminKeys) > 0 {
		if req.Invite == nil {
			return errors.New("orchestrator: registrazione rifiutata, nessun invito presentato (modalità con lista di ammissione attiva)")
		}
		inv := mcrypto.Invite{
			NodeID: req.Invite.NodeID, PubKey: req.Invite.PubKey,
			IssuedAt: req.Invite.IssuedAt, ExpiresAt: req.Invite.ExpiresAt, Signature: req.Invite.Signature,
		}
		if err := mcrypto.VerifyInvite(o.adminKeys, inv, time.Now().Unix()); err != nil {
			return err
		}
		if inv.NodeID != req.NodeID || string(inv.PubKey) != string(req.PubKey) {
			return errors.New("orchestrator: l'invito non corrisponde al node_id o alla chiave pubblica presentati")
		}
		if len(req.PubKey) != ed25519.PublicKeySize {
			return errors.New("orchestrator: chiave pubblica malformata")
		}
		if !o.acceptNonce(req.Request.Nonce, req.Request.ExpiresAt) {
			return errors.New("orchestrator: nonce già usato o non valido")
		}
		body := []byte(req.Endpoint)
		if !mcrypto.VerifyRequest([]ed25519.PublicKey{ed25519.PublicKey(req.PubKey)}, req.Request.Signature,
			protocol.PurposeRegister, req.NodeID, req.Request.Nonce, req.Request.ExpiresAt, body) {
			return errors.New("orchestrator: la registrazione non prova il possesso della chiave privata")
		}
	}

	o.nodes[req.NodeID] = nodeInfo{Endpoint: req.Endpoint, LastSeen: time.Now(), PubKey: req.PubKey}
	log.Printf("[orchestrator] nodo registrato: %s @ %s (invito verificato: %v)", req.NodeID, req.Endpoint, len(o.adminKeys) > 0)
	return nil
}

func (o *Orchestrator) Heartbeat(req protocol.SignedHeartbeat) error {
	body, _ := marshalBody(req.Body)
	o.mu.Lock()
	err := o.authorize(req.Request, protocol.PurposeHeartbeat, body)
	if err != nil {
		o.mu.Unlock()
		return err
	}
	hb := req.Body
	if n, ok := o.nodes[hb.NodeID]; ok {
		n.LastSeen = time.Now()
		o.nodes[hb.NodeID] = n
	}
	o.mu.Unlock()
	return nil
}

// AnnounceRoute registers a brand-new pseudo-ID (post-split, epoch 0) and
// the trusted anchor for its cold-mutation hash chain.
func (o *Orchestrator) AnnounceRoute(req protocol.SignedRouteAnnounce) error {
	body, _ := marshalBody(req.Body)
	o.mu.Lock()
	if err := o.authorize(req.Request, protocol.PurposeAnnounce, body); err != nil {
		o.mu.Unlock()
		return err
	}
	a := req.Body
	entry := protocol.RouteEntry{PID: a.PID, NodeID: a.NodeID, Endpoint: a.Endpoint, Epoch: 0, ChainID: a.ChainID}
	o.routes[a.PID] = entry
	o.chainAnchors[a.ChainID] = a.ChainTip
	o.mu.Unlock()
	o.broadcastDelta([]protocol.RouteEntry{entry})
	log.Printf("[orchestrator] nuova rotta: pid=%s node=%s chain=%s", a.PID, a.NodeID, a.ChainID)
	return nil
}

// Ack applies a completed mutation to the routing table and gossips the
// single changed entry — never a full-state broadcast. For a "cold"
// mutation it also verifies (after the fact) that the revealed seed is a
// genuine, un-guessable step of the announced hash chain.
func (o *Orchestrator) Ack(req protocol.SignedMutationAck) error {
	body, _ := marshalBody(req.Body)
	o.mu.Lock()
	if err := o.authorize(req.Request, protocol.PurposeAck, body); err != nil {
		o.mu.Unlock()
		return err
	}
	o.mu.Unlock()

	ack := req.Body
	if ack.Reason == "cold" {
		o.mu.Lock()
		anchor, known := o.chainAnchors[ack.ChainID]
		o.mu.Unlock()
		if !known {
			log.Printf("[orchestrator] ATTENZIONE: ack a freddo per chain sconosciuta %s (nodo %s)", ack.ChainID, ack.NodeID)
		} else if !mcrypto.VerifyStep(ack.SeedUsed, anchor) {
			log.Printf("[orchestrator] ATTENZIONE: verifica hash-chain FALLITA per %s — seed rivelato non discende dall'ancora nota", ack.ChainID)
		} else {
			log.Printf("[orchestrator] verifica hash-chain OK per %s (mutazione a freddo confermata a posteriori)", ack.ChainID)
			o.mu.Lock()
			o.chainAnchors[ack.ChainID] = ack.SeedUsed
			o.mu.Unlock()
		}
	}

	o.mu.Lock()
	// Endpoint precedence: the route being replaced, then this node's
	// registration. The node id is NOT a usable fallback — it is not an
	// address, and writing it here would publish an unreachable route to
	// every subscriber in the next map delta.
	endpoint := ""
	if old, ok := o.routes[ack.OldPID]; ok {
		endpoint = old.Endpoint
	} else if n, ok := o.nodes[ack.NodeID]; ok {
		endpoint = n.Endpoint
	}
	delete(o.routes, ack.OldPID)
	entry := protocol.RouteEntry{PID: ack.NewPID, NodeID: ack.NodeID, Endpoint: endpoint, Epoch: ack.Epoch, ChainID: ack.ChainID}
	o.routes[ack.NewPID] = entry
	o.mu.Unlock()

	o.broadcastDelta([]protocol.RouteEntry{entry})
	log.Printf("[orchestrator] mutazione confermata (%s): %s -> %s (epoch %d, commit %s)", ack.Reason, ack.OldPID, ack.NewPID, ack.Epoch, ack.Commitment)
	return nil
}

// Alert accepts a throttled immune-system signal — at most one per node
// every 3s, to keep a compromised or noisy node from turning its own
// alert channel into a denial-of-service vector against the control plane.
func (o *Orchestrator) Alert(req protocol.SignedAlert) (bool, error) {
	body, _ := marshalBody(req.Body)
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.authorize(req.Request, protocol.PurposeAlert, body); err != nil {
		return false, err
	}
	a := req.Body
	last, ok := o.alertBucket[a.NodeID]
	if ok && time.Since(last) < 3*time.Second {
		return false, nil
	}
	o.alertBucket[a.NodeID] = time.Now()
	log.Printf("[orchestrator] IMMUNE_ALERT node=%s pid=%s severity=%s", a.NodeID, a.PID, a.Severity)
	return true, nil
}

// Nodes lists registered node endpoints — used for peer discovery when
// splitting a new secret. Endpoints aren't sensitive on their own (unlike
// the pid groupings), so sharing the full registry is fine.
func (o *Orchestrator) Nodes() []protocol.NodeInfo {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]protocol.NodeInfo, 0, len(o.nodes))
	for id, n := range o.nodes {
		out = append(out, protocol.NodeInfo{NodeID: id, Endpoint: n.Endpoint})
	}
	return out
}

func (o *Orchestrator) Snapshot() []protocol.RouteEntry {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]protocol.RouteEntry, 0, len(o.routes))
	for _, e := range o.routes {
		out = append(out, e)
	}
	return out
}

// Subscribe registers an SSE channel for a node and returns it plus an
// unsubscribe func. req is verified the same way any other node-scoped call
// is: signed by the pubkey the node registered with, if it has one on file.
// This is what stops the event-hijack an unauthenticated /events endpoint
// otherwise allows — subscribing under a victim's node_id used to require
// nothing at all, and silently starved that node of every future push (see
// the pentest finding this closes).
func (o *Orchestrator) Subscribe(req protocol.SignedRequest) (chan protocol.Event, func(), error) {
	o.mu.Lock()
	if err := o.authorize(req, protocol.PurposeEvents, nil); err != nil {
		o.mu.Unlock()
		return nil, nil, err
	}
	nodeID := req.NodeID
	ch := make(chan protocol.Event, 16)
	o.subs[nodeID] = ch
	o.mu.Unlock()
	return ch, func() {
		o.mu.Lock()
		// Only drop the entry if it is still ours: a node that reconnected
		// in the meantime has already installed a newer channel under the
		// same id, and tearing down this older stream must not evict it.
		if cur, ok := o.subs[nodeID]; ok && cur == ch {
			delete(o.subs, nodeID)
		}
		o.mu.Unlock()
		// The channel is deliberately NOT closed. broadcastDelta and
		// pushSeed copy the subscriber list under the lock and send after
		// releasing it, so closing here could race into a send on a closed
		// channel and panic the whole control plane. Once unregistered the
		// channel is unreferenced and the GC reclaims it; the handler exits
		// on its request context, not on a close.
	}, nil
}

func (o *Orchestrator) broadcastDelta(changes []protocol.RouteEntry) {
	o.mu.Lock()
	o.epoch++
	delta := protocol.MapDelta{Epoch: o.epoch, Changes: changes}
	subs := make([]chan protocol.Event, 0, len(o.subs))
	for _, ch := range o.subs {
		subs = append(subs, ch)
	}
	o.mu.Unlock()

	ev := mustEvent("map_delta", delta)
	for _, ch := range subs {
		select {
		case ch <- ev:
		default: // slow subscriber: drop rather than block the control plane
		}
	}
}

func (o *Orchestrator) pushSeed(nodeID string, seed protocol.MutationSeed) {
	o.mu.Lock()
	ch, ok := o.subs[nodeID]
	o.mu.Unlock()
	if !ok {
		return
	}
	ev := mustEvent("mutation_seed", seed)
	select {
	case ch <- ev:
	default:
	}
}

// RunScheduledMutations periodically picks one random live route and
// pushes it a fresh mutation seed, jittered so the cadence itself isn't a
// predictable, observable pattern. It runs until ctxDone is closed.
func (o *Orchestrator) RunScheduledMutations(ctxDone <-chan struct{}) {
	for {
		wait := o.MutationInterval + jitter(o.MutationJitter)
		select {
		case <-time.After(wait):
		case <-ctxDone:
			return
		}
		o.mu.Lock()
		var candidates []protocol.RouteEntry
		for _, e := range o.routes {
			candidates = append(candidates, e)
		}
		o.mu.Unlock()
		if len(candidates) == 0 {
			continue
		}
		idx, err := randInt(len(candidates))
		if err != nil {
			continue
		}
		target := candidates[idx]
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			continue
		}
		log.Printf("[orchestrator] mutazione pianificata -> pid=%s node=%s", target.PID, target.NodeID)
		o.pushSeed(target.NodeID, protocol.MutationSeed{
			PID: target.PID, Seed: seed, Reason: "scheduled", Epoch: target.Epoch + 1,
		})
	}
}

func jitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64())
}

func randInt(n int) (int, error) {
	b, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(b.Int64()), nil
}
