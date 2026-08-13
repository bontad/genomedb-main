package client

import (
	"bytes"
	"fmt"
	"log"
	"sync"
	"time"

	mcrypto "mutant-db/crypto"
	"mutant-db/peer"
	"mutant-db/store"
)

// refreshRound is a holder's in-flight state for one proactive-refresh round.
// Kept in memory only: a round that is interrupted simply never commits, and
// the previous sharing stays valid, so there is nothing worth persisting.
type refreshRound struct {
	round    uint64
	want     int            // number of contributions expected: every member
	received map[int][]byte // dealer roster position -> delta
	started  time.Time
}

type refreshState struct {
	mu     sync.Mutex
	rounds map[string]*refreshRound // group_id -> round
}

func newRefreshState() *refreshState {
	return &refreshState{rounds: make(map[string]*refreshRound)}
}

const refreshRoundTTL = 5 * time.Minute

func (r *refreshState) begin(groupID string, round uint64, want int) *refreshRound {
	r.mu.Lock()
	defer r.mu.Unlock()
	rr := &refreshRound{
		round: round, want: want,
		received: make(map[int][]byte), started: time.Now(),
	}
	r.rounds[groupID] = rr
	return rr
}

func (r *refreshState) get(groupID string, round uint64) *refreshRound {
	r.mu.Lock()
	defer r.mu.Unlock()
	rr, ok := r.rounds[groupID]
	if !ok || rr.round != round || time.Since(rr.started) > refreshRoundTTL {
		return nil
	}
	return rr
}

func (r *refreshState) drop(groupID string) {
	r.mu.Lock()
	delete(r.rounds, groupID)
	r.mu.Unlock()
}

// addDelta records one dealer's contribution.
func (r *refreshState) addDelta(groupID string, round uint64, dealerIndex int, delta []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rr, ok := r.rounds[groupID]
	if !ok || rr.round != round {
		return fmt.Errorf("nessun round %d aperto per il gruppo", round)
	}
	if dealerIndex < 0 || dealerIndex >= rr.want {
		return fmt.Errorf("posizione di dealer %d fuori dal roster", dealerIndex)
	}
	if _, dup := rr.received[dealerIndex]; dup {
		return fmt.Errorf("delta della posizione %d già ricevuto", dealerIndex)
	}
	rr.received[dealerIndex] = delta
	return nil
}

func (r *refreshState) progress(groupID string, round uint64) (have, want int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rr, exists := r.rounds[groupID]
	if !exists || rr.round != round {
		return 0, 0, false
	}
	return len(rr.received), rr.want, true
}

// -------------------- holder side --------------------

// dealRefresh is what a holder does on receiving a prepare: generate its own
// zero-shares and hand one to every member, including itself.
//
// The dealer's own polynomial never leaves in full — each member sees only its
// single evaluation — which is why a dealer learns nothing about anyone's
// share and the coordinator learns nothing at all.
func (n *Node) dealRefresh(frag store.Fragment, round uint64) error {
	deltas, err := mcrypto.ZeroShares(frag.Total, frag.Threshold)
	if err != nil {
		return err
	}
	defer func() {
		for _, d := range deltas {
			mcrypto.Wipe(d)
		}
	}()
	if len(frag.Members) != frag.Total {
		return fmt.Errorf("roster incoerente: %d membri per un totale di %d", len(frag.Members), frag.Total)
	}
	// This holder's own roster position is its piece index — the same number
	// that fixed its x-coordinate at distribution time.
	me := frag.Params.PieceIndex
	for j, m := range frag.Members {
		// Member position j holds the key share at x = j+1, which is how
		// SplitScalar assigned them; the delta must land on the same x.
		if j == me {
			if err := n.refreshes.addDelta(frag.GroupID, round, me, append([]byte(nil), deltas[j]...)); err != nil {
				return err
			}
			continue
		}
		if err := n.peer.Pinned(m.PubKey).SendRefreshDelta(m.Endpoint, frag.GroupID, me, round, deltas[j], n.Signer()); err != nil {
			return fmt.Errorf("invio del delta a %s: %w", m.NodeID, err)
		}
	}
	return nil
}

// commitRefresh applies a completed round: the new share is the old one plus
// every delta received, and the old one is kept for one generation.
func (n *Node) commitRefresh(groupID string, round uint64) error {
	rr := n.refreshes.get(groupID, round)
	if rr == nil {
		return fmt.Errorf("round %d non aperto", round)
	}
	if len(rr.received) != rr.want {
		return fmt.Errorf("round incompleto: %d delta su %d", len(rr.received), rr.want)
	}
	frag, err := n.store.GetFragmentByGroup(groupID)
	if err != nil {
		return err
	}
	if len(frag.KeyShare) == 0 {
		return fmt.Errorf("nessuna quota di chiave da rinfrescare")
	}

	updated := append([]byte(nil), frag.KeyShare...)
	for _, delta := range rr.received {
		sum, err := mcrypto.AddShares(updated, delta)
		if err != nil {
			return fmt.Errorf("somma dei delta: %w", err)
		}
		mcrypto.Wipe(updated)
		updated = sum
	}

	frag.PrevKeyShare = frag.KeyShare
	frag.Params.PrevKeyEpoch = frag.Params.KeyEpoch
	frag.KeyShare = updated
	frag.Params.KeyEpoch = frag.Params.KeyEpoch + 1

	if err := n.store.PutFragment(frag); err != nil {
		return err
	}
	n.refreshes.drop(groupID)
	log.Printf("[%s] rinfresco applicato al gruppo %s: quota di chiave all'epoca %d (precedente conservata: %d)",
		n.NodeID, groupID, frag.Params.KeyEpoch, frag.Params.PrevKeyEpoch)
	return nil
}

// -------------------- coordinator side --------------------

// RefreshGroup runs one proactive-refresh round over a group this node owns.
//
// What it buys, precisely: every holder's key share moves onto a brand-new
// polynomial while the payload key stays the same, so a share an attacker
// exfiltrated before the round can never be combined with shares stolen after
// it. Accumulating shares below the threshold over time stops working.
//
// What it deliberately does NOT do: reconstruct anything. The payload is never
// assembled, the key is never assembled on a holder, and nothing is
// re-encrypted. That is the whole reason this replaces the old
// reconstruct-and-redistribute reaction, which handed the full plaintext to
// whichever node had just declared itself compromised.
func (n *Node) RefreshGroup(secretName string) error {
	m, err := n.store.GetManifest(secretName)
	if err != nil {
		return err
	}
	if m.Params.Scheme() != store.SchemeEncryptThenCode {
		return fmt.Errorf("client: %q usa lo schema legacy: va prima migrato (comando 'migrate')", secretName)
	}
	if m.IsLegacy() {
		return fmt.Errorf("client: %q non ha chiavi di autorizzazione: va prima migrato", secretName)
	}
	signer := n.Signer()

	round := uint64(time.Now().UnixNano())
	dealers := len(m.Members) // every member contributes

	// Phase 1: open the round everywhere. Every member must accept, because
	// a holder that never opens the round can never contribute its delta and
	// the round could not complete anyway.
	prepared := make([]store.Member, 0, len(m.Members))
	for _, mem := range m.Members {
		if err := n.prepareOn(mem, m.GroupID, round, dealers, signer); err != nil {
			log.Printf("[%s] rinfresco: %s non ha aperto il round: %v", n.NodeID, mem.NodeID, err)
			continue
		}
		prepared = append(prepared, mem)
	}
	if len(prepared) != len(m.Members) {
		n.decideAll(m, round, false, signer)
		return fmt.Errorf("client: rinfresco annullato, %d/%d detentori hanno aperto il round", len(prepared), len(m.Members))
	}

	// Phase 1b: now that the round is open everywhere, let everyone deal.
	for _, mem := range m.Members {
		if err := n.dealOn(mem, m.GroupID, round, signer); err != nil {
			log.Printf("[%s] rinfresco: %s non ha distribuito i propri delta: %v", n.NodeID, mem.NodeID, err)
			n.decideAll(m, round, false, signer)
			return fmt.Errorf("client: rinfresco annullato durante la distribuzione dei delta: %w", err)
		}
	}

	// Phase 2: wait for every holder to hold every delta. Holders exchange
	// them directly; the coordinator only observes counts.
	deadline := time.Now().Add(30 * time.Second)
	for {
		ready := 0
		for _, mem := range m.Members {
			st, err := n.statusOn(mem, m.GroupID, round, signer)
			if err == nil && st.Ready {
				ready++
			}
		}
		if ready == len(m.Members) {
			break
		}
		if time.Now().After(deadline) {
			n.decideAll(m, round, false, signer)
			return fmt.Errorf("client: rinfresco annullato per timeout, %d/%d detentori pronti", ready, len(m.Members))
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Phase 3: commit.
	n.decideAll(m, round, true, signer)

	// Phase 4: verify, without reconstructing the payload. Recombining the
	// new shares must still derive the same key — this is what catches a
	// participant that contributed a malformed update, which would otherwise
	// destroy the secret silently.
	if len(m.Params.KeyCheck) > 0 {
		if err := n.verifyRefresh(m, signer); err != nil {
			return fmt.Errorf("client: *** rinfresco NON verificato per %q: %w — la generazione precedente è ancora valida ***", secretName, err)
		}
	}
	// Record the new epoch on the manifest too. It plays no part in assembly —
	// the assembler groups by the epochs the holders actually report — but a
	// status listing that still showed the old number after a successful round
	// would tell the operator the opposite of the truth.
	m.Params.KeyEpoch++
	if err := n.store.PutManifest(m); err != nil {
		log.Printf("[%s] epoca non registrata nel manifest di %q: %v", n.NodeID, secretName, err)
	}
	log.Printf("[%s] *** rinfresco proattivo completato e verificato per %q: quote di chiave all'epoca %d, le precedenti sono ormai inutilizzabili ***", n.NodeID, secretName, m.Params.KeyEpoch)
	return nil
}

func (n *Node) prepareOn(mem store.Member, groupID string, round uint64, dealers int, s peer.Signer) error {
	if mem.NodeID == n.NodeID {
		if _, err := n.store.GetFragmentByGroup(groupID); err != nil {
			return err
		}
		n.refreshes.begin(groupID, round, dealers)
		return nil
	}
	return n.peer.Pinned(mem.PubKey).RefreshPrepare(mem.Endpoint, groupID, round, dealers, s)
}

func (n *Node) dealOn(mem store.Member, groupID string, round uint64, s peer.Signer) error {
	if mem.NodeID == n.NodeID {
		frag, err := n.store.GetFragmentByGroup(groupID)
		if err != nil {
			return err
		}
		return n.dealRefresh(frag, round)
	}
	return n.peer.Pinned(mem.PubKey).RefreshDeal(mem.Endpoint, groupID, round, s)
}

func (n *Node) statusOn(mem store.Member, groupID string, round uint64, s peer.Signer) (peer.RefreshStatusResponse, error) {
	if mem.NodeID == n.NodeID {
		have, want, ok := n.refreshes.progress(groupID, round)
		if !ok {
			return peer.RefreshStatusResponse{}, fmt.Errorf("round non aperto")
		}
		return peer.RefreshStatusResponse{Round: round, Have: have, Want: want, Ready: have == want}, nil
	}
	return n.peer.Pinned(mem.PubKey).RefreshStatus(mem.Endpoint, groupID, round, s)
}

func (n *Node) decideAll(m store.Manifest, round uint64, commit bool, s peer.Signer) {
	for _, mem := range m.Members {
		var err error
		if mem.NodeID == n.NodeID {
			if commit {
				err = n.commitRefresh(m.GroupID, round)
			} else {
				n.refreshes.drop(m.GroupID)
			}
		} else {
			err = n.peer.Pinned(mem.PubKey).RefreshDecide(mem.Endpoint, m.GroupID, round, commit, s)
		}
		if err != nil {
			verb := "commit"
			if !commit {
				verb = "abort"
			}
			log.Printf("[%s] rinfresco: %s di %s fallito: %v", n.NodeID, verb, mem.NodeID, err)
		}
	}
}

// verifyRefresh recombines threshold-many fresh key shares and checks the
// derived key against the manifest's commitment. It needs no piece and no
// payload.
func (n *Node) verifyRefresh(m store.Manifest, signer peer.Signer) error {
	mat := n.collectV2(m, signer)
	defer func() {
		for _, p := range mat.pieces {
			mcrypto.Wipe(p)
		}
		for _, k := range mat.keyShares {
			mcrypto.Wipe(k)
		}
	}()
	groups := groupSharesByEpoch(mat.keyShares, mat.keyEpochs)
	newest, ok := groups[latestEpochWithQuorum(groups, m.Threshold)]
	if !ok || len(newest) < m.Threshold {
		return fmt.Errorf("quote insufficienti per la verifica")
	}
	scalar, err := mcrypto.CombineScalar(newest[:m.Threshold])
	if err != nil {
		return err
	}
	defer mcrypto.Wipe(scalar)
	key, err := mcrypto.DeriveKeyFromScalar(scalar)
	if err != nil {
		return err
	}
	defer mcrypto.Wipe(key)
	if !bytes.Equal(mcrypto.KeyCheck(key), m.Params.KeyCheck) {
		return fmt.Errorf("la chiave ricomposta non corrisponde all'impegno registrato")
	}
	return nil
}
