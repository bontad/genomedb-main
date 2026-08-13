package client

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	mcrypto "mutant-db/crypto"
	"mutant-db/peer"
	"mutant-db/protocol"
	"mutant-db/store"
)

const (
	// clockSkew is how far a signed request's expiry may sit beyond the
	// window the sender should have used, to tolerate unsynchronised clocks
	// between a user's own devices.
	clockSkew = 30 * time.Second
	// maxRequestLifetime bounds how long ahead an expiry may be set. It
	// caps how long a nonce must be remembered, which is what keeps the
	// replay cache from being a memory-growth lever.
	maxRequestLifetime = 90 * time.Second
	// maxRememberedNonces bounds the replay cache. Entries live at most
	// maxRequestLifetime, so this is only reached under a flood.
	maxRememberedNonces = 20000
)

// nonceCache rejects a signed request whose nonce has already been used.
// Signatures alone stop forgery but not replay: an envelope captured on the
// wire stays valid until it expires, and without this a captured fetch
// could be replayed by anyone who saw it.
type nonceCache struct {
	mu   sync.Mutex
	seen map[string]int64 // hex(nonce) -> unix expiry
}

func newNonceCache() *nonceCache { return &nonceCache{seen: make(map[string]int64)} }

func (c *nonceCache) accept(nonce []byte, expiresAt int64) bool {
	if len(nonce) < 8 {
		return false
	}
	key := hex.EncodeToString(nonce)
	now := time.Now().Unix()

	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exp := range c.seen {
		if exp <= now {
			delete(c.seen, k)
		}
	}
	if len(c.seen) >= maxRememberedNonces {
		// Cannot remember more without becoming the attack. Refusing is the
		// safe direction: a legitimate caller retries.
		return false
	}
	if _, used := c.seen[key]; used {
		return false
	}
	c.seen[key] = expiresAt
	return true
}

// nodeSigner signs group requests as this node's own identity. The owner of
// a group uses it directly; a recovery uses recoverySigner instead.
type nodeSigner struct{ key ed25519.PrivateKey }

func (s nodeSigner) SignRequest(purpose, groupID string, nonce []byte, expiresAt int64, body []byte) []byte {
	return mcrypto.SignRequest(s.key, purpose, groupID, nonce, expiresAt, body)
}

// Signer returns the signer for groups this node owns.
func (n *Node) Signer() peer.Signer { return nodeSigner{n.identity} }

// PublicKey is this node's identity key, handed to peers so they can
// authenticate it later.
func (n *Node) PublicKey() []byte {
	return []byte(n.identity.Public().(ed25519.PublicKey))
}

// CreateInvite issues an invite for a new device, signed by this node's own
// identity. There is no separate admin secret to manage: the first device a
// family or operator sets up simply doubles as the deployment's root of
// trust, and its identity key — the same one it already uses for every
// other signed operation — is what the orchestrator is configured to trust
// via -admin-keys.
//
// newNodeID and newPubKey come from the new device's own `-print-identity`
// output: the operator reads them off the new device and types them here,
// out of band, which is the trust-establishing step no protocol can replace.
func (n *Node) CreateInvite(newNodeID string, newPubKey []byte, validity time.Duration) (protocol.Invite, error) {
	if len(newPubKey) != ed25519.PublicKeySize {
		return protocol.Invite{}, fmt.Errorf("client: chiave pubblica di %d byte, attesi %d", len(newPubKey), ed25519.PublicKeySize)
	}
	now := time.Now()
	issuedAt, expiresAt := now.Unix(), now.Add(validity).Unix()
	return protocol.Invite{
		NodeID: newNodeID, PubKey: newPubKey, IssuedAt: issuedAt, ExpiresAt: expiresAt,
		Signature: mcrypto.SignInvite(n.identity, newNodeID, newPubKey, issuedAt, expiresAt),
	}, nil
}

// RecoverySigner builds a signer from a reassembled recovery seed, so a
// replacement device can authorize fetches for a group whose owner key died
// with the old one.
func RecoverySigner(seed []byte) (peer.Signer, error) {
	key, err := mcrypto.RecoveryKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return nodeSigner{key}, nil
}

// ApproveRecovery opens a time-boxed window during which this node will
// hand out group descriptors and its fragment of a recovery seed.
//
// Why a human gate rather than a signature: the caller is trying to
// reassemble the very credential it would need in order to sign, so no
// cryptographic proof is available to it yet. The honest substitute is the
// one a family mesh already uses — the person recovering calls the person
// holding, who opens the window deliberately. groupID "all" covers every
// group this node keeps.
func (n *Node) ApproveRecovery(groupID string, d time.Duration) time.Time {
	until := time.Now().Add(d)
	n.mu.Lock()
	n.recoveryWindows[groupID] = until
	n.mu.Unlock()
	return until
}

func (n *Node) recoveryApproved(groupID string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	for _, k := range []string{groupID, "all"} {
		if until, ok := n.recoveryWindows[k]; ok && now.Before(until) {
			return true
		}
	}
	return false
}

// acceptedKeys lists the public keys allowed to authorize operations on a
// group: the owner's, and the recovery key that stands in for it once the
// owner's device is gone.
func acceptedKeys(f store.Fragment) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	if len(f.OwnerKey) == ed25519.PublicKeySize {
		out = append(out, ed25519.PublicKey(f.OwnerKey))
	}
	if len(f.RecoveryKey) == ed25519.PublicKeySize {
		out = append(out, ed25519.PublicKey(f.RecoveryKey))
	}
	return out
}

// authorizeGroup validates a signed envelope against the group it names and
// returns the fragment it authorizes access to.
//
// Order matters: cheap structural checks first, signature verification last,
// so a flood of malformed envelopes costs no asymmetric crypto.
func (n *Node) authorizeGroup(env peer.SignedRequest, purpose string, body []byte) (store.Fragment, error) {
	if env.Purpose != purpose {
		return store.Fragment{}, fmt.Errorf("scopo della richiesta non corrispondente")
	}
	now := time.Now()
	expires := time.Unix(env.ExpiresAt, 0)
	if !now.Before(expires.Add(clockSkew)) {
		return store.Fragment{}, fmt.Errorf("richiesta scaduta")
	}
	if expires.After(now.Add(maxRequestLifetime)) {
		return store.Fragment{}, fmt.Errorf("scadenza troppo lontana")
	}
	frag, err := n.store.GetFragmentByGroup(env.GroupID)
	if err != nil {
		return store.Fragment{}, fmt.Errorf("gruppo sconosciuto")
	}
	if frag.IsLegacy() {
		// Nothing to verify against: this fragment arrived before
		// signatures existed and is still on the token path.
		return store.Fragment{}, fmt.Errorf("gruppo legacy: nessuna chiave del proprietario registrata")
	}
	keys := acceptedKeys(frag)
	if len(keys) == 0 {
		return store.Fragment{}, fmt.Errorf("nessuna chiave autorizzata per il gruppo")
	}
	if !n.nonces.accept(env.Nonce, env.ExpiresAt) {
		return store.Fragment{}, fmt.Errorf("nonce già usato o non valido")
	}
	if !mcrypto.VerifyRequest(keys, env.Signature, purpose, env.GroupID, env.Nonce, env.ExpiresAt, body) {
		return store.Fragment{}, fmt.Errorf("firma non valida")
	}
	return frag, nil
}

// authorizeMember is the sibling-to-sibling variant for mutation notices.
func (n *Node) authorizeMember(env peer.SignedRequest, body []byte) (store.Fragment, error) {
	return n.authorizeMemberFor(env, peer.PurposeNotice, body)
}

// authorizeMemberFor verifies a request signed by a fellow group member
// rather than by the group's authority: it checks against the roster the
// owner distributed. Used for mutation gossip and for refresh updates, both
// of which originate from peers, not from the coordinator.
func (n *Node) authorizeMemberFor(env peer.SignedRequest, purpose string, body []byte) (store.Fragment, error) {
	if env.Purpose != purpose {
		return store.Fragment{}, fmt.Errorf("scopo della richiesta non corrispondente")
	}
	now := time.Now()
	expires := time.Unix(env.ExpiresAt, 0)
	if !now.Before(expires.Add(clockSkew)) {
		return store.Fragment{}, fmt.Errorf("richiesta scaduta")
	}
	if expires.After(now.Add(maxRequestLifetime)) {
		return store.Fragment{}, fmt.Errorf("scadenza troppo lontana")
	}
	frag, err := n.store.GetFragmentByGroup(env.GroupID)
	if err != nil {
		return store.Fragment{}, fmt.Errorf("gruppo sconosciuto")
	}
	if frag.IsLegacy() {
		return store.Fragment{}, fmt.Errorf("gruppo legacy")
	}
	var keys []ed25519.PublicKey
	for _, m := range frag.Members {
		if len(m.PubKey) == ed25519.PublicKeySize {
			keys = append(keys, ed25519.PublicKey(m.PubKey))
		}
	}
	// The owner may also gossip: it mutates its own fragment like anyone else.
	keys = append(keys, acceptedKeys(frag)...)
	if len(keys) == 0 {
		return store.Fragment{}, fmt.Errorf("roster privo di chiavi pubbliche")
	}
	if !n.nonces.accept(env.Nonce, env.ExpiresAt) {
		return store.Fragment{}, fmt.Errorf("nonce già usato o non valido")
	}
	if !mcrypto.VerifyRequest(keys, env.Signature, purpose, env.GroupID, env.Nonce, env.ExpiresAt, body) {
		return store.Fragment{}, fmt.Errorf("firma non valida")
	}
	return frag, nil
}

// authorizeDealer verifies a refresh update against the key of the specific
// roster position that claims to have sent it.
//
// Checking against the whole roster would be weaker in a way that matters
// here: any member could then contribute an update in another member's name,
// and since a round commits only when all N contributions are present, one
// member could impersonate an absent one and drive the round to completion on
// its own terms.
func (n *Node) authorizeDealer(env peer.SignedRequest, dealerIndex int, body []byte) error {
	if env.Purpose != peer.PurposeDelta {
		return fmt.Errorf("scopo della richiesta non corrispondente")
	}
	now := time.Now()
	expires := time.Unix(env.ExpiresAt, 0)
	if !now.Before(expires.Add(clockSkew)) {
		return fmt.Errorf("richiesta scaduta")
	}
	if expires.After(now.Add(maxRequestLifetime)) {
		return fmt.Errorf("scadenza troppo lontana")
	}
	frag, err := n.store.GetFragmentByGroup(env.GroupID)
	if err != nil {
		return fmt.Errorf("gruppo sconosciuto")
	}
	if dealerIndex < 0 || dealerIndex >= len(frag.Members) {
		return fmt.Errorf("posizione di dealer fuori dal roster")
	}
	pub := frag.Members[dealerIndex].PubKey
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("nessuna chiave pubblica per la posizione %d", dealerIndex)
	}
	if !n.nonces.accept(env.Nonce, env.ExpiresAt) {
		return fmt.Errorf("nonce già usato o non valido")
	}
	if !mcrypto.VerifyRequest([]ed25519.PublicKey{ed25519.PublicKey(pub)}, env.Signature,
		peer.PurposeDelta, env.GroupID, env.Nonce, env.ExpiresAt, body) {
		return fmt.Errorf("firma non valida per la posizione dichiarata")
	}
	return nil
}

// roundBytes is the canonical encoding of a refresh round number inside a
// signature preimage.
func roundBytes(round uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], round)
	return b[:]
}
