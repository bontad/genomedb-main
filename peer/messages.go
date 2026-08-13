// Package peer defines the P2P protocol spoken directly between
// Client-Nodes that share a secret — the layer the orchestrator never
// sees. Where protocol.OrchestratorClient carries pseudonyms and routing,
// this layer carries the real grouping (which pseudo-IDs together
// reconstruct which secret) and is authenticated by a per-group token
// established only among the cooperating peers at split time.
//
// In production the transport under this would be mutually authenticated
// (device-attested mTLS) rather than the plain localhost HTTP used here
// for the demo — that swap doesn't change any message shape below.
package peer

// Member describes one sibling holder of a share in the same group.
// PubKey is the sibling's long-term identity key, so members can
// authenticate each other's gossip without any shared secret existing
// anywhere in the group.
type Member struct {
	PID      string `json:"pid"`
	NodeID   string `json:"node_id"`
	Endpoint string `json:"endpoint"`
	PubKey   []byte `json:"pubkey,omitempty"`
}

// SignedRequest authorizes an operation on a group. It replaces the shared
// group token, and the difference is the whole point: a token is a secret
// every holder must possess, so holding a share used to imply the ability
// to demand everyone else's. A signature is verified against a public key,
// so a holder can check who is asking without gaining any ability to ask.
//
// Signature covers domain, purpose, group, nonce, expiry and a hash of the
// request body — see crypto.RequestPreimage.
type SignedRequest struct {
	GroupID   string `json:"group_id"`
	Purpose   string `json:"purpose"`
	Nonce     []byte `json:"nonce"`
	ExpiresAt int64  `json:"expires_at"`
	Signature []byte `json:"signature"`
}

// Purposes accepted in SignedRequest.Purpose.
const (
	PurposeFetch       = "fetch"
	PurposePresence    = "presence"
	PurposeNotice      = "notice"
	PurposeDescriptors = "descriptors"
	PurposeRecovery    = "recovery-share"
	PurposeRefresh     = "refresh"
	PurposeDelta       = "refresh-delta"
	PurposeRetire      = "retire"
)

// NoticeBody is the part of a mutation notice the signature commits to.
// Kept separate from the envelope so the bytes being signed are exactly the
// bytes being acted on, with no ambiguity about which fields were covered.
type NoticeBody struct {
	OldPID      string `json:"old_pid"`
	NewPID      string `json:"new_pid"`
	NewEndpoint string `json:"new_endpoint"`
	Epoch       uint64 `json:"epoch"`
}

// SignedNoticeRequest is a mutation notice authenticated by the mutating
// member itself, verified against the roster the owner distributed.
type SignedNoticeRequest struct {
	Request SignedRequest `json:"request"`
	Body    NoticeBody    `json:"body"`
}

// GroupDescriptor is what a holder can tell an authorized caller about a
// group it keeps: everything needed to drive a recovery, and nothing about
// the content. Recovery needs this because the manifest lived on the device
// that was lost — the holders are the only remaining record of who holds
// what.
type GroupDescriptor struct {
	GroupID     string   `json:"group_id"`
	Label       string   `json:"label"`
	Kind        string   `json:"kind"`
	Threshold   int      `json:"threshold"`
	Total       int      `json:"total"`
	Members     []Member `json:"members"`
	Digest      []byte   `json:"digest"`
	RecoveryKey []byte   `json:"recovery_key"`
	Legacy      bool     `json:"legacy"` // delivered before signatures existed
	Params      Params   `json:"params,omitempty"`
}

// DescriptorsResponse answers a descriptor listing.
type DescriptorsResponse struct {
	Groups []GroupDescriptor `json:"groups"`
}

// RecoveryShareResponse hands over this holder's fragment of the group's
// recovery seed. Serving it requires a human on the holder's side to have
// opened an approval window (see Node.ApproveRecovery): the caller cannot
// yet prove anything, since the credential it is trying to reassemble is
// precisely what it lacks.
type RecoveryShareResponse struct {
	GroupID string `json:"group_id"`
	Share   []byte `json:"share"`
}

// DeliverShareRequest is pushed by the owning node to each peer at split
// time: "here is your share of group G, and here is who your siblings
// are." GroupToken is the shared secret that lets this group's members
// recognize each other on later calls without the orchestrator's help.
//
// Key is the one point in the whole system where a symmetric key
// legitimately crosses the wire: handing a peer custody of a share means
// handing it the ability to decrypt/re-encrypt it. In production this
// call is over a mutually-attested, encrypted channel; the demo sends it
// over plain localhost HTTP. The instant the receiving node accepts
// custody it re-seals Key under its own hardware-bound storage key
// (store.PutFragment) and independently starts its own ratchet and its
// own cold-mutation hash chain — the sender has no further say over it.
type DeliverShareRequest struct {
	GroupID    string   `json:"group_id"`
	GroupToken string   `json:"group_token"` // legacy: empty on deliveries that carry OwnerKey
	PID        string   `json:"pid"`
	Epoch      uint64   `json:"epoch"`
	Threshold  int      `json:"threshold"`
	Total      int      `json:"total"`
	Key        []byte   `json:"key"` // one-time custody handoff; see doc comment above
	Ciphertext []byte   `json:"ciphertext"`
	Members    []Member `json:"members"`

	// Label and Kind let a holder answer a descriptor listing during a
	// recovery. The holder learns the human name of what it keeps — a
	// deliberate, small disclosure: without it, a recovery on a replacement
	// device could not tell the user which backup it is about to restore.
	Label string `json:"label,omitempty"`
	Kind  string `json:"kind,omitempty"`

	// Digest is the owner's SHA-256 of the plaintext, carried so a recovery
	// driven entirely from holder-supplied descriptors can still verify what
	// it reassembles.
	Digest []byte `json:"digest,omitempty"`

	// OwnerKey and RecoveryKey are the two public keys authorized to ask
	// this holder for its share. Their presence is what marks a delivery as
	// post-token; a delivery without OwnerKey is treated as legacy and stays
	// on the shared-token path.
	OwnerKey    []byte `json:"owner_key,omitempty"`
	RecoveryKey []byte `json:"recovery_key,omitempty"`

	// Params describes the group's layout. Under the encrypt-then-code
	// scheme Ciphertext holds an erasure-coded piece of the encrypted
	// payload rather than a Shamir share of the plaintext, and KeyShare
	// holds this holder's share of the payload key. Neither is worth
	// anything without threshold-many of the other.
	Params   Params `json:"params,omitempty"`
	KeyShare []byte `json:"key_share,omitempty"`

	// RecoveryShare is this holder's Shamir fragment of the group's recovery
	// seed. Threshold fragments rebuild the recovery key, so the set of
	// parties able to authorize a recovery is exactly the set already able
	// to recombine the secret — no shortcut is introduced.
	RecoveryShare []byte `json:"recovery_share,omitempty"`
}

// MutationNoticeRequest is peer-to-peer gossip: "my pseudonym for group G
// changed from OldPID to NewPID, now served at NewEndpoint." This is how
// the group's map stays in sync without the orchestrator ever learning
// that OldPID and NewPID belong to the same secret.
type MutationNoticeRequest struct {
	GroupID    string `json:"group_id"`
	GroupToken string `json:"group_token"`
	OldPID     string `json:"old_pid"`
	NewPID     string `json:"new_pid"`
	NewEndpoint string `json:"new_endpoint"`
	Epoch      uint64 `json:"epoch"`
}

// IdentityResponse states which public key a node signs with. Fetched by an
// owner while assembling a group's roster, so members can later
// authenticate each other's gossip.
//
// This is trust-on-first-use over the tunnel: nothing yet proves the key
// belongs to the device the user believes it does. Attested mutual TLS is
// what replaces this hop with a real binding.
type IdentityResponse struct {
	NodeID string `json:"node_id"`
	PubKey []byte `json:"pubkey"`
}

// PresenceResponse answers a status check without ever decrypting or
// revealing the share itself — used by SelfHeal to count live holders
// cheaply, reserving the actual (more expensive, more sensitive) fetch
// for when a re-share is genuinely needed.
type PresenceResponse struct {
	Present bool   `json:"present"`
	Epoch   uint64 `json:"epoch"`
}

// ShareResponse answers a fetch during reconstruction with the already
// decrypted Shamir share (see peer.Client.FetchGroupShare for why the key
// itself never needs to cross the wire here: possession of GroupToken is
// what authorizes seeing this one share's plaintext).
type ShareResponse struct {
	Share []byte `json:"share"`
	Epoch uint64 `json:"epoch"`

	// Under the encrypt-then-code scheme Share carries the erasure-coded
	// piece, and these say which piece it is and hand over this holder's
	// shares of the payload key. Empty for the legacy scheme.
	Params Params `json:"params,omitempty"`

	// KeyShares carries every generation this holder still has, each tagged
	// with its epoch. Shares from different epochs sit on different
	// polynomials and must not be mixed, so the assembler groups by epoch —
	// which is also what lets a partially applied refresh still reconstruct.
	KeyShares []KeyShareAt `json:"key_shares,omitempty"`
}

// KeyShareAt is one generation of a holder's key share.
type KeyShareAt struct {
	Epoch uint64 `json:"epoch"`
	Share []byte `json:"share"`
}

// RefreshPrepare opens a proactive-refresh round. Signed by the group's
// authority (owner or recovery key).
//
// The round is coordinated but the coordinator never sees a share: its job is
// only to agree on WHO is dealing, so that every holder ends up adding the
// same set of updates. Holders that add different sets would land on
// different polynomials, which is the one way this protocol can lose data.
type RefreshPrepare struct {
	Request SignedRequest `json:"request"`
	Round   uint64        `json:"round"`
	Dealers int           `json:"dealers"` // how many contributions to expect: every member
}

// RefreshDelta is one dealer's update destined for one holder, signed by the
// dealer and verified against that dealer's own key in the roster.
//
// Dealers are named by ROSTER POSITION, not by node id. Node ids are not
// reliable identifiers across the group — a mesh holder is known to its owner
// by whatever local nickname the user typed — whereas the position is already
// what fixes each holder's x-coordinate in the sharing, so it is the only
// identifier both sides are guaranteed to agree on.
type RefreshDelta struct {
	Request     SignedRequest `json:"request"`
	Round       uint64        `json:"round"`
	DealerIndex int           `json:"dealer_index"`
	Delta       []byte        `json:"delta"` // a scalar share of zero
}

// RefreshStatusResponse reports how far a holder has got in a round.
type RefreshStatusResponse struct {
	Round uint64 `json:"round"`
	Have  int    `json:"have"`
	Want  int    `json:"want"`
	Ready bool   `json:"ready"`
}

// RefreshDecision commits or aborts a round.
type RefreshDecision struct {
	Request SignedRequest `json:"request"`
	Round   uint64        `json:"round"`
	Commit  bool          `json:"commit"`
}

// RetireRequest asks a holder to delete a fragment whose group has been
// migrated to a newer scheme. Authorized by signature for a signed group, or
// by the shared token for a legacy one — a legacy group has no owner key to
// verify against, and those are exactly the groups being retired.
type RetireRequest struct {
	Request    SignedRequest `json:"request"`
	GroupID    string        `json:"group_id"`
	GroupToken string        `json:"group_token,omitempty"`
}

// Params mirrors store.Params on the wire; see DeliverShareRequest.Params.
type Params struct {
	Version    int    `json:"version"`
	K          int    `json:"k,omitempty"`
	N          int    `json:"n,omitempty"`
	ChunkSize  int    `json:"chunk_size,omitempty"`
	PayloadLen int    `json:"payload_len,omitempty"`
	PieceIndex int    `json:"piece_index,omitempty"`
	KeyEpoch   uint64 `json:"key_epoch,omitempty"`
	KeyCheck   []byte `json:"key_check,omitempty"`
}
