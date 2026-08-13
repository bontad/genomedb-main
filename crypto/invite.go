package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// inviteDomain separates invite signatures from every other signature an
// admin key might produce, same reasoning as requestDomain.
const inviteDomain = "mutant-db/invite/v1"

// Invite authorizes exactly one identity key to register under exactly one
// node_id with an orchestrator, until it expires. Signed by the deployment's
// admin key — in practice, the identity key of whichever node the family or
// operator set up first, reused as the root of trust for the whole circle
// rather than introducing a second secret to manage.
//
// Unlike a peer-layer SignedRequest, an invite is NOT nonce-tracked: the same
// device presents the same invite on every restart, and a device that
// restarts must still be able to register. What bounds its lifetime is
// ExpiresAt, not one-time use.
type Invite struct {
	NodeID    string
	PubKey    []byte
	IssuedAt  int64
	ExpiresAt int64
	Signature []byte
}

// InvitePreimage is the exact digest an invite's signature covers. Binding
// NodeID and PubKey together is what stops an invite issued for one device
// from being replayed to register a different one: the registering node must
// separately prove possession of PubKey's private key (see SignRequest with
// purpose "register"), so the two checks together pin both "which name" and
// "which key" to the admin's original intent.
func InvitePreimage(nodeID string, pubKey []byte, issuedAt, expiresAt int64) []byte {
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	field([]byte(inviteDomain))
	field([]byte(nodeID))
	field(pubKey)
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(issuedAt))
	field(t[:])
	binary.BigEndian.PutUint64(t[:], uint64(expiresAt))
	field(t[:])
	return h.Sum(nil)
}

// SignInvite issues an invite as the admin.
func SignInvite(adminKey ed25519.PrivateKey, nodeID string, pubKey []byte, issuedAt, expiresAt int64) []byte {
	return ed25519.Sign(adminKey, InvitePreimage(nodeID, pubKey, issuedAt, expiresAt))
}

// VerifyInvite checks an invite against any of the accepted admin keys —
// a deployment may have more than one device able to invite others, exactly
// like a group accepts both its owner's key and its recovery key.
func VerifyInvite(accepted []ed25519.PublicKey, inv Invite, now int64) error {
	if inv.ExpiresAt <= inv.IssuedAt {
		return errors.New("crypto: invito con finestra di validità non valida")
	}
	if now >= inv.ExpiresAt {
		return errors.New("crypto: invito scaduto")
	}
	if len(inv.PubKey) != ed25519.PublicKeySize {
		return errors.New("crypto: chiave pubblica dell'invito malformata")
	}
	preimage := InvitePreimage(inv.NodeID, inv.PubKey, inv.IssuedAt, inv.ExpiresAt)
	for _, admin := range accepted {
		if len(admin) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(admin, preimage, inv.Signature) {
			return nil
		}
	}
	return errors.New("crypto: invito non firmato da alcuna chiave amministratrice riconosciuta")
}
