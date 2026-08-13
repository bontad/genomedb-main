package client

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"

	mcrypto "mutant-db/crypto"
	"mutant-db/peer"
	"mutant-db/store"
)

// keySharesOf reports every key-share generation this holder still has, each
// tagged with its epoch. Reporting the previous one alongside the current is
// what lets a reconstruction succeed even if a refresh reached only some of
// the holders.
func keySharesOf(f store.Fragment) []peer.KeyShareAt {
	var out []peer.KeyShareAt
	if len(f.KeyShare) > 0 {
		out = append(out, peer.KeyShareAt{Epoch: f.Params.KeyEpoch, Share: f.KeyShare})
	}
	if len(f.PrevKeyShare) > 0 {
		out = append(out, peer.KeyShareAt{Epoch: f.Params.PrevKeyEpoch, Share: f.PrevKeyShare})
	}
	return out
}

// peerParams converts stored layout parameters to their wire form.
func peerParams(p store.Params) peer.Params {
	return peer.Params{
		Version: p.Version, K: p.K, N: p.N,
		ChunkSize: p.ChunkSize, PayloadLen: p.PayloadLen, PieceIndex: p.PieceIndex,
		KeyEpoch: p.KeyEpoch, KeyCheck: p.KeyCheck,
	}
}

func storeParams(p peer.Params) store.Params {
	return store.Params{
		Version: p.Version, K: p.K, N: p.N,
		ChunkSize: p.ChunkSize, PayloadLen: p.PayloadLen, PieceIndex: p.PieceIndex,
		KeyEpoch: p.KeyEpoch, KeyCheck: p.KeyCheck,
	}
}

// authorizeLegacy handles the shared-token path, and refuses it in the two
// cases that would turn it into a hole:
//
//   - the fragment is NOT legacy: a group created with signature
//     authorization must never be reachable by presenting a token, or the
//     weaker scheme would silently remain available for everything.
//   - either token is empty: a fragment stored with no token would
//     otherwise be opened by a caller sending no token, since an empty
//     string compares equal to an empty string.
func (n *Node) authorizeLegacy(w http.ResponseWriter, r *http.Request) (store.Fragment, bool) {
	groupID := r.PathValue("group_id")
	token := r.Header.Get("X-Group-Token")
	frag, err := n.store.GetFragmentByGroup(groupID)
	if err != nil {
		denyOpaque(w)
		return store.Fragment{}, false
	}
	if !frag.IsLegacy() {
		log.Printf("[%s] autorizzazione a token rifiutata per il gruppo %s: il gruppo richiede una firma", n.NodeID, groupID)
		denyOpaque(w)
		return store.Fragment{}, false
	}
	if token == "" || frag.GroupToken == "" {
		denyOpaque(w)
		return store.Fragment{}, false
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(frag.GroupToken)) != 1 {
		denyOpaque(w)
		return store.Fragment{}, false
	}
	return frag, true
}

// applyNotice folds a verified rotation into local state. Shared by the
// signed and legacy notice handlers so both apply identical effects.
func (n *Node) applyNotice(w http.ResponseWriter, groupID, oldPID, newPID, newEndpoint string) {
	if err := n.store.UpdateSibling(groupID, oldPID, newPID, newEndpoint); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := n.store.UpdateManifestMember(groupID, oldPID, newPID, newEndpoint); err != nil && err != store.ErrNotFound {
		log.Printf("[%s] aggiornamento manifest fallito: %v", n.NodeID, err)
	}
	log.Printf("[%s] notifica di mutazione ricevuta: %s -> %s (gruppo %s)", n.NodeID, oldPID, newPID, groupID)
	w.WriteHeader(http.StatusNoContent)
}

// validateDelivery rejects a custody handoff that could never work before
// it reaches the database. Without this a peer can persist a fragment with
// a malformed key or nonsensical threshold, and the failure only surfaces
// much later — at the first mutation, or worse, at reconstruction time
// when the share is actually needed.
func validateDelivery(req peer.DeliverShareRequest) error {
	switch {
	case req.GroupID == "" || req.PID == "":
		return fmt.Errorf("group_id e pid sono obbligatori")
	case len(req.OwnerKey) == 0 && req.GroupToken == "":
		// One authority or the other must be present, or nothing could ever
		// authorize a fetch of this share.
		return fmt.Errorf("serve owner_key (via firmata) oppure group_token (legacy)")
	case len(req.OwnerKey) != 0 && len(req.OwnerKey) != ed25519.PublicKeySize:
		return fmt.Errorf("owner_key di %d byte, attesi %d", len(req.OwnerKey), ed25519.PublicKeySize)
	case len(req.RecoveryKey) != 0 && len(req.RecoveryKey) != ed25519.PublicKeySize:
		return fmt.Errorf("recovery_key di %d byte, attesi %d", len(req.RecoveryKey), ed25519.PublicKeySize)
	case len(req.OwnerKey) != 0 && len(req.RecoveryShare) == 0:
		// Without it this holder could never contribute to a recovery, and
		// the group would be unrecoverable after the owner's device is lost.
		return fmt.Errorf("recovery_share mancante su una consegna firmata")
	case len(req.Key) != mcrypto.KeySize:
		return fmt.Errorf("chiave di %d byte, attesi %d", len(req.Key), mcrypto.KeySize)
	case len(req.Ciphertext) == 0:
		return fmt.Errorf("ciphertext vuoto")
	case req.Threshold < 2:
		return fmt.Errorf("soglia %d non valida (minimo 2)", req.Threshold)
	case req.Total < req.Threshold || req.Total > 255:
		return fmt.Errorf("totale %d non valido per soglia %d", req.Total, req.Threshold)
	case len(req.Members) != req.Total:
		return fmt.Errorf("%d membri dichiarati ma totale è %d", len(req.Members), req.Total)
	}
	return nil
}

// groupToken returns this node's copy of a group's shared token, from
// whichever local record knows it: the fragment if this node holds a
// share, otherwise the manifest. Both are needed — a backup owner
// deliberately keeps no share of its own group (see client/backup.go) yet
// still owns the manifest and must accept its holders' mutation notices.
func (n *Node) groupToken(groupID string) (string, error) {
	if frag, err := n.store.GetFragmentByGroup(groupID); err == nil {
		return frag.GroupToken, nil
	}
	m, err := n.store.GetManifestByGroup(groupID)
	if err != nil {
		return "", err
	}
	return m.GroupToken, nil
}

// maxPeerBody bounds any single P2P request body. Without it an unrelated
// host that can merely reach this port can drive the node out of memory
// with one request, no credentials involved.
const maxPeerBody = 64 << 20 // 64 MiB

// decodePeerJSON reads a size-limited JSON body.
func decodePeerJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxPeerBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

// denyOpaque answers both "no such group" and "wrong token" identically.
// Distinguishing them would let an unauthenticated caller enumerate which
// groups a node holds simply by reading the status code.
func denyOpaque(w http.ResponseWriter) {
	http.Error(w, "gruppo sconosciuto o token non valido", http.StatusForbidden)
}

// PeerMux is the HTTP surface a node exposes to its siblings — the P2P
// layer the orchestrator never sees or touches.
func (n *Node) PeerMux() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /peer/deliver", func(w http.ResponseWriter, r *http.Request) {
		var req peer.DeliverShareRequest
		if !decodePeerJSON(w, r, &req) {
			return
		}
		if err := validateDelivery(req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		chainID, err := randomID(8)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := n.registerNewFragment(req.PID, chainID); err != nil {
			http.Error(w, "registrazione rotta fallita: "+err.Error(), http.StatusInternalServerError)
			return
		}
		members := make([]store.Member, len(req.Members))
		for i, m := range req.Members {
			// PubKey must survive this conversion: it is what lets this holder
			// later authenticate its siblings' gossip and refresh updates.
			members[i] = store.Member{PID: m.PID, NodeID: m.NodeID, Endpoint: m.Endpoint, PubKey: m.PubKey}
		}
		if err := n.store.PutFragment(store.Fragment{
			PID: req.PID, GroupID: req.GroupID, GroupToken: req.GroupToken, ChainID: chainID,
			Epoch: req.Epoch, Threshold: req.Threshold, Total: req.Total,
			Key: req.Key, Ciphertext: req.Ciphertext, Members: members,
			OwnerKey: req.OwnerKey, RecoveryKey: req.RecoveryKey, RecoveryShare: req.RecoveryShare,
			Label: req.Label, Kind: req.Kind, Digest: req.Digest,
			KeyShare: req.KeyShare, Params: storeParams(req.Params),
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("[%s] custodia ricevuta: pid=%s gruppo=%s (soglia %d/%d)", n.NodeID, req.PID, req.GroupID, req.Threshold, req.Total)
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /peer/ping", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /peer/identity", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(peer.IdentityResponse{NodeID: n.NodeID, PubKey: n.PublicKey()})
	})

	// ---- signed path ----------------------------------------------------

	mux.HandleFunc("POST /peer/group/{group_id}/share", func(w http.ResponseWriter, r *http.Request) {
		var env peer.SignedRequest
		if !decodePeerJSON(w, r, &env) {
			return
		}
		frag, err := n.authorizeGroup(env, peer.PurposeFetch, nil)
		if err != nil {
			log.Printf("[%s] fetch rifiutato per il gruppo %s: %v", n.NodeID, env.GroupID, err)
			denyOpaque(w)
			return
		}
		share, err := mcrypto.Decrypt(frag.Key, frag.Ciphertext, []byte(frag.GroupID+":"+frag.PID))
		if err != nil {
			http.Error(w, "decifratura locale fallita", http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(peer.ShareResponse{
			Share: share, Epoch: frag.Epoch,
			Params:    peerParams(frag.Params),
			KeyShares: keySharesOf(frag),
		})
		mcrypto.Wipe(share)
	})

	mux.HandleFunc("POST /peer/group/{group_id}/presence", func(w http.ResponseWriter, r *http.Request) {
		var env peer.SignedRequest
		if !decodePeerJSON(w, r, &env) {
			return
		}
		frag, err := n.authorizeGroup(env, peer.PurposePresence, nil)
		if err != nil {
			denyOpaque(w)
			return
		}
		json.NewEncoder(w).Encode(peer.PresenceResponse{Present: true, Epoch: frag.Epoch})
	})

	mux.HandleFunc("POST /peer/mutation-notice-signed", func(w http.ResponseWriter, r *http.Request) {
		var req peer.SignedNoticeRequest
		if !decodePeerJSON(w, r, &req) {
			return
		}
		// The signature covers exactly these bytes, so re-marshalling the
		// body here is what ties what was signed to what gets applied.
		raw, err := json.Marshal(req.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if _, err := n.authorizeMember(req.Request, raw); err != nil {
			log.Printf("[%s] notifica di mutazione rifiutata per il gruppo %s: %v", n.NodeID, req.Request.GroupID, err)
			denyOpaque(w)
			return
		}
		n.applyNotice(w, req.Request.GroupID, req.Body.OldPID, req.Body.NewPID, req.Body.NewEndpoint)
	})

	// ---- proactive refresh ----------------------------------------------

	mux.HandleFunc("POST /peer/group/{group_id}/refresh/prepare", func(w http.ResponseWriter, r *http.Request) {
		var req peer.RefreshPrepare
		if !decodePeerJSON(w, r, &req) {
			return
		}
		frag, err := n.authorizeGroup(req.Request, peer.PurposeRefresh, roundBytes(req.Round))
		if err != nil {
			log.Printf("[%s] rinfresco: prepare rifiutato per %s: %v", n.NodeID, req.Request.GroupID, err)
			denyOpaque(w)
			return
		}
		if req.Dealers != frag.Total {
			http.Error(w, "numero di dealer incoerente col roster", http.StatusBadRequest)
			return
		}
		// Open the round only. Dealing is a separate pass on purpose: a holder
		// that dealt immediately would push updates at siblings whose round is
		// not open yet, and they would rightly refuse them.
		n.refreshes.begin(frag.GroupID, req.Round, req.Dealers)
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /peer/group/{group_id}/refresh/deal", func(w http.ResponseWriter, r *http.Request) {
		var req peer.RefreshPrepare
		if !decodePeerJSON(w, r, &req) {
			return
		}
		frag, err := n.authorizeGroup(req.Request, peer.PurposeRefresh, roundBytes(req.Round))
		if err != nil {
			denyOpaque(w)
			return
		}
		if n.refreshes.get(frag.GroupID, req.Round) == nil {
			http.Error(w, "round non aperto", http.StatusConflict)
			return
		}
		if err := n.dealRefresh(frag, req.Round); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /peer/group/{group_id}/refresh/delta", func(w http.ResponseWriter, r *http.Request) {
		var req peer.RefreshDelta
		if !decodePeerJSON(w, r, &req) {
			return
		}
		// Signed by the DEALER and verified against THAT dealer's key, not
		// against any member's: this binds the claimed roster position to the
		// signature, so one member cannot contribute in another's name and the
		// coordinator cannot inject updates at all.
		body := append(roundBytes(req.Round), req.Delta...)
		if err := n.authorizeDealer(req.Request, req.DealerIndex, body); err != nil {
			log.Printf("[%s] rinfresco: delta dalla posizione %d rifiutato: %v", n.NodeID, req.DealerIndex, err)
			denyOpaque(w)
			return
		}
		if err := n.refreshes.addDelta(req.Request.GroupID, req.Round, req.DealerIndex, req.Delta); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /peer/group/{group_id}/refresh/status", func(w http.ResponseWriter, r *http.Request) {
		var req peer.RefreshPrepare
		if !decodePeerJSON(w, r, &req) {
			return
		}
		if _, err := n.authorizeGroup(req.Request, peer.PurposeRefresh, roundBytes(req.Round)); err != nil {
			denyOpaque(w)
			return
		}
		have, want, ok := n.refreshes.progress(req.Request.GroupID, req.Round)
		if !ok {
			http.Error(w, "round non aperto", http.StatusConflict)
			return
		}
		json.NewEncoder(w).Encode(peer.RefreshStatusResponse{
			Round: req.Round, Have: have, Want: want, Ready: have == want,
		})
	})

	mux.HandleFunc("POST /peer/group/{group_id}/refresh/decide", func(w http.ResponseWriter, r *http.Request) {
		var req peer.RefreshDecision
		if !decodePeerJSON(w, r, &req) {
			return
		}
		if _, err := n.authorizeGroup(req.Request, peer.PurposeRefresh, roundBytes(req.Round)); err != nil {
			denyOpaque(w)
			return
		}
		if !req.Commit {
			n.refreshes.drop(req.Request.GroupID)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := n.commitRefresh(req.Request.GroupID, req.Round); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /peer/group/{group_id}/retire", func(w http.ResponseWriter, r *http.Request) {
		var req peer.RetireRequest
		if !decodePeerJSON(w, r, &req) {
			return
		}
		groupID := r.PathValue("group_id")
		frag, err := n.store.GetFragmentByGroup(groupID)
		if err != nil {
			denyOpaque(w)
			return
		}
		// A legacy group has no owner key to verify against — and legacy
		// groups are exactly what a migration retires — so the token is the
		// only authority available for them.
		if frag.IsLegacy() {
			if req.GroupToken == "" || frag.GroupToken == "" ||
				subtle.ConstantTimeCompare([]byte(req.GroupToken), []byte(frag.GroupToken)) != 1 {
				denyOpaque(w)
				return
			}
		} else if _, err := n.authorizeGroup(req.Request, peer.PurposeRetire, nil); err != nil {
			denyOpaque(w)
			return
		}
		if err := n.store.DeleteFragment(frag.PID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("[%s] frammento ritirato su richiesta autorizzata: gruppo %s (pid %s)", n.NodeID, groupID, frag.PID)
		w.WriteHeader(http.StatusNoContent)
	})

	// ---- recovery, gated by an operator-opened window -------------------

	mux.HandleFunc("POST /peer/recovery/descriptors", func(w http.ResponseWriter, r *http.Request) {
		frags, err := n.ListLocalFragments()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := peer.DescriptorsResponse{}
		for _, f := range frags {
			if !n.recoveryApproved(f.GroupID) {
				continue
			}
			members := make([]peer.Member, len(f.Members))
			for i, m := range f.Members {
				members[i] = peer.Member{PID: m.PID, NodeID: m.NodeID, Endpoint: m.Endpoint, PubKey: m.PubKey}
			}
			out.Groups = append(out.Groups, peer.GroupDescriptor{
				GroupID: f.GroupID, Label: f.Label, Kind: f.Kind,
				Threshold: f.Threshold, Total: f.Total, Members: members,
				Digest: f.Digest, RecoveryKey: f.RecoveryKey, Legacy: f.IsLegacy(),
				Params: peerParams(f.Params),
			})
		}
		if len(out.Groups) == 0 {
			// Indistinguishable from "holds nothing": without an open window
			// this endpoint must not confirm that a group exists here.
			log.Printf("[%s] richiesta di descrittori senza finestra di approvazione aperta", n.NodeID)
		}
		json.NewEncoder(w).Encode(out)
	})

	mux.HandleFunc("POST /peer/group/{group_id}/recovery-share", func(w http.ResponseWriter, r *http.Request) {
		groupID := r.PathValue("group_id")
		if !n.recoveryApproved(groupID) {
			log.Printf("[%s] frammento di recupero NEGATO per %s: nessuna finestra di approvazione aperta", n.NodeID, groupID)
			denyOpaque(w)
			return
		}
		frag, err := n.store.GetFragmentByGroup(groupID)
		if err != nil || len(frag.RecoveryShare) == 0 {
			denyOpaque(w)
			return
		}
		log.Printf("[%s] *** frammento di recupero CONSEGNATO per il gruppo %s (finestra approvata dall'operatore) ***", n.NodeID, groupID)
		json.NewEncoder(w).Encode(peer.RecoveryShareResponse{GroupID: groupID, Share: frag.RecoveryShare})
	})

	// ---- legacy token path ----------------------------------------------
	//
	// Kept only so groups delivered before signatures existed stay
	// recoverable. authorizeLegacy is what stops it from being a second
	// way in for everything else.

	mux.HandleFunc("GET /peer/group/{group_id}/status", func(w http.ResponseWriter, r *http.Request) {
		frag, ok := n.authorizeLegacy(w, r)
		if !ok {
			return
		}
		json.NewEncoder(w).Encode(peer.PresenceResponse{Present: true, Epoch: frag.Epoch})
	})

	mux.HandleFunc("GET /peer/group/{group_id}", func(w http.ResponseWriter, r *http.Request) {
		frag, ok := n.authorizeLegacy(w, r)
		if !ok {
			return
		}
		share, err := mcrypto.Decrypt(frag.Key, frag.Ciphertext, []byte(frag.GroupID+":"+frag.PID))
		if err != nil {
			http.Error(w, "decifratura locale fallita", http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(peer.ShareResponse{
			Share: share, Epoch: frag.Epoch,
			Params:    peerParams(frag.Params),
			KeyShares: keySharesOf(frag),
		})
		mcrypto.Wipe(share)
	})

	mux.HandleFunc("POST /peer/mutation-notice", func(w http.ResponseWriter, r *http.Request) {
		var req peer.MutationNoticeRequest
		if !decodePeerJSON(w, r, &req) {
			return
		}
		// A mutation notice rewrites which endpoint answers for a member,
		// so it must prove group membership exactly like the fetch/status
		// handlers do — otherwise anyone able to reach this port could
		// redirect a member to a host they control.
		expected, err := n.groupToken(req.GroupID)
		if err != nil {
			denyOpaque(w)
			return
		}
		if expected == "" || req.GroupToken == "" {
			denyOpaque(w)
			return
		}
		if subtle.ConstantTimeCompare([]byte(req.GroupToken), []byte(expected)) != 1 {
			denyOpaque(w)
			return
		}
		n.applyNotice(w, req.GroupID, req.OldPID, req.NewPID, req.NewEndpoint)
	})

	return mux
}
