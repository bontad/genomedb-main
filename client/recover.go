package client

import (
	"fmt"
	"log"

	mcrypto "mutant-db/crypto"
	"mutant-db/peer"
	"mutant-db/store"
)

// DiscoverGroups asks one holder what groups it keeps. This is the entry
// point for a recovery on a replacement device: the manifest that would
// normally answer "which groups exist, and who holds them" lived on the
// device that was lost, so the holders are the only remaining record.
//
// The holder serves this only inside an approval window its operator opened
// (Node.ApproveRecovery) — in practice, the person recovering calls the
// person holding.
func (n *Node) DiscoverGroups(holderEndpoint string) ([]peer.GroupDescriptor, error) {
	resp, err := n.peer.ListDescriptors(holderEndpoint)
	if err != nil {
		return nil, fmt.Errorf("client: %s non ha fornito descrittori (finestra di approvazione aperta?): %w", holderEndpoint, err)
	}
	return resp.Groups, nil
}

// RecoverGroup rebuilds a payload on a device that holds none of the
// original material: no manifest, no owner key, no share.
//
// It works in two threshold-gated steps, and both use the SAME threshold
// that protects the payload — so recovery introduces no shortcut around the
// security model. Fewer than `threshold` cooperating holders yields nothing;
// `threshold` or more yields the payload, which is exactly what the group's
// parameters promise.
//
//  1. Collect `threshold` fragments of the recovery seed and reassemble the
//     recovery signing key.
//  2. Use that key to authorize ordinary share fetches, then recombine and
//     verify against the digest the holders reported.
func (n *Node) RecoverGroup(d peer.GroupDescriptor) ([]byte, error) {
	if d.Legacy {
		return nil, fmt.Errorf("client: il gruppo %s è legacy (autorizzato a token) e non ha materiale di recupero", d.GroupID)
	}
	if d.Threshold < 2 || len(d.Members) < d.Threshold {
		return nil, fmt.Errorf("client: descrittore incoerente per %s (soglia %d, %d membri)", d.GroupID, d.Threshold, len(d.Members))
	}

	seed, err := n.reassembleRecoverySeed(d)
	if err != nil {
		return nil, err
	}
	defer mcrypto.Wipe(seed)

	signer, err := RecoverySigner(seed)
	if err != nil {
		return nil, err
	}

	// The descriptor is the only description of the group available here, so
	// it also carries the layout: which scheme, and for encrypt-then-code the
	// erasure parameters needed to put the ciphertext back together.
	if d.Params.Version == store.SchemeEncryptThenCode {
		return n.recoverV2(d, signer)
	}

	shares := make([]mcrypto.Share, 0, len(d.Members))
	defer func() {
		for _, s := range shares {
			mcrypto.Wipe(s)
		}
	}()
	for _, m := range d.Members {
		// m.PubKey came from the descriptor a holder already reported, not
		// from thin air: pinning against it here means a compromised or
		// spoofed network path can no longer substitute a different answer
		// for a member this recovery already knows the real identity of.
		resp, err := n.peer.Pinned(m.PubKey).FetchGroupShareSigned(m.Endpoint, d.GroupID, signer)
		if err != nil {
			log.Printf("client: recupero — quota di %s non ottenuta: %v", m.NodeID, err)
			continue
		}
		shares = append(shares, mcrypto.Share(resp.Share))
	}
	if len(shares) < d.Threshold {
		return nil, fmt.Errorf("client: raccolte %d quote su una soglia di %d — recupero impossibile", len(shares), d.Threshold)
	}

	if len(d.Digest) == 0 {
		log.Printf("client: recupero di %s senza digest — risultato NON verificato", d.GroupID)
		return mcrypto.Combine(shares[:d.Threshold])
	}
	payload, ok := combineVerified(shares, d.Threshold, d.Digest)
	if !ok {
		return nil, fmt.Errorf("client: il recupero di %s non supera la verifica d'integrità sulle %d quote raccolte", d.GroupID, len(shares))
	}
	return payload, nil
}

// recoverV2 gathers pieces and key shares from the holders and reassembles
// the payload. Note what a single cooperating holder contributes: one piece
// of ciphertext and one key share, neither of which means anything alone.
func (n *Node) recoverV2(d peer.GroupDescriptor, signer peer.Signer) ([]byte, error) {
	mat := v2Material{
		pieces: make(map[int][]byte),
		params: store.Params{
			Version: d.Params.Version, K: d.Params.K, N: d.Params.N,
			ChunkSize: d.Params.ChunkSize, PayloadLen: d.Params.PayloadLen,
		},
	}
	defer func() {
		for _, p := range mat.pieces {
			mcrypto.Wipe(p)
		}
		for _, k := range mat.keyShares {
			mcrypto.Wipe(k)
		}
	}()
	for _, m := range d.Members {
		resp, err := n.peer.Pinned(m.PubKey).FetchGroupShareSigned(m.Endpoint, d.GroupID, signer)
		if err != nil {
			log.Printf("client: recupero — pezzo di %s non ottenuto: %v", m.NodeID, err)
			continue
		}
		mat.pieces[resp.Params.PieceIndex] = resp.Share
		for _, ks := range resp.KeyShares {
			mat.addKeyShare(ks.Share, ks.Epoch)
		}
	}
	return assembleV2(mat, d.Threshold, d.Digest, d.GroupID)
}

// reassembleRecoverySeed gathers recovery-seed fragments from the holders
// until it has enough to interpolate the seed back.
//
// Shamir cannot report a wrong reconstruction, so the result is checked
// against the recovery public key the holders reported: if the reassembled
// seed derives that key, the fragments were right. This is the same
// "verify, don't assume" rule the payload path follows, applied to a key
// instead of a payload.
func (n *Node) reassembleRecoverySeed(d peer.GroupDescriptor) ([]byte, error) {
	fragments := make([]mcrypto.Share, 0, len(d.Members))
	defer func() {
		for _, f := range fragments {
			mcrypto.Wipe(f)
		}
	}()
	for _, m := range d.Members {
		resp, err := n.peer.Pinned(m.PubKey).FetchRecoveryShare(m.Endpoint, d.GroupID)
		if err != nil {
			log.Printf("client: recupero — %s non ha fornito il frammento di recupero (finestra aperta?): %v", m.NodeID, err)
			continue
		}
		if len(resp.Share) == 0 {
			continue
		}
		fragments = append(fragments, mcrypto.Share(resp.Share))
	}
	if len(fragments) < d.Threshold {
		return nil, fmt.Errorf("client: raccolti %d frammenti di recupero su una soglia di %d — chiedi ad altri detentori di aprire la finestra di approvazione", len(fragments), d.Threshold)
	}

	var seed []byte
	found := false
	forEachCombination(len(fragments), d.Threshold, func(idx []int) bool {
		subset := make([]mcrypto.Share, len(idx))
		for i, j := range idx {
			subset[i] = fragments[j]
		}
		candidate, err := mcrypto.Combine(subset)
		if err != nil {
			return true
		}
		if mcrypto.SeedMatchesPublic(candidate, d.RecoveryKey) {
			seed = candidate
			found = true
			return false
		}
		mcrypto.Wipe(candidate)
		return true
	})
	if !found {
		return nil, fmt.Errorf("client: i frammenti raccolti non ricostruiscono la chiave di recupero attesa per %s", d.GroupID)
	}
	return seed, nil
}

