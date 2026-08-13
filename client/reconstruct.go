package client

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log"

	mcrypto "mutant-db/crypto"
	"mutant-db/peer"
	"mutant-db/store"
)

// maxCombinationAttempts caps the search below. Groups here are small
// (a handful of holders), so every subset is normally tried well within
// this bound; the cap exists only so a pathologically large group cannot
// turn a reconstruction into a combinatorial explosion.
const maxCombinationAttempts = 256

// Reconstruct fetches shares of a previously split secret and recombines
// them. Shares are addressed by stable group_id, so this works even if
// members have mutated (or been offline and mutated without this node's
// manifest ever hearing about it directly) since the manifest was last
// updated — that's the point of resolving by group membership + token
// rather than by a remembered pseudo-ID.
//
// Every candidate reconstruction is checked against the manifest's digest.
// This matters more than it looks: Shamir gives no way to tell a correct
// recombination from a wrong one — feed Combine a stale share, a corrupted
// one, or one a malicious holder doctored, and it returns different bytes
// with no error at all. Without this check the caller writes garbage to
// disk and reports success.
func (n *Node) Reconstruct(secretName string) ([]byte, error) {
	m, err := n.store.GetManifest(secretName)
	if err != nil {
		return nil, fmt.Errorf("client: nessun manifest locale per %q: %w", secretName, err)
	}

	var signer peer.Signer
	if !m.IsLegacy() {
		signer = n.Signer() // we own this group, so our identity is the authority
	} else {
		log.Printf("client: manifest %q ancora su autorizzazione a token condiviso — da migrare", secretName)
	}

	if m.Params.Scheme() == store.SchemeEncryptThenCode {
		mat := n.collectV2(m, signer)
		defer func() {
			for _, p := range mat.pieces {
				mcrypto.Wipe(p)
			}
			for _, k := range mat.keyShares {
				mcrypto.Wipe(k)
			}
		}()
		return assembleV2(mat, m.Threshold, m.Digest, m.GroupID)
	}

	shares := n.collectShares(m, signer)
	defer func() {
		for _, s := range shares {
			mcrypto.Wipe(s) // each share alone reveals nothing (Shamir), but no reason to let them linger
		}
	}()
	if len(shares) < m.Threshold {
		return nil, fmt.Errorf("client: solo %d/%d quote disponibili (soglia %d) — impossibile ricostruire", len(shares), m.Total, m.Threshold)
	}

	if len(m.Digest) == 0 {
		// Manifest written before digests existed: recombine, but say
		// plainly that the result is unverified.
		log.Printf("client: manifest %q privo di digest (creato da una versione precedente) — ricostruzione NON verificata", secretName)
		return mcrypto.Combine(shares[:m.Threshold])
	}

	secret, ok := combineVerified(shares, m.Threshold, m.Digest)
	if !ok {
		return nil, fmt.Errorf("client: ricostruzione di %q fallita la verifica d'integrità su %d quote raccolte — quote stantie, corrotte o manomesse da un detentore", secretName, len(shares))
	}
	return secret, nil
}

// collectShares gathers every share currently obtainable, not merely the
// first `threshold` of them. The surplus is what lets combineVerified
// route around a holder that returns a bad share.
//
// signer is nil only for legacy groups, which still authorize with the
// shared token; every group created after signatures exist passes one.
func (n *Node) collectShares(m store.Manifest, signer peer.Signer) []mcrypto.Share {
	shares := make([]mcrypto.Share, 0, len(m.Members))
	for _, member := range m.Members {
		if member.NodeID == n.NodeID {
			frag, err := n.store.GetFragmentByGroup(m.GroupID)
			if err != nil {
				log.Printf("client: quota locale mancante per il gruppo %s: %v", m.GroupID, err)
				continue
			}
			plain, err := mcrypto.Decrypt(frag.Key, frag.Ciphertext, []byte(frag.GroupID+":"+frag.PID))
			if err != nil {
				log.Printf("client: decifratura locale fallita: %v", err)
				continue
			}
			shares = append(shares, mcrypto.Share(plain))
			continue
		}
		var (
			resp peer.ShareResponse
			err  error
		)
		peerClient := n.peer.Pinned(member.PubKey)
		if signer != nil {
			resp, err = peerClient.FetchGroupShareSigned(member.Endpoint, m.GroupID, signer)
		} else {
			resp, err = peerClient.FetchGroupShare(member.Endpoint, m.GroupID, m.GroupToken)
		}
		if err != nil {
			log.Printf("client: quota di %s irraggiungibile (isolato/offline?), provo il prossimo: %v", member.NodeID, err)
			continue
		}
		shares = append(shares, mcrypto.Share(resp.Share))
	}
	return shares
}

// combineVerified tries subsets of `threshold` shares until one recombines
// to something matching digest. The first subset tried is the natural one
// (the first `threshold` collected), so the healthy case costs exactly one
// Combine; the search only does real work when a share is bad, which is
// precisely when giving up would be wrong.
func combineVerified(shares []mcrypto.Share, threshold int, digest []byte) ([]byte, bool) {
	attempts := 0
	var found []byte
	forEachCombination(len(shares), threshold, func(idx []int) bool {
		attempts++
		if attempts > maxCombinationAttempts {
			return false
		}
		subset := make([]mcrypto.Share, len(idx))
		for i, j := range idx {
			subset[i] = shares[j]
		}
		candidate, err := mcrypto.Combine(subset)
		if err != nil {
			return true // malformed subset, keep looking
		}
		sum := sha256.Sum256(candidate)
		if bytes.Equal(sum[:], digest) {
			found = candidate
			return false
		}
		mcrypto.Wipe(candidate)
		return true
	})
	return found, found != nil
}

// forEachCombination enumerates the k-subsets of [0,n) in lexicographic
// order, calling fn with each; fn returns false to stop the enumeration.
func forEachCombination(n, k int, fn func([]int) bool) {
	if k <= 0 || k > n {
		return
	}
	idx := make([]int, k)
	for i := range idx {
		idx[i] = i
	}
	for {
		if !fn(idx) {
			return
		}
		i := k - 1
		for i >= 0 && idx[i] == i+n-k {
			i--
		}
		if i < 0 {
			return
		}
		idx[i]++
		for j := i + 1; j < k; j++ {
			idx[j] = idx[j-1] + 1
		}
	}
}
