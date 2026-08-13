package client

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log"
	"sort"

	mcrypto "mutant-db/crypto"
	"mutant-db/peer"
	"mutant-db/store"
)

// distributeV2 implements the encrypt-then-code scheme.
//
// The payload is encrypted once under a fresh key, the ciphertext is
// erasure-coded, and only the 32-byte key is shared with Shamir. Three things
// follow from that ordering, and they are the reason for the whole change:
//
//   - Each holder stores payload/k bytes instead of the whole payload, so a
//     backup costs n/k rather than n.
//   - A piece is ciphertext. Even every piece together reveals nothing
//     without threshold-many key shares, so the erasure code carries no
//     secrecy burden and can be efficient.
//   - Refreshing the sharing later means refreshing 32-byte key shares, not
//     re-splitting the payload — which is what lets a proactive refresh run
//     without ever reassembling the secret anywhere.
func (n *Node) distributeV2(label, kind string, data []byte, threshold, total int, holders []candidate, keepFirstLocally bool) error {
	return n.distributeAs(label, label, kind, data, threshold, total, holders, keepFirstLocally)
}

// distributeAs is distributeV2 with the local manifest recorded under a name
// of its own. Only the migration uses that: it needs the replacement written
// somewhere provable before the name that points at the legacy group is
// overwritten.
func (n *Node) distributeAs(manifestName, label, kind string, data []byte, threshold, total int, holders []candidate, keepFirstLocally bool) error {
	if total < 2 || threshold < 2 || threshold > total {
		return fmt.Errorf("client: parametri incoerenti (soglia %d, totale %d)", threshold, total)
	}
	if len(holders) != total {
		return fmt.Errorf("client: %d detentori per un totale di %d", len(holders), total)
	}

	coder, err := mcrypto.NewCoder(threshold, total)
	if err != nil {
		return fmt.Errorf("client: codice a cancellazione: %w", err)
	}

	// The payload key exists only as shares from here on: the scalar is
	// wiped before the first piece leaves this machine.
	scalar, err := mcrypto.NewScalar()
	if err != nil {
		return err
	}
	payloadKey, err := mcrypto.DeriveKeyFromScalar(scalar)
	if err != nil {
		mcrypto.Wipe(scalar)
		return err
	}
	keyShares, err := mcrypto.SplitScalar(scalar, total, threshold)
	mcrypto.Wipe(scalar)
	if err != nil {
		return fmt.Errorf("client: condivisione della chiave: %w", err)
	}

	groupID, err := randomID(16)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	// Compute the commitment BEFORE wiping the key: it is the only thing that
	// will later allow a refresh to be verified without the payload.
	keyCheck := mcrypto.KeyCheck(payloadKey)
	sealed, err := mcrypto.SealStream(payloadKey, data, groupID)
	mcrypto.Wipe(payloadKey)
	if err != nil {
		return fmt.Errorf("client: cifratura del payload: %w", err)
	}

	keys, err := n.mintGroupKeys(total, threshold)
	if err != nil {
		return err
	}

	// PayloadLen is the PLAINTEXT length. The sealed length follows from it
	// (crypto.SealedLen) whereas the reverse needs inverting the per-chunk
	// overhead, so storing the plaintext length keeps both directions cheap.
	params := store.Params{
		Version: store.SchemeEncryptThenCode, K: threshold, N: total,
		ChunkSize: mcrypto.ChunkSize, PayloadLen: len(data),
		KeyEpoch: 1, KeyCheck: keyCheck,
	}

	pids := make([]string, total)
	for i := range pids {
		pid, err := randomID(16)
		if err != nil {
			return err
		}
		pids[i] = pid
	}
	members := make([]store.Member, total)
	peerMembers := make([]peer.Member, total)
	for i, h := range holders {
		members[i] = store.Member{PID: pids[i], NodeID: h.NodeID, Endpoint: h.Endpoint, PubKey: h.PubKey}
		peerMembers[i] = peer.Member{PID: pids[i], NodeID: h.NodeID, Endpoint: h.Endpoint, PubKey: h.PubKey}
	}

	for i, h := range holders {
		// One piece at a time: materialising all n would hold n/k times the
		// ciphertext in memory, which is the cost this scheme removes.
		piece, err := coder.Piece(i, sealed)
		if err != nil {
			return err
		}
		holderParams := params
		holderParams.PieceIndex = i

		atRestKey := make([]byte, mcrypto.KeySize)
		if _, err := rand.Read(atRestKey); err != nil {
			return err
		}
		aad := []byte(groupID + ":" + pids[i])
		wrapped, err := mcrypto.Encrypt(atRestKey, piece, aad)
		if err != nil {
			return err
		}

		if i == 0 && keepFirstLocally {
			chainID, err := randomID(8)
			if err != nil {
				return err
			}
			if _, err := n.registerNewFragment(pids[i], chainID); err != nil {
				return err
			}
			err = n.store.PutFragment(store.Fragment{
				PID: pids[i], GroupID: groupID, ChainID: chainID,
				Epoch: 0, Threshold: threshold, Total: total,
				Key: atRestKey, Ciphertext: wrapped, Members: members,
				OwnerKey: keys.OwnerKey, RecoveryKey: keys.RecoveryKey,
				RecoveryShare: keys.RecoveryShares[i], KeyShare: keyShares[i],
				Label: label, Kind: kind, Digest: digest[:], Params: holderParams,
			})
			mcrypto.Wipe(atRestKey)
			if err != nil {
				return err
			}
			continue
		}

		err = n.peer.Pinned(h.PubKey).DeliverShare(h.Endpoint, peer.DeliverShareRequest{
			GroupID: groupID, PID: pids[i], Epoch: 0,
			Threshold: threshold, Total: total, Key: atRestKey, Ciphertext: wrapped,
			Members: peerMembers, Label: label, Kind: kind, Digest: digest[:],
			OwnerKey: keys.OwnerKey, RecoveryKey: keys.RecoveryKey,
			RecoveryShare: keys.RecoveryShares[i],
			KeyShare:      keyShares[i],
			Params:        peerParams(holderParams),
		})
		mcrypto.Wipe(atRestKey)
		if err != nil {
			return fmt.Errorf("client: consegna del pezzo a %s fallita: %w", h.NodeID, err)
		}
	}
	for i := range keyShares {
		mcrypto.Wipe(keyShares[i])
	}
	for _, s := range keys.RecoveryShares {
		mcrypto.Wipe(s)
	}

	log.Printf("[%s] %s %q: %d pezzi da %d byte (payload %d byte, soglia %d) — costo totale %d byte invece di %d",
		n.NodeID, kind, label, total, coder.PieceLen(len(sealed)), len(data), threshold,
		coder.PieceLen(len(sealed))*total, len(data)*total)

	return n.store.PutManifest(store.Manifest{
		SecretName: manifestName, Kind: kind, GroupID: groupID,
		Threshold: threshold, Total: total, Members: members, Digest: digest[:],
		OwnerKey: keys.OwnerKey, RecoveryKey: keys.RecoveryKey, Params: params,
	})
}

// collectV2 gathers pieces and key shares from the holders of a v2 group.
// keyEpochs runs parallel to keyShares: a share is only meaningful alongside
// others from the same epoch, so the epoch must survive collection.
type v2Material struct {
	pieces    map[int][]byte
	keyShares [][]byte
	keyEpochs []uint64
	params    store.Params
}

func (m *v2Material) addKeyShare(share []byte, epoch uint64) {
	if len(share) == 0 {
		return
	}
	m.keyShares = append(m.keyShares, share)
	m.keyEpochs = append(m.keyEpochs, epoch)
}

// groupSharesByEpoch buckets collected shares so that only same-polynomial
// shares are ever combined.
func groupSharesByEpoch(shares [][]byte, epochs []uint64) map[uint64][][]byte {
	out := make(map[uint64][][]byte)
	for i, s := range shares {
		var e uint64
		if i < len(epochs) {
			e = epochs[i]
		}
		out[e] = append(out[e], s)
	}
	return out
}

// latestEpochWithQuorum picks the newest epoch that has enough shares to
// interpolate. Newest first is the right preference: after a refresh the older
// generation is still present and would also work, but continuing to use it
// would defeat the refresh.
func latestEpochWithQuorum(groups map[uint64][][]byte, threshold int) uint64 {
	var best uint64
	found := false
	for epoch, shares := range groups {
		if len(shares) < threshold {
			continue
		}
		if !found || epoch > best {
			best, found = epoch, true
		}
	}
	return best
}

func (n *Node) collectV2(m store.Manifest, signer peer.Signer) v2Material {
	out := v2Material{pieces: make(map[int][]byte), params: m.Params}
	for _, member := range m.Members {
		if member.NodeID == n.NodeID {
			frag, err := n.store.GetFragmentByGroup(m.GroupID)
			if err != nil {
				continue
			}
			piece, err := mcrypto.Decrypt(frag.Key, frag.Ciphertext, []byte(frag.GroupID+":"+frag.PID))
			if err != nil {
				log.Printf("client: decifratura locale del pezzo fallita: %v", err)
				continue
			}
			out.pieces[frag.Params.PieceIndex] = piece
			out.addKeyShare(frag.KeyShare, frag.Params.KeyEpoch)
			out.addKeyShare(frag.PrevKeyShare, frag.Params.PrevKeyEpoch)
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
			log.Printf("client: pezzo di %s non ottenuto: %v", member.NodeID, err)
			continue
		}
		out.pieces[resp.Params.PieceIndex] = resp.Share
		for _, ks := range resp.KeyShares {
			out.addKeyShare(ks.Share, ks.Epoch)
		}
	}
	return out
}

// assembleV2 turns collected material back into the payload: rebuild the key
// from its shares, rebuild the ciphertext from the pieces, open the chunk
// stream, then verify against the digest.
//
// The digest check is not decoration here. Recombining the wrong key shares
// yields a different key rather than an error, and the AEAD would then fail
// with a message that says nothing useful; verifying the final plaintext is
// what turns "something was wrong somewhere" into a definite answer.
func assembleV2(mat v2Material, threshold int, digest []byte, groupID string) ([]byte, error) {
	if len(mat.pieces) < threshold {
		return nil, fmt.Errorf("client: %d pezzi su una soglia di %d", len(mat.pieces), threshold)
	}

	coder, err := mcrypto.NewCoder(mat.params.K, mat.params.N)
	if err != nil {
		return nil, err
	}
	sealed, err := coder.Reconstruct(mat.pieces, mcrypto.SealedLen(mat.params.PayloadLen))
	if err != nil {
		return nil, fmt.Errorf("client: ricomposizione del ciphertext: %w", err)
	}

	// Try each epoch that has a quorum, newest first. More than one can be
	// present legitimately — holders keep one previous generation so a
	// partially applied refresh does not strand the payload — and shares from
	// different epochs must never be mixed.
	groups := groupSharesByEpoch(mat.keyShares, mat.keyEpochs)
	epochs := make([]uint64, 0, len(groups))
	for e, shares := range groups {
		if len(shares) >= threshold {
			epochs = append(epochs, e)
		}
	}
	if len(epochs) == 0 {
		return nil, fmt.Errorf("client: nessuna epoca con almeno %d quote di chiave (raccolte %d in %d epoche)",
			threshold, len(mat.keyShares), len(groups))
	}
	sort.Slice(epochs, func(i, j int) bool { return epochs[i] > epochs[j] })

	var lastErr error
	for _, epoch := range epochs {
		payload, err := openWithShares(groups[epoch][:threshold], sealed, groupID, mat.params.PayloadLen, digest)
		if err == nil {
			return payload, nil
		}
		lastErr = err
		log.Printf("client: epoca %d della chiave non apre il payload, provo la precedente: %v", epoch, err)
	}
	return nil, fmt.Errorf("client: nessuna epoca della chiave apre il payload: %w", lastErr)
}

// openWithShares recombines one epoch's key shares and opens the payload,
// verifying the result. Verification is what makes trying several epochs safe:
// a wrong set produces a definite failure rather than plausible garbage.
func openWithShares(shares [][]byte, sealed []byte, groupID string, payloadLen int, digest []byte) ([]byte, error) {
	scalar, err := mcrypto.CombineScalar(shares)
	if err != nil {
		return nil, fmt.Errorf("ricomposizione della chiave: %w", err)
	}
	defer mcrypto.Wipe(scalar)
	payloadKey, err := mcrypto.DeriveKeyFromScalar(scalar)
	if err != nil {
		return nil, err
	}
	defer mcrypto.Wipe(payloadKey)

	payload, err := mcrypto.OpenStream(payloadKey, sealed, groupID, payloadLen)
	if err != nil {
		return nil, err
	}
	if len(digest) > 0 {
		sum := sha256.Sum256(payload)
		if !bytes.Equal(sum[:], digest) {
			mcrypto.Wipe(payload)
			return nil, fmt.Errorf("il payload ricostruito non corrisponde al digest")
		}
	}
	return payload, nil
}
