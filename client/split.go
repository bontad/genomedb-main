package client

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"

	mcrypto "mutant-db/crypto"
	"mutant-db/store"
)

func randomID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// candidate is a peer that answered a liveness probe and stated its
// identity key — both are required to be a holder, since a holder that
// cannot be authenticated later could not have its gossip trusted.
type candidate struct {
	NodeID   string
	Endpoint string
	PubKey   []byte
}

// reachablePeers asks the orchestrator for the registered node directory,
// then probes each candidate (excluding self) to find `need` that are
// actually up right now, instead of blindly picking the first `need`
// registered and aborting the whole split the moment one of them turns
// out to be down. Registration and liveness are different things — a
// node can stay registered long after it's gone quiet.
func (n *Node) reachablePeers(need int) ([]candidate, error) {
	nodes, err := n.orch.ListNodes()
	if err != nil {
		return nil, fmt.Errorf("client: impossibile elencare i nodi: %w", err)
	}
	var reachable []candidate
	for _, nd := range nodes {
		if nd.NodeID == n.NodeID {
			continue
		}
		id, err := n.peer.FetchIdentity(nd.Endpoint)
		if err != nil {
			continue
		}
		reachable = append(reachable, candidate{NodeID: nd.NodeID, Endpoint: nd.Endpoint, PubKey: id.PubKey})
		if len(reachable) == need {
			break
		}
	}
	if len(reachable) < need {
		return nil, fmt.Errorf("client: servono %d pari raggiungibili, disponibili solo %d (su %d registrati)", need, len(reachable), len(nodes))
	}
	return reachable, nil
}

// groupKeys carries the authorization material minted for a new group: the
// owner's public key, the recovery public key, and the Shamir shares of the
// recovery seed destined one per holder.
type groupKeys struct {
	OwnerKey       []byte
	RecoveryKey    []byte
	RecoveryShares []mcrypto.Share
}

// mintGroupKeys creates a group's recovery pair and splits its seed across
// `total` holders at the same threshold that protects the payload.
//
// The seed is wiped before returning: keeping it on the owner's device would
// defeat its entire purpose, which is being reassemblable *without* that
// device. From here on the only copies in existence are the shares.
func (n *Node) mintGroupKeys(total, threshold int) (groupKeys, error) {
	seed, pub, err := mcrypto.NewRecoveryKey()
	if err != nil {
		return groupKeys{}, err
	}
	defer mcrypto.Wipe(seed)
	shares, err := mcrypto.Split(seed, total, threshold)
	if err != nil {
		return groupKeys{}, fmt.Errorf("client: condivisione del seme di recupero: %w", err)
	}
	return groupKeys{OwnerKey: n.PublicKey(), RecoveryKey: pub, RecoveryShares: shares}, nil
}

// Split fragments data into `total` Shamir shares (any `threshold`
// reconstruct it), keeps one locally, and hands the rest to peers
// discovered through the orchestrator's node directory. The orchestrator
// only ever sees, per fragment, an opaque pseudo-ID and which endpoint
// answers for it — never that these particular pseudo-IDs together
// reconstruct `secretName`, and never the plaintext or any derived key.
//
// No shared secret is handed to the holders: each receives the group's
// public keys and its own fragment of the recovery seed, which means a
// holder can custody and mutate its share but cannot ask any sibling for
// theirs.
func (n *Node) Split(secretName string, data []byte, threshold, total int) error {
	if total < 2 {
		return fmt.Errorf("client: total deve essere >= 2")
	}
	peers, err := n.reachablePeers(total - 1)
	if err != nil {
		return err
	}
	holders := make([]candidate, 0, total)
	holders = append(holders, candidate{NodeID: n.NodeID, Endpoint: n.Endpoint, PubKey: n.PublicKey()})
	holders = append(holders, peers...)
	return n.distributeV2(secretName, "secret", data, threshold, total, holders, true)
}

// meshCandidates probes the trusted-mesh directory and returns the members
// that are up and can state an identity key.
func (n *Node) meshCandidates(peers []store.MeshPeer) []candidate {
	var out []candidate
	for _, p := range peers {
		id, err := n.peer.FetchIdentity(p.Endpoint)
		if err != nil {
			log.Printf("[%s] pari mesh %s non raggiungibile o senza identità: %v", n.NodeID, p.Name, err)
			continue
		}
		// The roster records the holder's OWN node id, not the local nickname
		// the user typed: the nickname is local configuration and two setups
		// can disagree about it, while the roster is protocol data that both
		// sides must read identically.
		nodeID := id.NodeID
		if nodeID == "" {
			nodeID = p.Name
		}
		out = append(out, candidate{NodeID: nodeID, Endpoint: p.Endpoint, PubKey: id.PubKey})
	}
	return out
}
