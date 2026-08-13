package client

import (
	"fmt"

	"mutant-db/store"
)

// Backup fragments data across this node's trusted mesh (family/friends'
// devices, reachable only because they're WireGuard peers — see package
// mesh), with two deliberate differences from Split that make it a genuine
// off-site backup rather than a mutation-protocol secret:
//
//  1. Peers come from the local trusted-mesh directory (store.MeshPeer),
//     never from the orchestrator's public node list — off-site backup
//     is designed to keep working even for a deployment with no
//     orchestrator at all.
//  2. This node does NOT keep a piece: the whole point is surviving loss of
//     this device, so a piece held on it would be worthless collateral.
//
// Because of (2), the recovery seed shares are the only thing standing
// between a lost device and an unrecoverable backup — see mintGroupKeys.
func (n *Node) Backup(label string, data []byte, threshold int) error {
	meshPeers, err := n.store.ListMeshPeers()
	if err != nil {
		return err
	}
	return n.distributeBackup(label, data, threshold, meshPeers)
}

func (n *Node) distributeBackup(label string, data []byte, threshold int, meshPeers []store.MeshPeer) error {
	holders := n.meshCandidates(meshPeers)
	total := len(holders)
	if total < threshold {
		return fmt.Errorf("client: servono almeno %d pari fidati raggiungibili, disponibili %d", threshold, total)
	}
	// keepFirstLocally is false: see (2) above.
	return n.distributeV2(label, "backup", data, threshold, total, holders, false)
}
