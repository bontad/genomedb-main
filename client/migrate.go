package client

import (
	"bytes"
	"fmt"
	"log"

	mcrypto "mutant-db/crypto"
	"mutant-db/store"
)

// migrationSuffix names the temporary manifest a migration writes while the
// replacement distribution is still unproven.
const migrationSuffix = "\x00in-migrazione"

// Migrate moves one group from the legacy scheme (Shamir on the plaintext,
// shared-token authorization) to the current one (encrypt-then-code, signature
// authorization, recoverable, refreshable).
//
// It is an operator command and never runs by itself. The data already
// distributed is the only copy of something, and the one invariant here is
// absolute: NO legacy fragment is retired until the replacement has been
// reconstructed end to end and matched against the original bytes.
//
// The order below exists to keep that invariant true even if the process dies
// halfway. In particular the new manifest is written under a temporary name
// first: writing it under the real name would overwrite the only record of
// where the legacy pieces live, and a failure after that point would leave the
// payload distributed but unreachable.
func (n *Node) Migrate(secretName string) error {
	old, err := n.store.GetManifest(secretName)
	if err != nil {
		return fmt.Errorf("client: nessun manifest per %q: %w", secretName, err)
	}
	if old.Params.Scheme() == store.SchemeEncryptThenCode && !old.IsLegacy() {
		return fmt.Errorf("client: %q è già sullo schema corrente", secretName)
	}
	tmpName := secretName + migrationSuffix

	// 1. Recover the payload through the existing, tested legacy path. A
	//    failure here has touched nothing.
	log.Printf("[%s] migrazione di %q: ricostruzione dallo schema legacy", n.NodeID, secretName)
	payload, err := n.Reconstruct(secretName)
	if err != nil {
		return fmt.Errorf("client: migrazione annullata, ricostruzione legacy fallita: %w", err)
	}
	defer mcrypto.Wipe(payload)

	// 2. Distribute under the current scheme, recording the manifest under a
	//    temporary name so the legacy one survives until we are sure.
	holders, err := n.migrationHolders(old)
	if err != nil {
		return err
	}
	if len(holders) < old.Threshold {
		return fmt.Errorf("client: migrazione annullata, %d detentori raggiungibili per una soglia di %d", len(holders), old.Threshold)
	}
	keepLocal := old.Kind != "backup"
	log.Printf("[%s] migrazione di %q: distribuzione su %d detentori (soglia %d)", n.NodeID, secretName, len(holders), old.Threshold)
	if err := n.distributeAs(tmpName, secretName, old.Kind, payload, old.Threshold, len(holders), holders, keepLocal); err != nil {
		_ = n.store.DeleteManifest(tmpName)
		return fmt.Errorf("client: migrazione annullata durante la distribuzione: %w", err)
	}

	// 3. Prove the replacement before trusting it: a full reconstruction of
	//    the NEW group, compared byte for byte against what we started from.
	check, err := n.Reconstruct(tmpName)
	if err != nil {
		_ = n.store.DeleteManifest(tmpName)
		return fmt.Errorf("client: migrazione annullata, la nuova distribuzione non si ricostruisce: %w", err)
	}
	defer mcrypto.Wipe(check)
	if !bytes.Equal(check, payload) {
		_ = n.store.DeleteManifest(tmpName)
		return fmt.Errorf("client: migrazione annullata, la nuova distribuzione ricostruisce byte diversi")
	}
	log.Printf("[%s] migrazione di %q: nuova distribuzione verificata", n.NodeID, secretName)

	// 4. Only now promote it to the real name.
	fresh, err := n.store.GetManifest(tmpName)
	if err != nil {
		return err
	}
	fresh.SecretName = secretName
	if err := n.store.PutManifest(fresh); err != nil {
		return err
	}
	if err := n.store.DeleteManifest(tmpName); err != nil {
		log.Printf("[%s] manifest temporaneo non rimosso: %v", n.NodeID, err)
	}

	// 5. Retire the legacy fragments. Failures here are untidy but harmless:
	//    an orphaned legacy fragment is encrypted under a key nobody will use
	//    again. They are reported rather than swallowed.
	orphans := 0
	for _, mem := range old.Members {
		if mem.NodeID == n.NodeID {
			if frag, err := n.store.GetFragmentByGroup(old.GroupID); err == nil {
				if err := n.store.DeleteFragment(frag.PID); err != nil {
					log.Printf("[%s] rimozione del frammento legacy locale fallita: %v", n.NodeID, err)
					orphans++
				}
			}
			continue
		}
		var signer = n.Signer()
		if old.IsLegacy() {
			signer = nil // a legacy group is authorized by its token
		}
		if err := n.peer.Pinned(mem.PubKey).Retire(mem.Endpoint, old.GroupID, old.GroupToken, signer); err != nil {
			log.Printf("[%s] ritiro del frammento legacy su %s non riuscito: %v", n.NodeID, mem.NodeID, err)
			orphans++
		}
	}
	if orphans > 0 {
		log.Printf("[%s] *** migrazione di %q COMPLETATA con %d frammenti legacy orfani: sono inutilizzabili ma occupano spazio ***", n.NodeID, secretName, orphans)
	} else {
		log.Printf("[%s] *** migrazione di %q completata: schema cifra-e-codifica, firme, recuperabile e rinfrescabile ***", n.NodeID, secretName)
	}
	return nil
}

// migrationHolders picks where the replacement goes: the trusted mesh for a
// backup, the orchestrator's directory for a regular secret — the same sources
// Backup and Split use, so a migrated group is indistinguishable from a freshly
// created one.
func (n *Node) migrationHolders(m store.Manifest) ([]candidate, error) {
	if m.Kind == "backup" {
		meshPeers, err := n.store.ListMeshPeers()
		if err != nil {
			return nil, err
		}
		return n.meshCandidates(meshPeers), nil
	}
	peers, err := n.reachablePeers(m.Total - 1)
	if err != nil {
		return nil, err
	}
	out := make([]candidate, 0, m.Total)
	out = append(out, candidate{NodeID: n.NodeID, Endpoint: n.Endpoint, PubKey: n.PublicKey()})
	return append(out, peers...), nil
}

// ListManifests returns every manifest this node owns, for status output.
func (n *Node) ListManifests() ([]store.Manifest, error) {
	var out []store.Manifest
	for _, kind := range [2]string{"backup", "secret"} {
		ms, err := n.store.ListManifestsByKind(kind)
		if err != nil {
			return nil, err
		}
		out = append(out, ms...)
	}
	return out, nil
}
