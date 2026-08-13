// Package store is the node's local database. It is a real SQLite file
// (via modernc.org/sqlite, pure Go — no CGO/OpenSSL toolchain needed),
// but every sensitive column is sealed at the application layer with
// AES-256-GCM before it ever reaches a SQL statement, under a
// node-local storage key that is itself derived from the node's
// hardware-sealed root secret (crypto.LoadOrCreateRoot).
//
// This is a deliberate substitution for SQLite+SQLCipher: SQLCipher
// encrypts at the storage-engine page level and requires a CGO build
// linked against libsqlcipher/OpenSSL, which is brittle to provision on
// a machine without a system package manager. Column-level AEAD gives
// the same practical guarantee that matters here — the .db file on disk
// never contains plaintext fragment data or usable key material — while
// staying a portable, dependency-free Go binary. Swap in SQLCipher by
// changing only this file if the native dependency is acceptable in your
// deployment.
package store

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"

	mcrypto "mutant-db/crypto"
)

type Store struct {
	db         *sql.DB
	storageKey []byte // wraps fragment keys at rest; derived from this node's sealed root
}

// Open opens (creating if needed) the node's local database at path, and
// derives the local storage-wrapping key from the node's own root secret.
func Open(path string, nodeRoot []byte) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // modernc.org/sqlite: keep it simple, avoid locking surprises

	storageKey, err := mcrypto.DeriveFragmentRoot(nodeRoot, []byte("local-storage-wrap-key"))
	if err != nil {
		return nil, err
	}

	s := &Store{db: db, storageKey: storageKey}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// sealText wraps a short secret string (a group token) under the node's
// local storage key before it touches disk, bound to a context string so a
// sealed value cannot be transplanted onto a different row.
//
// Why this matters beyond the fragment key: the group token is the
// credential that makes a peer hand over a decrypted Shamir share. Left in
// the clear it turns a copy of node.db — precisely what `backup-db`
// distributes to mesh hosts — into a usable set of credentials against the
// rest of the group. Note the ceiling: this is only as strong as the fact
// that root.seal is NOT in the same copy, since the storage key derives
// from it. Real hardware sealing (crypto/seal.go) is what raises that
// ceiling.
func (s *Store) sealText(plain, context string) (string, error) {
	ct, err := mcrypto.Encrypt(s.storageKey, []byte(plain), []byte("group-token:"+context))
	if err != nil {
		return "", fmt.Errorf("store: sealing group token: %w", err)
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

// openText reverses sealText. A value that fails to unseal is assumed to
// be a legacy plaintext token written before tokens were sealed, and is
// returned as-is: this keeps databases created by earlier builds readable.
// GCM authentication makes a false "legacy" classification of a genuinely
// sealed value effectively impossible. Drop this fallback once no
// pre-existing database is in play.
func (s *Store) openText(stored, context string) string {
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		return stored
	}
	plain, err := mcrypto.Decrypt(s.storageKey, raw, []byte("group-token:"+context))
	if err != nil {
		return stored
	}
	return string(plain)
}

// addColumnIfMissing performs an additive schema migration on an existing
// database, since CREATE TABLE IF NOT EXISTS silently leaves an older
// table shape untouched.
func (s *Store) addColumnIfMissing(table, column, decl string) error {
	rows, err := s.db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == column {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, decl))
	return err
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS fragments (
	pid          TEXT PRIMARY KEY,
	group_id     TEXT NOT NULL,
	group_token  TEXT NOT NULL,
	chain_id     TEXT NOT NULL,
	epoch        INTEGER NOT NULL,
	threshold    INTEGER NOT NULL,
	total        INTEGER NOT NULL,
	wrapped_key  BLOB NOT NULL,
	ciphertext   BLOB NOT NULL,
	members_json TEXT NOT NULL,
	updated_at   TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fragments_group ON fragments(group_id);
CREATE TABLE IF NOT EXISTS manifests (
	secret_name  TEXT PRIMARY KEY,
	kind         TEXT NOT NULL DEFAULT 'secret',
	group_id     TEXT NOT NULL,
	group_token  TEXT NOT NULL,
	threshold    INTEGER NOT NULL,
	total        INTEGER NOT NULL,
	members_json TEXT NOT NULL,
	digest       BLOB,
	created_at   TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS mesh_peers (
	name          TEXT PRIMARY KEY,
	endpoint      TEXT NOT NULL,
	wg_public_key TEXT NOT NULL,
	added_at      TIMESTAMP NOT NULL
);
`)
	if err != nil {
		return err
	}
	// Additive migrations for databases created by earlier builds. Each is
	// nullable/empty-tolerant, and an empty owner_key is what marks a
	// record as belonging to the pre-signature ("legacy") authorization
	// path — see the peer server's dual handling.
	for _, m := range []struct{ table, column, decl string }{
		{"manifests", "digest", "BLOB"},
		{"manifests", "owner_key", "BLOB"},
		{"manifests", "recovery_key", "BLOB"},
		{"fragments", "owner_key", "BLOB"},
		{"fragments", "recovery_key", "BLOB"},
		{"fragments", "recovery_share", "BLOB"},
		{"fragments", "label", "TEXT"},
		{"fragments", "kind", "TEXT"},
		{"fragments", "digest", "BLOB"},
		{"fragments", "params_json", "TEXT"},
		{"fragments", "key_share", "BLOB"},
		{"fragments", "prev_key_share", "BLOB"},
		{"manifests", "params_json", "TEXT"},
	} {
		if err := s.addColumnIfMissing(m.table, m.column, m.decl); err != nil {
			return err
		}
	}
	return nil
}

// Member mirrors peer.Member without importing the peer package, to keep
// store dependency-free of the transport layer. PubKey is the member's
// identity key, which is what lets its gossip be authenticated without a
// shared secret.
type Member struct {
	PID      string `json:"pid"`
	NodeID   string `json:"node_id"`
	Endpoint string `json:"endpoint"`
	PubKey   []byte `json:"pubkey,omitempty"`
}

// Scheme versions a fragment or manifest can be on.
const (
	// SchemeShamirPayload is the original layout: Shamir applied directly to
	// the plaintext, so every share is as large as the whole payload.
	SchemeShamirPayload = 1
	// SchemeEncryptThenCode encrypts the payload, erasure-codes the
	// ciphertext, and shares only the key. Pieces are payload/k bytes, and a
	// piece is meaningless without the key shares.
	SchemeEncryptThenCode = 2
)

// Params carries the layout of a group. Kept as one JSON column rather than a
// column per field so the next scheme change is a struct change, not a
// migration.
type Params struct {
	Version    int `json:"version"`
	K          int `json:"k,omitempty"`
	N          int `json:"n,omitempty"`
	ChunkSize  int `json:"chunk_size,omitempty"`
	PayloadLen int `json:"payload_len,omitempty"`
	PieceIndex int `json:"piece_index,omitempty"`

	// KeyEpoch counts proactive refreshes of the key sharing. Shares from
	// different epochs lie on different polynomials and must never be mixed,
	// so every share travels with the epoch it belongs to and the assembler
	// groups by it. This is what makes a partially completed refresh
	// survivable instead of destructive.
	KeyEpoch     uint64 `json:"key_epoch,omitempty"`
	PrevKeyEpoch uint64 `json:"prev_key_epoch,omitempty"`

	// KeyCheck is a one-way commitment to the payload key (crypto.KeyCheck).
	// It lets a refresh be verified without reconstructing the payload.
	KeyCheck []byte `json:"key_check,omitempty"`
}

func (p Params) Scheme() int {
	if p.Version == 0 {
		return SchemeShamirPayload // records written before Params existed
	}
	return p.Version
}

type Fragment struct {
	PID        string
	GroupID    string
	GroupToken string // legacy authorization; empty once OwnerKey is set
	ChainID    string
	Epoch      uint64
	Threshold  int
	Total      int
	Key        []byte // unwrapped, in-memory only — never call this on data you're about to persist
	Ciphertext []byte
	Members    []Member

	// OwnerKey is the public key allowed to ask for this share; RecoveryKey
	// is the second key that may ask after the owner's device is gone. An
	// empty OwnerKey means this fragment predates signature authorization
	// and still answers to the shared token.
	OwnerKey    []byte
	RecoveryKey []byte

	// RecoveryShare is this holder's fragment of the group's recovery seed.
	RecoveryShare []byte

	// KeyShare is this holder's Shamir share of the payload key, present
	// only under SchemeEncryptThenCode. Together with the piece in
	// Ciphertext it is useless on its own: threshold key shares are needed
	// before any piece means anything.
	KeyShare []byte

	// PrevKeyShare keeps exactly one previous generation of the key share.
	// A refresh is coordinated but not perfectly atomic — a holder can miss
	// the commit message — so retaining the previous generation means a
	// partially applied round leaves enough shares on *some* epoch to still
	// reconstruct, instead of stranding the payload between two.
	PrevKeyShare []byte

	// Params describes the group's layout — which scheme, and for the
	// encrypt-then-code scheme the erasure parameters and this holder's
	// piece index.
	Params Params

	// Label, Kind and Digest let this holder describe the group to an
	// authorized recovery, which has no manifest of its own to consult.
	Label  string
	Kind   string
	Digest []byte

	UpdatedAt time.Time
}

// IsLegacy reports whether this fragment is still on the shared-token
// authorization path, i.e. was delivered before signatures existed.
func (f Fragment) IsLegacy() bool { return len(f.OwnerKey) == 0 }

// PutFragment stores (or overwrites) a fragment this node currently
// holds. f.Key is wrapped under the node's local storage key before
// touching disk.
func (s *Store) PutFragment(f Fragment) error {
	wrapped, err := mcrypto.Encrypt(s.storageKey, f.Key, []byte("fragment-key:"+f.PID))
	if err != nil {
		return fmt.Errorf("store: wrapping fragment key: %w", err)
	}
	membersJSON, err := json.Marshal(f.Members)
	if err != nil {
		return err
	}
	sealedToken, err := s.sealText(f.GroupToken, f.PID)
	if err != nil {
		return err
	}
	// Both of these are key material, so they get the same wrapping
	// treatment as the fragment key and never touch disk in the clear.
	sealedRecovery, err := s.sealBlob(f.RecoveryShare, "recovery-share:"+f.PID)
	if err != nil {
		return err
	}
	sealedKeyShare, err := s.sealBlob(f.KeyShare, "key-share:"+f.PID)
	if err != nil {
		return err
	}
	sealedPrevKeyShare, err := s.sealBlob(f.PrevKeyShare, "prev-key-share:"+f.PID)
	if err != nil {
		return err
	}
	paramsJSON, err := json.Marshal(f.Params)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO fragments (pid, group_id, group_token, chain_id, epoch, threshold, total, wrapped_key, ciphertext, members_json, updated_at,
	owner_key, recovery_key, recovery_share, label, kind, digest, params_json, key_share, prev_key_share)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(pid) DO UPDATE SET
	group_id=excluded.group_id, group_token=excluded.group_token, chain_id=excluded.chain_id, epoch=excluded.epoch,
	threshold=excluded.threshold, total=excluded.total, wrapped_key=excluded.wrapped_key,
	ciphertext=excluded.ciphertext, members_json=excluded.members_json, updated_at=excluded.updated_at,
	owner_key=excluded.owner_key, recovery_key=excluded.recovery_key, recovery_share=excluded.recovery_share,
	label=excluded.label, kind=excluded.kind, digest=excluded.digest,
	params_json=excluded.params_json, key_share=excluded.key_share, prev_key_share=excluded.prev_key_share
`, f.PID, f.GroupID, sealedToken, f.ChainID, f.Epoch, f.Threshold, f.Total, wrapped, f.Ciphertext, string(membersJSON), time.Now(),
		f.OwnerKey, f.RecoveryKey, sealedRecovery, f.Label, f.Kind, f.Digest, string(paramsJSON), sealedKeyShare, sealedPrevKeyShare)
	return err
}

// DeleteManifest removes a manifest row. Used by the migration, which writes
// the replacement under a temporary name and only renames it once the new
// distribution has been verified end to end.
func (s *Store) DeleteManifest(secretName string) error {
	_, err := s.db.Exec(`DELETE FROM manifests WHERE secret_name = ?`, secretName)
	return err
}

// sealBlob wraps optional key material under the node's storage key, bound
// to a context string so a sealed value cannot be moved between columns or
// rows.
func (s *Store) sealBlob(plain []byte, context string) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	ct, err := mcrypto.Encrypt(s.storageKey, plain, []byte(context))
	if err != nil {
		return nil, fmt.Errorf("store: sealing %s: %w", context, err)
	}
	return ct, nil
}

func (s *Store) openBlob(sealed []byte, context string) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, nil
	}
	plain, err := mcrypto.Decrypt(s.storageKey, sealed, []byte(context))
	if err != nil {
		return nil, fmt.Errorf("store: unsealing %s: %w", context, err)
	}
	return plain, nil
}

var ErrNotFound = errors.New("store: not found")

// COALESCE on the text columns added later: existing rows hold NULL there,
// which will not scan into a string.
const fragmentCols = `pid, group_id, group_token, chain_id, epoch, threshold, total, wrapped_key, ciphertext, members_json, updated_at,
	owner_key, recovery_key, recovery_share, COALESCE(label,''), COALESCE(kind,''), digest, COALESCE(params_json,''), key_share, prev_key_share`

func (s *Store) scanFragment(row rowScanner) (Fragment, error) {
	var f Fragment
	var wrapped, sealedRecovery, sealedKeyShare, sealedPrevKeyShare []byte
	var membersJSON, paramsJSON string
	if err := row.Scan(&f.PID, &f.GroupID, &f.GroupToken, &f.ChainID, &f.Epoch, &f.Threshold, &f.Total, &wrapped, &f.Ciphertext, &membersJSON, &f.UpdatedAt,
		&f.OwnerKey, &f.RecoveryKey, &sealedRecovery, &f.Label, &f.Kind, &f.Digest, &paramsJSON, &sealedKeyShare, &sealedPrevKeyShare); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Fragment{}, ErrNotFound
		}
		return Fragment{}, err
	}
	rec, err := s.openBlob(sealedRecovery, "recovery-share:"+f.PID)
	if err != nil {
		return Fragment{}, err
	}
	f.RecoveryShare = rec
	ks, err := s.openBlob(sealedKeyShare, "key-share:"+f.PID)
	if err != nil {
		return Fragment{}, err
	}
	f.KeyShare = ks
	pks, err := s.openBlob(sealedPrevKeyShare, "prev-key-share:"+f.PID)
	if err != nil {
		return Fragment{}, err
	}
	f.PrevKeyShare = pks
	if paramsJSON != "" {
		if err := json.Unmarshal([]byte(paramsJSON), &f.Params); err != nil {
			return Fragment{}, err
		}
	}
	fragKey, err := mcrypto.Decrypt(s.storageKey, wrapped, []byte("fragment-key:"+f.PID))
	if err != nil {
		return Fragment{}, fmt.Errorf("store: unwrapping fragment key: %w", err)
	}
	f.Key = fragKey
	f.GroupToken = s.openText(f.GroupToken, f.PID)
	if err := json.Unmarshal([]byte(membersJSON), &f.Members); err != nil {
		return Fragment{}, err
	}
	return f, nil
}

func (s *Store) GetFragment(pid string) (Fragment, error) {
	row := s.db.QueryRow(`SELECT `+fragmentCols+` FROM fragments WHERE pid = ?`, pid)
	return s.scanFragment(row)
}

// GetFragmentByGroup finds the (at most one) fragment this node holds for
// a given group — this is what lets reconstruction and peer lookups work
// by stable group_id instead of by a pseudo-ID that may have since
// rotated.
func (s *Store) GetFragmentByGroup(groupID string) (Fragment, error) {
	row := s.db.QueryRow(`SELECT `+fragmentCols+` FROM fragments WHERE group_id = ? LIMIT 1`, groupID)
	return s.scanFragment(row)
}

// DeleteFragment removes a fragment row, used once its content has been
// re-stored under a new pseudo-ID after a mutation.
func (s *Store) DeleteFragment(pid string) error {
	_, err := s.db.Exec(`DELETE FROM fragments WHERE pid = ?`, pid)
	return err
}

// UpdateSibling rewrites one member's pid/endpoint inside every local
// fragment row that lists them — this is how a mutation notice from a
// peer (peer.MutationNoticeRequest) gets folded into local state.
func (s *Store) UpdateSibling(groupID, oldPID, newPID, newEndpoint string) error {
	rows, err := s.db.Query(`SELECT pid, members_json FROM fragments WHERE group_id = ?`, groupID)
	if err != nil {
		return err
	}
	type upd struct {
		pid, membersJSON string
	}
	var updates []upd
	for rows.Next() {
		var pid, membersJSON string
		if err := rows.Scan(&pid, &membersJSON); err != nil {
			rows.Close()
			return err
		}
		var members []Member
		if err := json.Unmarshal([]byte(membersJSON), &members); err != nil {
			rows.Close()
			return err
		}
		changed := false
		for i := range members {
			if members[i].PID == oldPID {
				members[i].PID = newPID
				members[i].Endpoint = newEndpoint
				changed = true
			}
		}
		if changed {
			b, _ := json.Marshal(members)
			updates = append(updates, upd{pid, string(b)})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, u := range updates {
		if _, err := s.db.Exec(`UPDATE fragments SET members_json = ? WHERE pid = ?`, u.membersJSON, u.pid); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ListFragmentPIDs() ([]string, error) {
	rows, err := s.db.Query(`SELECT pid FROM fragments`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pids []string
	for rows.Next() {
		var pid string
		if err := rows.Scan(&pid); err != nil {
			return nil, err
		}
		pids = append(pids, pid)
	}
	// An iteration cut short by an error must not look like "this node
	// holds no fragments": callers act on that emptiness.
	return pids, rows.Err()
}

// Manifest.Kind distinguishes a regular mutation-protocol secret ("secret",
// the default — orchestrator-routed, ratchet-mutated) from an off-site
// backup ("backup" — mesh-routed, healed by periodic re-sharing instead
// of a ratchet). SelfHeal only ever touches "backup" manifests.
type Manifest struct {
	SecretName string
	Kind       string
	GroupID    string
	GroupToken string
	Threshold  int
	Total      int
	Members    []Member

	// OwnerKey is this node's own identity key at the time it created the
	// group, RecoveryKey the public half of the recovery pair whose seed
	// lives only as shares on the holders. An empty OwnerKey marks a
	// manifest still on the shared-token path.
	OwnerKey    []byte
	RecoveryKey []byte

	// Digest is SHA-256 of the plaintext that was split. Shamir's Combine
	// cannot tell a correct reconstruction from a wrong one (stale share,
	// corrupted share, or one a malicious holder tampered with) — it just
	// returns different bytes. This is the only thing that turns that
	// silent corruption into a detectable error. Empty on manifests
	// written by builds that predate it.
	Digest []byte

	// Params describes the group's layout; see Fragment.Params.
	Params Params

	CreatedAt time.Time
}

// IsLegacy reports whether this manifest still authorizes its group with
// the shared token instead of signatures.
func (m Manifest) IsLegacy() bool { return len(m.OwnerKey) == 0 }

func (s *Store) PutManifest(m Manifest) error {
	if m.Kind == "" {
		m.Kind = "secret"
	}
	membersJSON, err := json.Marshal(m.Members)
	if err != nil {
		return err
	}
	sealedToken, err := s.sealText(m.GroupToken, m.SecretName)
	if err != nil {
		return err
	}
	paramsJSON, err := json.Marshal(m.Params)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO manifests (secret_name, kind, group_id, group_token, threshold, total, members_json, digest, created_at, owner_key, recovery_key, params_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(secret_name) DO UPDATE SET
	kind=excluded.kind, group_id=excluded.group_id, group_token=excluded.group_token, threshold=excluded.threshold,
	total=excluded.total, members_json=excluded.members_json, digest=excluded.digest,
	owner_key=excluded.owner_key, recovery_key=excluded.recovery_key, params_json=excluded.params_json
`, m.SecretName, m.Kind, m.GroupID, sealedToken, m.Threshold, m.Total, string(membersJSON), m.Digest, time.Now(), m.OwnerKey, m.RecoveryKey, string(paramsJSON))
	return err
}

const manifestCols = `secret_name, kind, group_id, group_token, threshold, total, members_json, digest, created_at, owner_key, recovery_key, COALESCE(params_json,'')`

// rowScanner is satisfied by both *sql.Row and *sql.Rows, so single-row
// lookups and list queries share one decoder instead of keeping two copies
// of the column order in sync by hand.
type rowScanner interface {
	Scan(dest ...any) error
}

func (s *Store) scanManifest(row rowScanner) (Manifest, error) {
	var m Manifest
	var membersJSON, paramsJSON string
	if err := row.Scan(&m.SecretName, &m.Kind, &m.GroupID, &m.GroupToken, &m.Threshold, &m.Total, &membersJSON, &m.Digest, &m.CreatedAt, &m.OwnerKey, &m.RecoveryKey, &paramsJSON); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Manifest{}, ErrNotFound
		}
		return Manifest{}, err
	}
	if err := json.Unmarshal([]byte(membersJSON), &m.Members); err != nil {
		return Manifest{}, err
	}
	if paramsJSON != "" {
		if err := json.Unmarshal([]byte(paramsJSON), &m.Params); err != nil {
			return Manifest{}, err
		}
	}
	m.GroupToken = s.openText(m.GroupToken, m.SecretName)
	return m, nil
}

func (s *Store) GetManifest(secretName string) (Manifest, error) {
	row := s.db.QueryRow(`SELECT `+manifestCols+` FROM manifests WHERE secret_name = ?`, secretName)
	return s.scanManifest(row)
}

// GetManifestByGroup looks up a manifest this node owns (if any) by
// group_id — used when a peer's mutation notice arrives carrying only the
// group_id, not the secret's human-readable name.
func (s *Store) GetManifestByGroup(groupID string) (Manifest, error) {
	row := s.db.QueryRow(`SELECT `+manifestCols+` FROM manifests WHERE group_id = ? LIMIT 1`, groupID)
	return s.scanManifest(row)
}

// ListManifestsByKind returns every manifest of a given kind this node
// owns — SelfHeal uses this to find its "backup" manifests without
// touching regular mutation-protocol secrets.
func (s *Store) ListManifestsByKind(kind string) ([]Manifest, error) {
	rows, err := s.db.Query(`SELECT `+manifestCols+` FROM manifests WHERE kind = ?`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Manifest
	for rows.Next() {
		m, err := s.scanManifest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// UpdateManifestMember reflects a sibling's rotation into a manifest this
// node owns (the node that ran the original split), identified by
// group_id. It is a no-op (ErrNotFound) if this node doesn't own a
// manifest for that group — normal for the total-1 nodes that only hold a
// share, not the manifest.
func (s *Store) UpdateManifestMember(groupID, oldPID, newPID, newEndpoint string) error {
	m, err := s.GetManifestByGroup(groupID)
	if err != nil {
		return err
	}
	for i := range m.Members {
		if m.Members[i].PID == oldPID {
			m.Members[i].PID = newPID
			m.Members[i].Endpoint = newEndpoint
		}
	}
	return s.PutManifest(m)
}

// MeshPeer is one entry in this node's trusted-mesh directory — a
// family/friend device or another one of the user's own devices, reached
// over an already-established WireGuard tunnel (see package mesh). This
// list is purely local config: it never touches the orchestrator, which
// is the point — off-site backup must keep working with no central
// service involved at all.
type MeshPeer struct {
	Name        string
	Endpoint    string
	WGPublicKey string
	AddedAt     time.Time
}

func (s *Store) PutMeshPeer(p MeshPeer) error {
	_, err := s.db.Exec(`
INSERT INTO mesh_peers (name, endpoint, wg_public_key, added_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(name) DO UPDATE SET endpoint=excluded.endpoint, wg_public_key=excluded.wg_public_key
`, p.Name, p.Endpoint, p.WGPublicKey, time.Now())
	return err
}

func (s *Store) DeleteMeshPeer(name string) error {
	_, err := s.db.Exec(`DELETE FROM mesh_peers WHERE name = ?`, name)
	return err
}

func (s *Store) ListMeshPeers() ([]MeshPeer, error) {
	rows, err := s.db.Query(`SELECT name, endpoint, wg_public_key, added_at FROM mesh_peers`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MeshPeer
	for rows.Next() {
		var p MeshPeer
		if err := rows.Scan(&p.Name, &p.Endpoint, &p.WGPublicKey, &p.AddedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	// Same reasoning as ListFragmentPIDs: a truncated mesh directory would
	// silently spread a backup across fewer hosts than the user asked for.
	return out, rows.Err()
}
