package crypto

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/crypto/scrypt"
)

// sealedFile is the on-disk root-secret container. Scheme distinguishes the
// two ways it can be protected:
//
//   - "tpm": the root is sealed by the machine's own TPM 2.0 (or, in a
//     future macOS build, a Secure Enclave — see tpm_stub.go). Unsealing
//     only ever succeeds on the exact physical device that created the
//     file; there is no password, salt, or binding string an attacker who
//     copies the file could ever supply to open it elsewhere.
//   - "scrypt": the fallback used when no hardware root of trust is
//     reachable — a genuinely weaker placeholder (see sealRoot's doc
//     comment) kept only so the rest of the protocol stays exercisable on
//     a machine with no TPM at all.
//
// An empty Scheme is treated as "scrypt": every file written before this
// field existed was scrypt-sealed, and stays readable as such.
type sealedFile struct {
	Scheme string `json:"scheme,omitempty"`

	// scrypt fields
	Salt []byte `json:"salt,omitempty"`
	CT   []byte `json:"ct,omitempty"`

	// tpm fields
	TPMAlgo    string `json:"tpm_algo,omitempty"`
	TPMPublic  []byte `json:"tpm_public,omitempty"`
	TPMPrivate []byte `json:"tpm_private,omitempty"`
}

func sealPath(dir string) string {
	return filepath.Join(dir, "root.seal")
}

// LoadOrCreateRoot returns the node's root secret, generating and
// scrypt-sealing a new one on first run. This is the STAND-IN path — see
// LoadOrCreateRootHW for the one that actually reaches for hardware when
// it can. It stays exported and unchanged for callers (and root.seal files)
// that predate hardware sealing.
//
// binding stands in for hardware-bound unsealing material that a real
// integration wouldn't need at all — the hardware itself refuses to unseal
// off-device, with nothing to pass in.
func LoadOrCreateRoot(dir string, binding []byte) ([]byte, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := sealPath(dir)
	if data, err := os.ReadFile(path); err == nil {
		var sf sealedFile
		if err := json.Unmarshal(data, &sf); err != nil {
			return nil, err
		}
		if sf.Scheme == "tpm" {
			return nil, errors.New("crypto: root.seal è sigillato dal TPM — usa LoadOrCreateRootHW, non LoadOrCreateRoot, per aprirlo")
		}
		return unsealScrypt(sf, binding)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	root := make([]byte, KeySize)
	if _, err := rand.Read(root); err != nil {
		return nil, err
	}
	sf, err := sealScrypt(root, binding)
	if err != nil {
		return nil, err
	}
	if err := writeSealedFile(path, sf); err != nil {
		return nil, err
	}
	return root, nil
}

// LoadOrCreateRootHW is LoadOrCreateRoot's hardware-preferring counterpart:
// on first run it tries to seal the new root under this machine's TPM, and
// only falls back to the scrypt placeholder if no TPM is reachable at all.
// hardwareBacked reports which one actually happened, so the caller can
// tell the operator plainly — the same honesty this codebase already
// applies to an ungated orchestrator or an unpinned connection, never a
// silent downgrade.
//
// Design choice worth stating explicitly: sealing carries no PCR policy,
// so unsealing does not depend on the machine's current boot state (BIOS
// version, boot order, OS patch level, ...). Binding to PCR state is the
// textbook TPM pattern for detecting tampering with the boot chain, but it
// is the wrong trade-off for a personal backup tool: it would lock an
// owner out of their own data after an entirely routine firmware or OS
// update, with no attacker involved at all. What this DOES still defend
// against — the threat this project's own review named as the real
// gap — is a stolen or discarded device: the root secret cannot be
// extracted from the disk and read on different hardware, full stop,
// regardless of boot state.
//
// A device that fails to unseal its own root.seal (a replaced TPM, motherboard
// failure) is not recoverable by this function, by design — that failure IS
// the security property. The operator's way back is the project's own
// threshold recovery: a group's recovery key already exists so that losing
// one device's key material doesn't mean losing the group's data, see
// client.Node.RecoverGroup.
func LoadOrCreateRootHW(dir string, binding []byte) (root []byte, hardwareBacked bool, err error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, false, err
	}
	path := sealPath(dir)
	if data, err := os.ReadFile(path); err == nil {
		var sf sealedFile
		if err := json.Unmarshal(data, &sf); err != nil {
			return nil, false, err
		}
		if sf.Scheme == "tpm" {
			root, err := tpmUnseal(tpmSealed{Algo: sf.TPMAlgo, Public: sf.TPMPublic, Private: sf.TPMPrivate})
			if err != nil {
				return nil, false, err
			}
			return root, true, nil
		}
		root, err := unsealScrypt(sf, binding)
		return root, false, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	newRoot := make([]byte, KeySize)
	if _, err := rand.Read(newRoot); err != nil {
		return nil, false, err
	}

	if sealed, tpmErr := tpmSeal(newRoot); tpmErr == nil {
		if err := writeSealedFile(path, sealedFile{
			Scheme: "tpm", TPMAlgo: sealed.Algo, TPMPublic: sealed.Public, TPMPrivate: sealed.Private,
		}); err != nil {
			return nil, false, err
		}
		return newRoot, true, nil
	}

	sf, err := sealScrypt(newRoot, binding)
	if err != nil {
		return nil, false, err
	}
	if err := writeSealedFile(path, sf); err != nil {
		return nil, false, err
	}
	return newRoot, false, nil
}

func writeSealedFile(path string, sf sealedFile) error {
	data, err := json.Marshal(sf)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// sealScrypt is the STAND-IN for hardware key sealing described in this
// file's package-level callers: a scrypt-wrapped key on disk, kept purely
// so the rest of the protocol — ratchet, sharing, mutation — can be built
// and exercised on a machine with no TPM/Enclave at all. Swapping the
// wrapping mechanism changes nothing else in this codebase: every caller
// only ever sees a []byte root secret either way.
func sealScrypt(root, binding []byte) (sealedFile, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return sealedFile{}, err
	}
	wrapKey, err := scrypt.Key(binding, salt, 1<<15, 8, 1, KeySize)
	if err != nil {
		return sealedFile{}, err
	}
	ct, err := Encrypt(wrapKey, root, []byte("mutant-db/seal"))
	if err != nil {
		return sealedFile{}, err
	}
	return sealedFile{Scheme: "scrypt", Salt: salt, CT: ct}, nil
}

func unsealScrypt(sf sealedFile, binding []byte) ([]byte, error) {
	wrapKey, err := scrypt.Key(binding, sf.Salt, 1<<15, 8, 1, KeySize)
	if err != nil {
		return nil, err
	}
	return Decrypt(wrapKey, sf.CT, []byte("mutant-db/seal"))
}
