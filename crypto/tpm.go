package crypto

import (
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// ErrNoTPM means this platform or machine has no TPM 2.0 accessible to an
// ordinary process — a different OS (openTPM is only implemented for
// Windows and Linux; see tpm_stub.go for everything else), a TPM present
// but disabled in firmware, or a permissions issue. LoadOrCreateRootHW
// treats this as "fall back to the software-sealed placeholder," never as
// a reason to fail outright — this program still needs to run on a
// developer machine or a VM with no TPM at all.
var ErrNoTPM = errors.New("crypto: nessun TPM 2.0 accessibile su questa macchina")

// tpmSealed is the on-disk shape of a TPM-sealed root, distinct from
// sealedFile's scrypt fields — see sealedFileV2 in seal.go for how the two
// coexist in one file format.
type tpmSealed struct {
	Algo    string `json:"algo"`    // which SRK template regenerates the parent; see srkTemplates
	Public  []byte `json:"public"`  // marshaled TPM2BPublic of the sealed object
	Private []byte `json:"private"` // marshaled TPM2BPrivate of the sealed object
}

// srkTemplates lists the primary-key templates tried, in order, when
// sealing for the first time. ECC is tried first — smaller and faster, and
// the modern default — with RSA as a fallback for the handful of older or
// low-cost TPMs that only implement RSA. Whichever succeeds is recorded in
// Algo and MUST be reused unchanged on every later unseal: a primary key is
// deterministically re-derived from its template plus the TPM's own seed
// (that determinism is what lets this code avoid ever persisting a primary
// key or a TPM handle), so sealing and unsealing with different templates
// silently regenerates a different — and here, wrong — parent key.
var srkTemplates = []struct {
	algo     string
	template tpm2.TPMTPublic
}{
	{"ecc", tpm2.ECCSRKTemplate},
	{"rsa", tpm2.RSASRKTemplate},
}

// tpmSeal seals root under a freshly (re)derived TPM primary key. No PCR
// policy is used — see LoadOrCreateRootHW's doc comment for why binding to
// boot state would be the wrong trade-off for this project's threat model
// — and no additional password is placed on either the primary or the
// sealed object: the TPM's own inability to export the primary's private
// portion is the entire protection, and stacking a password on top would
// only add a second thing to lose without closing any gap a stolen,
// powered-off device actually has.
func tpmSeal(root []byte) (tpmSealed, error) {
	thetpm, err := openTPM()
	if err != nil {
		return tpmSealed{}, err
	}
	defer thetpm.Close()

	var lastErr error
	for _, cand := range srkTemplates {
		res, err := tpmSealWithTemplate(thetpm, root, cand.algo, cand.template)
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	return tpmSealed{}, fmt.Errorf("crypto: sigillo TPM fallito con ogni modello di chiave primaria supportato: %w", lastErr)
}

func tpmSealWithTemplate(thetpm transport.TPM, root []byte, algo string, srkTemplate tpm2.TPMTPublic) (tpmSealed, error) {
	createSRK := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(srkTemplate),
	}
	srkRsp, err := createSRK.Execute(thetpm)
	if err != nil {
		return tpmSealed{}, fmt.Errorf("creazione della chiave primaria (%s): %w", algo, err)
	}
	defer flushTPMHandle(thetpm, srkRsp.ObjectHandle)

	createBlob := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: srkRsp.ObjectHandle,
			Name:   srkRsp.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InSensitive: tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: root}),
			},
		},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgKeyedHash,
			NameAlg: tpm2.TPMAlgSHA256,
			ObjectAttributes: tpm2.TPMAObject{
				FixedTPM:     true, // cannot be duplicated to a different TPM
				FixedParent:  true, // cannot be re-parented under a different primary
				NoDA:         true, // exempt from dictionary-attack lockout: there is no password to guess
				UserWithAuth: true, // authorize with a plain (here, empty) password session — NOT "no auth required": without this flag the TPM has no authorization mechanism for the object at all and refuses every use, empty password included
			},
		}),
	}
	blobRsp, err := createBlob.Execute(thetpm)
	if err != nil {
		return tpmSealed{}, fmt.Errorf("sigillo del segreto sotto la chiave primaria (%s): %w", algo, err)
	}

	return tpmSealed{
		Algo:    algo,
		Public:  tpm2.Marshal(blobRsp.OutPublic),
		Private: tpm2.Marshal(blobRsp.OutPrivate),
	}, nil
}

// tpmUnseal reverses tpmSeal. A failure here is not necessarily an error in
// the usual sense — on the intended physical device it means something is
// genuinely wrong, but presented with a data directory copied from a
// different machine it is supposed to fail, loudly and every time: that
// refusal is the entire point of hardware sealing. See
// LoadOrCreateRootHW's doc comment for what an operator's recovery path
// looks like when this happens legitimately (a lost or replaced device).
func tpmUnseal(sealed tpmSealed) ([]byte, error) {
	thetpm, err := openTPM()
	if err != nil {
		return nil, err
	}
	defer thetpm.Close()

	var srkTemplate tpm2.TPMTPublic
	found := false
	for _, cand := range srkTemplates {
		if cand.algo == sealed.Algo {
			srkTemplate, found = cand.template, true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("crypto: modello di chiave primaria sconosciuto nel file sigillato: %q", sealed.Algo)
	}

	createSRK := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(srkTemplate),
	}
	srkRsp, err := createSRK.Execute(thetpm)
	if err != nil {
		return nil, fmt.Errorf("rigenerazione della chiave primaria: %w", err)
	}
	defer flushTPMHandle(thetpm, srkRsp.ObjectHandle)

	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](sealed.Public)
	if err != nil {
		return nil, fmt.Errorf("crypto: blob pubblico del sigillo corrotto: %w", err)
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](sealed.Private)
	if err != nil {
		return nil, fmt.Errorf("crypto: blob privato del sigillo corrotto: %w", err)
	}

	loadBlob := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{
			Handle: srkRsp.ObjectHandle,
			Name:   srkRsp.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPrivate: *priv,
		InPublic:  *pub,
	}
	loadRsp, err := loadBlob.Execute(thetpm)
	if err != nil {
		return nil, fmt.Errorf("crypto: impossibile caricare il segreto sigillato su questo TPM (quasi certamente non è l'hardware su cui è stato sigillato): %w", err)
	}
	defer flushTPMHandle(thetpm, loadRsp.ObjectHandle)

	unseal := tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
	}
	unsealRsp, err := unseal.Execute(thetpm)
	if err != nil {
		return nil, fmt.Errorf("crypto: dissigillo TPM fallito: %w", err)
	}
	return unsealRsp.OutData.Buffer, nil
}

func flushTPMHandle(thetpm transport.TPM, h tpm2.TPMHandle) {
	fc := tpm2.FlushContext{FlushHandle: h}
	_, _ = fc.Execute(thetpm) // best-effort: a leaked transient handle is freed anyway when the session closes
}
