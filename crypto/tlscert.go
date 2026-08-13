package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// SelfSignedCert builds an in-memory X.509 certificate whose keypair IS the
// node's own long-term identity — there is no second, certificate-specific
// keypair to generate, persist, or lose track of. The certificate exists
// only to satisfy crypto/tls's handshake mechanics; the actual trust
// decision is made by comparing the certificate's embedded public key
// against an identity already established some other way (an invite, a
// group roster, a pinned orchestrator key) — never by a certificate
// authority or chain, since none exists here.
func SelfSignedCert(identity ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "mutant-db"},
		// NotBefore is backdated to tolerate clock skew between a user's own
		// devices, the same tolerance the signed-request layer allows.
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(24 * 365 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, identity.Public(), identity)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: identity}, nil
}

// certPublicKey extracts and sanity-checks the Ed25519 public key embedded
// in a raw certificate presented during a handshake: exactly one
// certificate, validly self-signed, Ed25519, inside its validity window.
// Called from VerifyPeerCertificate with Go's normal chain verification
// disabled (InsecureSkipVerify) — these certificates were never meant to
// chain to anything; the certificate itself IS the identity being checked,
// which is why nothing here consults a CertPool.
func certPublicKey(rawCerts [][]byte) (ed25519.PublicKey, error) {
	if len(rawCerts) != 1 {
		return nil, errors.New("crypto: atteso esattamente un certificato")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("crypto: il certificato non è Ed25519")
	}
	// Deliberately cert.CheckSignature, not CheckSignatureFrom: the latter
	// also enforces CA/BasicConstraints semantics (IsCA, KeyUsageCertSign)
	// that make no sense for an identity certificate that is not a
	// certificate authority — it merely signs itself. CheckSignature is the
	// lower-level primitive that verifies only what's actually needed here:
	// does this certificate's own embedded public key produce this exact
	// signature over this exact TBS payload.
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return nil, errors.New("crypto: il certificato non è validamente auto-firmato")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, errors.New("crypto: certificato fuori dalla propria finestra di validità")
	}
	return pub, nil
}

// ServerTLSConfig builds a TLS config for a server that requires every
// connecting peer to present a well-formed, self-signed Ed25519
// certificate — proving SOME real identity opened the connection, without
// yet knowing WHICH one. This is deliberate: at the TLS layer the server
// cannot know in advance who is entitled to call it (that's exactly what
// registration/roster membership decide), so this is the transport-level
// half of the system's defense in depth — it stops plaintext scanning and
// non-TLS tooling cold, and leaves per-operation authorization to the
// signed-request layer already built on top of it, not a replacement for it.
func ServerTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		// Go's normal chain verification is meaningless here (no CA, no
		// pool) — VerifyPeerCertificate below replaces it entirely, which is
		// the documented pattern for pinned/self-signed TLS.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			_, err := certPublicKey(rawCerts)
			return err
		},
		MinVersion: tls.VersionTLS13,
	}
}

// ClientTLSConfig builds a TLS config for dialing one specific peer.
//
// If expectedServerPub is non-nil, the peer's certificate must carry
// exactly that public key — true pinning, available whenever the caller
// already knows who it intends to reach (an orchestrator's configured key,
// a roster entry learned earlier). A mismatch is refused before any
// application data is exchanged: this is what stops a network-level
// impersonation of the far end (DNS spoofing, a rogue access point) that a
// merely-encrypted-but-unpinned connection would not.
//
// If expectedServerPub is nil, any well-formed self-signed certificate is
// accepted — the necessary shape for the handful of calls that happen
// BEFORE any identity is known at all (discovering a peer for the first
// time, a cold recovery with no prior state). Every call site that can pin
// should; see peer.Client.Pinned for how the P2P layer applies this.
func ClientTLSConfig(cert tls.Certificate, expectedServerPub ed25519.PublicKey) *tls.Config {
	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			pub, err := certPublicKey(rawCerts)
			if err != nil {
				return err
			}
			if expectedServerPub != nil && subtle.ConstantTimeCompare(pub, expectedServerPub) != 1 {
				return errors.New("crypto: la chiave del server non corrisponde a quella attesa (possibile impersonificazione)")
			}
			return nil
		},
		MinVersion: tls.VersionTLS13,
	}
}
