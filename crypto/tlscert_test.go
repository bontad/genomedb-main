package crypto

import (
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

// serveOnce accepts exactly one TLS connection and echoes what it reads,
// using the given server config.
func serveOnce(t *testing.T, ln net.Listener, cfg *tls.Config) {
	t.Helper()
	conn, err := ln.Accept()
	if err != nil {
		return // listener closed by the test finishing
	}
	tlsConn := tls.Server(conn, cfg)
	defer tlsConn.Close()
	buf := make([]byte, 64)
	n, err := tlsConn.Read(buf)
	if err != nil {
		return
	}
	tlsConn.Write(buf[:n])
}

func mustIdentity(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// TestPinnedClientAcceptsRightServer is the positive path: a client that
// pins the server's real key connects successfully.
func TestPinnedClientAcceptsRightServer(t *testing.T) {
	serverID := mustIdentity(t)
	serverCert, err := SelfSignedCert(serverID)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveOnce(t, ln, ServerTLSConfig(serverCert))

	clientID := mustIdentity(t)
	clientCert, err := SelfSignedCert(clientID)
	if err != nil {
		t.Fatal(err)
	}
	serverPub := serverID.Public().(ed25519.PublicKey)
	conn, err := tls.Dial("tcp", ln.Addr().String(), ClientTLSConfig(clientCert, serverPub))
	if err != nil {
		t.Fatalf("connessione con pin corretto rifiutata: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("eco inatteso: %q", buf)
	}
}

// TestPinnedClientRejectsWrongServer is the property the whole point of
// pinning rests on: a client expecting one specific server key must refuse
// to complete the handshake with any other — this is what stops a
// network-level impersonation (DNS spoofing, a rogue access point) that a
// merely-encrypted connection would let straight through.
func TestPinnedClientRejectsWrongServer(t *testing.T) {
	realServerID := mustIdentity(t)
	realCert, err := SelfSignedCert(realServerID)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveOnce(t, ln, ServerTLSConfig(realCert))

	clientID := mustIdentity(t)
	clientCert, err := SelfSignedCert(clientID)
	if err != nil {
		t.Fatal(err)
	}
	// The client pins a DIFFERENT key than the one the server actually
	// presents — simulating exactly what happens when a client is
	// redirected to an attacker-controlled endpoint impersonating the real
	// one.
	wrongID := mustIdentity(t)
	wrongPub := wrongID.Public().(ed25519.PublicKey)

	_, err = tls.Dial("tcp", ln.Addr().String(), ClientTLSConfig(clientCert, wrongPub))
	if err == nil {
		t.Fatal("la connessione con la chiave attesa sbagliata è stata accettata")
	}
}

// TestServerRequiresAClientCertificate: the server side of mTLS — a
// handshake with no client certificate at all must fail, not silently
// downgrade to an unauthenticated connection.
func TestServerRequiresAClientCertificate(t *testing.T) {
	serverID := mustIdentity(t)
	serverCert, err := SelfSignedCert(serverID)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveOnce(t, ln, ServerTLSConfig(serverCert))

	// A TLS config with NO client certificate at all -- what a plain
	// unauthenticated attacker would present.
	//
	// In TLS 1.3, Dial itself can return successfully having sent its own
	// handshake flight (including an empty Certificate message) before the
	// server's rejection makes it back — the actual failure surfaces on the
	// first real use of the connection, which is what matters in practice
	// since that's how http.Client experiences it too.
	noCertConfig := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
	conn, dialErr := tls.Dial("tcp", ln.Addr().String(), noCertConfig)
	if dialErr == nil {
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, writeErr := conn.Write([]byte("ping"))
		buf := make([]byte, 4)
		_, readErr := conn.Read(buf)
		if writeErr == nil && readErr == nil {
			t.Fatal("il server ha accettato una connessione senza certificato client")
		}
	}
}

// TestUnpinnedClientAcceptsAnyWellFormedCert documents the deliberately
// permissive path used only for pre-trust discovery calls (Ping,
// FetchIdentity): with no expected key at all, any self-signed Ed25519
// certificate is accepted, since there is nothing yet to compare it against.
func TestUnpinnedClientAcceptsAnyWellFormedCert(t *testing.T) {
	serverID := mustIdentity(t)
	serverCert, err := SelfSignedCert(serverID)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveOnce(t, ln, ServerTLSConfig(serverCert))

	clientID := mustIdentity(t)
	clientCert, err := SelfSignedCert(clientID)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), ClientTLSConfig(clientCert, nil))
	if err != nil {
		t.Fatalf("connessione non pinnata rifiutata inaspettatamente: %v", err)
	}
	conn.Close()
}
