// Command orchestrator runs the Server-Orchestrator: blind routing table,
// mutation seed dispatch, delta gossip. It never sees fragment content or
// keys — see orchestrator/orchestrator.go.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	mcrypto "mutant-db/crypto"
	"mutant-db/orchestrator"
)

func main() {
	addr := flag.String("addr", ":7001", "indirizzo di ascolto")
	dataDir := flag.String("data-dir", "./data/orchestrator", "cartella dati dell'orchestratore (la propria chiave d'identità)")
	interval := flag.Duration("mutation-interval", 20*time.Second, "intervallo base tra mutazioni pianificate")
	jitter := flag.Duration("mutation-jitter", 15*time.Second, "jitter casuale aggiunto all'intervallo")
	adminKeysFlag := flag.String("admin-keys", "", "chiavi pubbliche (base64, separate da virgola) autorizzate a invitare nuovi nodi — se vuoto, registrazione aperta a chiunque")
	printIdentity := flag.Bool("print-identity", false, "stampa la chiave pubblica dell'orchestratore ed esce, senza avviare alcun server")
	flag.Parse()

	// The orchestrator gets its own long-term identity, exactly like a
	// client node — see cmd/client/main.go's identical call for what
	// hardwareBacked means and why binding is only a fallback.
	root, hardwareBacked, err := mcrypto.LoadOrCreateRootHW(*dataDir, []byte("stand-in-hw-binding:orchestrator"))
	if err != nil {
		log.Fatalf("impossibile caricare/creare la chiave radice: %v", err)
	}
	if hardwareBacked {
		log.Println("[orchestrator] chiave radice sigillata dal TPM di questa macchina")
	} else {
		log.Println("[orchestrator] *** nessun TPM/Secure Enclave disponibile: chiave radice protetta solo dal segnaposto software — vedi crypto/seal.go ***")
	}
	identity, err := mcrypto.DeriveIdentity(root)
	if err != nil {
		log.Fatalf("derivazione dell'identità fallita: %v", err)
	}
	pub := identity.Public().(ed25519.PublicKey)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	if *printIdentity {
		log.Printf("chiave pubblica dell'orchestratore (base64): %s", pubB64)
		log.Println("distribuiscila ai client con -orchestrator-key per proteggerli da un'impersonificazione di rete.")
		return
	}

	o := orchestrator.New()
	o.MutationInterval = *interval
	o.MutationJitter = *jitter

	if *adminKeysFlag == "" {
		log.Println("[orchestrator] *** MODALITÀ APERTA: nessuna -admin-keys configurata — chiunque può registrarsi come qualunque nodo. Vedi 'invite-create' sul client per passare alla modalità con lista di ammissione. ***")
	} else {
		var keys []ed25519.PublicKey
		for _, raw := range strings.Split(*adminKeysFlag, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			b, err := base64.StdEncoding.DecodeString(raw)
			if err != nil || len(b) != ed25519.PublicKeySize {
				log.Fatalf("[orchestrator] -admin-keys: chiave non valida %q", raw)
			}
			keys = append(keys, ed25519.PublicKey(b))
		}
		o.SetAdminKeys(keys)
		log.Printf("[orchestrator] modalità con lista di ammissione: %d chiave/i amministratrice/i configurata/e", len(keys))
	}

	stop := make(chan struct{})
	go o.RunScheduledMutations(stop)

	cert, err := mcrypto.SelfSignedCert(identity)
	if err != nil {
		log.Fatalf("generazione del certificato TLS: %v", err)
	}
	// Only ReadHeaderTimeout, deliberately. /events is a long-lived SSE
	// stream: a WriteTimeout would sever it on a schedule, and a
	// ReadTimeout would leave a stale read deadline on the connection for
	// the whole life of the stream. Capping the header phase closes the
	// slow-header hole — the one that costs an attacker nothing — without
	// touching the streaming handler.
	srv := &http.Server{
		Addr:              *addr,
		Handler:           orchestrator.NewMux(o),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         mcrypto.ServerTLSConfig(cert),
	}

	go func() {
		log.Printf("[orchestrator] in ascolto su %s (TLS mtuo, mutazioni ogni %s±%s)", *addr, *interval, *jitter)
		log.Printf("[orchestrator] chiave pubblica: %s (da distribuire ai client con -orchestrator-key)", pubB64)
		if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[orchestrator] errore server: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("[orchestrator] arresto in corso...")
	close(stop)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
}
