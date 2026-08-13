// Command client runs a Client-Node daemon: it registers with the
// orchestrator, serves its P2P peer endpoints, runs the local watchdog,
// and exposes a small interactive command line for the demo (store /
// reconstruct / simulate-attack / status).
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"mutant-db/client"
	mcrypto "mutant-db/crypto"
	"mutant-db/mesh"
	"mutant-db/peer"
	"mutant-db/protocol"
	"mutant-db/store"
)

func main() {
	nodeID := flag.String("node-id", "", "identificativo del nodo (obbligatorio)")
	peerAddr := flag.String("peer-addr", ":9001", "indirizzo TCP su cui questo nodo ascolta i pari (host:porta)")
	publicEndpoint := flag.String("public-endpoint", "", "URL con cui gli altri nodi raggiungono questo nodo (default: http://localhost<peer-addr>)")
	orchestratorURL := flag.String("orchestrator", "https://localhost:7001", "URL del server-orchestratore")
	orchestratorKey := flag.String("orchestrator-key", "", "chiave pubblica dell'orchestratore (base64) — se impostata, il collegamento viene rifiutato se qualcun altro risponde a quell'indirizzo")
	dataDir := flag.String("data-dir", "", "cartella dati del nodo (default: ./data/<node-id>)")
	meshOnly := flag.Bool("mesh-only", false, "non registrarsi presso alcun orchestratore: nodo puro host di backup per la mesh fidata (es. il dispositivo di un familiare)")
	healInterval := flag.Duration("heal-interval", 30*time.Second, "intervallo del ciclo di auto-guarigione dei backup")
	healMargin := flag.Int("heal-margin", 1, "margine sopra la soglia prima che l'auto-guarigione intervenga")
	printIdentity := flag.Bool("print-identity", false, "stampa node-id e chiave pubblica di questo dispositivo ed esce, senza contattare alcun orchestratore (usalo per farti invitare da un altro nodo)")
	inviteToken := flag.String("invite", "", "invito ricevuto dall'amministratore (base64); 'self' per avviare questo nodo come radice di fiducia iniziale della propria famiglia/circolo")
	flag.Parse()

	if *nodeID == "" {
		fmt.Fprintln(os.Stderr, "errore: -node-id è obbligatorio")
		os.Exit(1)
	}
	endpoint := *publicEndpoint
	if endpoint == "" {
		endpoint = "https://localhost" + *peerAddr
	}
	dir := *dataDir
	if dir == "" {
		dir = filepath.Join("data", *nodeID)
	}

	// binding is only ever used as a fallback: it protects the root secret
	// on a machine with no TPM (or, on macOS, no Secure Enclave binding —
	// see crypto/tpm_stub.go) reachable at all. On real hardware
	// LoadOrCreateRootHW never looks at it — the TPM's own inability to
	// export its keys is the entire protection.
	root, hardwareBacked, err := mcrypto.LoadOrCreateRootHW(dir, []byte("stand-in-hw-binding:"+*nodeID))
	if err != nil {
		log.Fatalf("impossibile caricare/creare la chiave radice: %v", err)
	}
	if hardwareBacked {
		log.Printf("[%s] chiave radice sigillata dal TPM di questo dispositivo", *nodeID)
	} else {
		log.Printf("[%s] *** nessun TPM/Secure Enclave disponibile: chiave radice protetta solo dal segnaposto software — vedi crypto/seal.go ***", *nodeID)
	}

	if *printIdentity {
		identity, err := mcrypto.DeriveIdentity(root)
		if err != nil {
			log.Fatalf("derivazione dell'identità fallita: %v", err)
		}
		pub := identity.Public().(ed25519.PublicKey)
		fmt.Printf("node-id:     %s\n", *nodeID)
		fmt.Printf("chiave pubblica (base64): %s\n", base64.StdEncoding.EncodeToString(pub))
		fmt.Println("\nconsegna questi due valori a chi amministra l'orchestratore: userà 'invite-create' per autorizzarti.")
		return
	}

	dbPath := filepath.Join(dir, "node.db")
	st, err := store.Open(dbPath, root)
	if err != nil {
		log.Fatalf("impossibile aprire lo store locale: %v", err)
	}
	defer st.Close()

	node, err := client.NewNode(*nodeID, endpoint, *orchestratorURL, st, root)
	if err != nil {
		log.Fatalf("impossibile inizializzare il nodo: %v", err)
	}
	node.SetLocalDBPath(dbPath)

	if *orchestratorKey != "" {
		pub, err := base64.StdEncoding.DecodeString(*orchestratorKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			log.Fatalf("-orchestrator-key non è una chiave Ed25519 valida")
		}
		node.SetOrchestratorPin(pub)
	} else if !*meshOnly {
		log.Println("[" + *nodeID + "] *** nessuna -orchestrator-key: la connessione all'orchestratore non è pinnata e accetta qualunque certificato al primo contatto ***")
	}

	// Resolving the invite needs `node` (either to self-sign or just to read
	// its own pubkey for logging), so this happens after NewNode rather than
	// alongside the other flag parsing above.
	var invite *protocol.Invite
	switch *inviteToken {
	case "":
		// nil: fine for -mesh-only, and for any orchestrator running with no
		// -admin-keys — Register there accepts unadmitted nodes regardless.
	case "self":
		// Bootstraps the very first node in a gated deployment: without this,
		// Register requires an invite, invite-create requires reaching the
		// REPL, and reaching the REPL requires Start (hence Register) to
		// succeed first — a chicken-and-egg problem with no other way out.
		// Signing one's own invite is not a shortcut around admission: it
		// only ever authorizes THIS node's own already-fixed identity to
		// register under its own already-fixed name, which the operator
		// chose on the command line either way.
		inv, err := node.CreateInvite(*nodeID, node.PublicKey(), 100*365*24*time.Hour)
		if err != nil {
			log.Fatalf("auto-invito fallito: %v", err)
		}
		invite = &inv
		log.Printf("[%s] avviato come radice di fiducia (auto-invitato) — usa 'invite-create' per autorizzare altri dispositivi", *nodeID)
	default:
		raw, err := base64.StdEncoding.DecodeString(*inviteToken)
		if err != nil {
			log.Fatalf("-invite non è base64 valido: %v", err)
		}
		var inv protocol.Invite
		if err := json.Unmarshal(raw, &inv); err != nil {
			log.Fatalf("-invite malformato: %v", err)
		}
		invite = &inv
	}
	node.SetInvite(invite)

	// Same identity this node signs every request with, reused as the P2P
	// server's TLS certificate: siblings dialing in already know (or learn
	// via FetchIdentity) exactly this key, so there is no second identity
	// to distribute or keep in sync.
	peerIdentity, err := mcrypto.DeriveIdentity(root)
	if err != nil {
		log.Fatalf("derivazione dell'identità per il server P2P: %v", err)
	}
	peerCert, err := mcrypto.SelfSignedCert(peerIdentity)
	if err != nil {
		log.Fatalf("generazione del certificato TLS per il server P2P: %v", err)
	}

	// Explicit timeouts: the default http.Server has none, so a single
	// peer that opens a connection and then stalls mid-header holds a
	// goroutine and a socket indefinitely. The body limits are generous on
	// purpose — a share of a `backup-db` payload is as large as the whole
	// database and may cross a slow WireGuard link — while the header
	// deadline, which no legitimate client needs, stays short.
	//
	// TLSConfig requires and validates ANY well-formed client certificate
	// (mutual TLS) — it does not by itself say WHICH identity may perform
	// WHICH operation, that is exactly what the signed-request checks in
	// client/auth.go decide once the connection is up.
	peerSrv := &http.Server{
		Addr:              *peerAddr,
		Handler:           node.PeerMux(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Minute,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       120 * time.Second,
		TLSConfig:         mcrypto.ServerTLSConfig(peerCert),
	}
	go func() {
		log.Printf("[%s] server P2P in ascolto su %s (raggiungibile come %s, TLS mutuo)", *nodeID, *peerAddr, endpoint)
		if err := peerSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[%s] server P2P: %v", *nodeID, err)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// give the peer server a moment to bind before registering/announcing
	time.Sleep(200 * time.Millisecond)
	if *meshOnly {
		log.Printf("[%s] modalità solo-mesh: nessuna registrazione presso un orchestratore, solo host di backup", *nodeID)
	} else if err := node.Start(ctx); err != nil {
		log.Fatalf("[%s] avvio fallito: %v", *nodeID, err)
	} else {
		go node.RunHeartbeats(ctx, 5*time.Second)
	}
	go node.Watchdog.Run(ctx, 2*time.Second)
	go node.SelfHeal(ctx, *healInterval, *healMargin)

	log.Printf("[%s] pronto. Digita 'help' per i comandi disponibili.", *nodeID)
	runREPL(node, ctx)
}

func runREPL(node *client.Node, ctx context.Context) {
	scanner := bufio.NewScanner(os.Stdin)
	printHelp()
	for {
		fmt.Print("> ")
		if !scanner.Scan() {
			// stdin closed (e.g. a scripted/piped command batch ended) —
			// the daemon's background services (peer server, heartbeats,
			// watchdog) keep running regardless of the REPL.
			log.Printf("stdin chiuso: il demone resta in esecuzione in background")
			<-ctx.Done()
			return
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "help":
			printHelp()

		case "store":
			if len(fields) != 5 {
				fmt.Println("uso: store <nome-segreto> <percorso-file> <soglia> <totale>")
				continue
			}
			data, err := os.ReadFile(fields[2])
			if err != nil {
				fmt.Println("errore lettura file:", err)
				continue
			}
			threshold, err1 := strconv.Atoi(fields[3])
			total, err2 := strconv.Atoi(fields[4])
			if err1 != nil || err2 != nil {
				fmt.Println("soglia e totale devono essere numeri interi")
				continue
			}
			if err := node.Split(fields[1], data, threshold, total); err != nil {
				fmt.Println("errore:", err)
				continue
			}
			fmt.Printf("ok: %q frammentato in %d quote (soglia %d) e distribuito ai pari\n", fields[1], total, threshold)

		case "reconstruct":
			if len(fields) != 3 {
				fmt.Println("uso: reconstruct <nome-segreto> <file-di-output>")
				continue
			}
			data, err := node.Reconstruct(fields[1])
			if err != nil {
				fmt.Println("errore:", err)
				continue
			}
			if err := os.WriteFile(fields[2], data, 0600); err != nil {
				fmt.Println("errore scrittura file:", err)
				continue
			}
			fmt.Printf("ok: %q ricostruito in %s (%d byte)\n", fields[1], fields[2], len(data))

		case "simulate-attack":
			node.Watchdog.SimulateAttack()
			fmt.Println("ok: reazione immunitaria innescata")

		case "status":
			printStatus(node)

		case "mesh-genkey":
			kp, err := mesh.GenerateKeyPair()
			if err != nil {
				fmt.Println("errore:", err)
				continue
			}
			fmt.Printf("chiave privata (tienila SOLO nel tuo wg-quick, non condividerla): %s\nchiave pubblica (da comunicare ai pari):                    %s\n", kp.PrivateKey, kp.PublicKey)

		case "mesh-add":
			if len(fields) != 4 {
				fmt.Println("uso: mesh-add <nome> <endpoint-http-su-tunnel-wg> <chiave-pubblica-wg>")
				continue
			}
			if err := node.AddMeshPeer(fields[1], fields[2], fields[3]); err != nil {
				fmt.Println("errore:", err)
				continue
			}
			fmt.Printf("ok: %q aggiunto alla mesh fidata (%s)\n", fields[1], fields[2])

		case "mesh-list":
			printMeshPeers(node)

		case "backup":
			if len(fields) != 4 {
				fmt.Println("uso: backup <etichetta> <percorso-file> <soglia>")
				continue
			}
			data, err := os.ReadFile(fields[2])
			if err != nil {
				fmt.Println("errore lettura file:", err)
				continue
			}
			threshold, err := strconv.Atoi(fields[3])
			if err != nil {
				fmt.Println("la soglia deve essere un numero intero")
				continue
			}
			if err := node.Backup(fields[1], data, threshold); err != nil {
				fmt.Println("errore:", err)
				continue
			}
			fmt.Printf("ok: backup %q distribuito sulla mesh fidata (soglia %d)\n", fields[1], threshold)

		case "backup-db":
			if len(fields) != 3 {
				fmt.Println("uso: backup-db <etichetta> <soglia>")
				continue
			}
			threshold, err := strconv.Atoi(fields[2])
			if err != nil {
				fmt.Println("la soglia deve essere un numero intero")
				continue
			}
			data, err := node.ReadOwnDatabaseFile()
			if err != nil {
				fmt.Println("errore lettura database locale:", err)
				continue
			}
			if err := node.Backup(fields[1], data, threshold); err != nil {
				fmt.Println("errore:", err)
				continue
			}
			fmt.Printf("ok: database locale salvato come backup %q sulla mesh fidata (soglia %d)\n", fields[1], threshold)

		case "invite-create":
			if len(fields) < 3 || len(fields) > 4 {
				fmt.Println("uso: invite-create <node-id-del-nuovo-dispositivo> <sua-chiave-pubblica-base64> [validità-ore, default 24]")
				fmt.Println("  la chiave pubblica si ottiene lanciando il nuovo dispositivo con -print-identity")
				continue
			}
			hours := 24
			if len(fields) == 4 {
				h, err := strconv.Atoi(fields[3])
				if err != nil || h <= 0 {
					fmt.Println("la validità deve essere un intero positivo di ore")
					continue
				}
				hours = h
			}
			token, err := createInvite(node, fields[1], fields[2], time.Duration(hours)*time.Hour)
			if err != nil {
				fmt.Println("errore:", err)
				continue
			}
			fmt.Printf("ok: invito per %q valido %dh — consegnalo al nuovo dispositivo:\n\n%s\n\navvialo con: -invite %s\n", fields[1], hours, token, token)

		case "heal-now":
			node.HealNow()
			fmt.Println("ok: ciclo di auto-guarigione eseguito (vedi il log per l'esito)")

		case "refresh":
			if len(fields) != 2 {
				fmt.Println("uso: refresh <nome-segreto>")
				continue
			}
			if err := node.RefreshGroup(fields[1]); err != nil {
				fmt.Println("errore:", err)
				continue
			}
			fmt.Printf("ok: quote di chiave di %q rinfrescate — le precedenti non sono più combinabili\n", fields[1])

		case "migrate":
			if len(fields) != 2 {
				fmt.Println("uso: migrate <nome-segreto>")
				continue
			}
			if err := node.Migrate(fields[1]); err != nil {
				fmt.Println("errore:", err)
				continue
			}
			fmt.Printf("ok: %q migrato allo schema corrente\n", fields[1])

		case "manifests":
			ms, err := node.ListManifests()
			if err != nil {
				fmt.Println("errore:", err)
				continue
			}
			if len(ms) == 0 {
				fmt.Println("nessun manifest posseduto")
				continue
			}
			for _, m := range ms {
				scheme := "legacy (shamir sul plaintext)"
				if m.Params.Scheme() == store.SchemeEncryptThenCode {
					scheme = fmt.Sprintf("cifra-e-codifica k=%d/%d epoca-chiave=%d", m.Params.K, m.Params.N, m.Params.KeyEpoch)
				}
				auth := "firme"
				if m.IsLegacy() {
					auth = "TOKEN CONDIVISO — da migrare"
				}
				fmt.Printf("  %-20s %-8s soglia=%d/%d  %s  auth=%s\n", m.SecretName, m.Kind, m.Threshold, m.Total, scheme, auth)
			}

		case "approve-recovery":
			if len(fields) < 2 || len(fields) > 3 {
				fmt.Println("uso: approve-recovery <group-id|all> [minuti]")
				continue
			}
			minutes := 15
			if len(fields) == 3 {
				m, err := strconv.Atoi(fields[2])
				if err != nil || m <= 0 {
					fmt.Println("i minuti devono essere un intero positivo")
					continue
				}
				minutes = m
			}
			until := node.ApproveRecovery(fields[1], time.Duration(minutes)*time.Minute)
			fmt.Printf("ok: recupero autorizzato per %q fino alle %s — l'altro dispositivo può ora chiedere descrittori e frammento di recupero\n",
				fields[1], until.Format("15:04:05"))

		case "recover-list":
			if len(fields) != 2 {
				fmt.Println("uso: recover-list <endpoint-di-un-detentore>")
				continue
			}
			groups, err := node.DiscoverGroups(fields[1])
			if err != nil {
				fmt.Println("errore:", err)
				continue
			}
			if len(groups) == 0 {
				fmt.Println("nessun gruppo disponibile: il detentore non ha aperto una finestra di approvazione (comando 'approve-recovery' su quel dispositivo)")
				continue
			}
			for _, g := range groups {
				fmt.Printf("  %s  etichetta=%q tipo=%s soglia=%d/%d membri=%d\n",
					g.GroupID, g.Label, g.Kind, g.Threshold, g.Total, len(g.Members))
			}

		case "recover":
			if len(fields) != 4 {
				fmt.Println("uso: recover <endpoint-di-un-detentore> <group-id> <file-di-output>")
				continue
			}
			groups, err := node.DiscoverGroups(fields[1])
			if err != nil {
				fmt.Println("errore:", err)
				continue
			}
			var chosen *peer.GroupDescriptor
			for i := range groups {
				if groups[i].GroupID == fields[2] {
					chosen = &groups[i]
					break
				}
			}
			if chosen == nil {
				fmt.Printf("gruppo %s non presente fra quelli che %s può descrivere\n", fields[2], fields[1])
				continue
			}
			data, err := node.RecoverGroup(*chosen)
			if err != nil {
				fmt.Println("errore:", err)
				continue
			}
			if err := os.WriteFile(fields[3], data, 0600); err != nil {
				fmt.Println("errore scrittura file:", err)
				continue
			}
			fmt.Printf("ok: %q recuperato in %s (%d byte) senza il dispositivo originale\n", chosen.Label, fields[3], len(data))

		case "quit", "exit":
			return

		default:
			fmt.Println("comando sconosciuto — digita 'help'")
		}
	}
}

// createInvite decodes a candidate device's pubkey, has the local node sign
// an invite for it, and returns the token ready to hand to that device's
// -invite flag.
func createInvite(node *client.Node, newNodeID, pubKeyB64 string, validity time.Duration) (string, error) {
	pub, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return "", fmt.Errorf("chiave pubblica non valida: %w", err)
	}
	inv, err := node.CreateInvite(newNodeID, pub, validity)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func printHelp() {
	fmt.Println(`comandi disponibili:
  store <nome-segreto> <percorso-file> <soglia> <totale>     frammenta e distribuisce un file (protocollo di mutazione, via orchestratore)
  reconstruct <nome-segreto> <file-di-output>                 ricostruisce un segreto o un backup precedentemente distribuito
  simulate-attack                                             forza la reazione immunitaria completa (demo)
  status                                                       mostra le quote detenute localmente

  mesh-genkey                                                 genera una coppia di chiavi WireGuard per questo dispositivo
  mesh-add <nome> <endpoint> <chiave-pubblica-wg>              aggiunge un pari alla mesh fidata (backup off-site)
  mesh-list                                                    elenca i pari della mesh fidata
  backup <etichetta> <percorso-file> <soglia>                  frammenta e distribuisce un backup sulla mesh fidata (nessun orchestratore coinvolto)
  backup-db <etichetta> <soglia>                               salva il database locale stesso come backup sulla mesh fidata
  heal-now                                                     forza subito un ciclo di auto-guarigione (backup E segreti posseduti)

  invite-create <node-id> <chiave-pubblica-base64> [ore]       genera un invito per un nuovo dispositivo (default 24h)
  manifests                                                    elenca i gruppi posseduti, con schema e autorizzazione
  refresh <nome-segreto>                                       rinfresco proattivo delle quote di chiave (nessuna ricostruzione)
  migrate <nome-segreto>                                       porta un gruppo legacy allo schema corrente

  approve-recovery <group-id|all> [minuti]                     autorizza un altro dispositivo a recuperare (default 15 minuti)
  recover-list <endpoint-di-un-detentore>                      elenca i gruppi recuperabili da quel detentore
  recover <endpoint> <group-id> <file-di-output>                recupera senza il dispositivo originale

  quit                                                         esce`)
}

func printMeshPeers(node *client.Node) {
	peers, err := node.ListMeshPeers()
	if err != nil {
		fmt.Println("errore:", err)
		return
	}
	if len(peers) == 0 {
		fmt.Println("nessun pari nella mesh fidata")
		return
	}
	for _, p := range peers {
		fmt.Printf("  %s  %s  wg-pubkey=%s\n", p.Name, p.Endpoint, p.WGPublicKey)
	}
}

func printStatus(node *client.Node) {
	pids, err := node.ListLocalFragments()
	if err != nil {
		fmt.Println("errore:", err)
		return
	}
	if len(pids) == 0 {
		fmt.Println("nessuna quota detenuta localmente")
		return
	}
	fmt.Printf("punteggio watchdog corrente: %d\n", node.Watchdog.Score())
	for _, f := range pids {
		fmt.Printf("  pid=%s  gruppo=%s  epoch=%d  soglia=%d/%d\n", f.PID, f.GroupID, f.Epoch, f.Threshold, f.Total)
	}
}
