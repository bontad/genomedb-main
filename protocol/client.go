package protocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	mcrypto "mutant-db/crypto"
)

// OrchestratorClient is the thin HTTP client a client-daemon uses to speak
// the protocol to the Server-Orchestrator.
//
// Every connection is TLS with mutual authentication: this client presents
// its own identity as a client certificate (the orchestrator requires one
// from anyone at all, see crypto.ServerTLSConfig), and if orchestratorPub is
// known, this client additionally pins the orchestrator's certificate to
// that exact key. Pinning and the invite system solve different problems —
// see client.Node.SetOrchestratorPin's doc comment for the distinction.
type OrchestratorClient struct {
	BaseURL string
	HTTP    *http.Client
	// Stream is used only for the long-lived /events channel. It must NOT
	// carry a Client.Timeout: that deadline covers reading the response
	// body too, so a timeout here silently truncates the SSE stream after
	// it expires (and with it every pushed mutation seed). The stream's
	// lifetime is bounded by the request context instead.
	Stream *http.Client

	// identity signs every call this client makes. Every node has one —
	// derived from its sealed root secret — so signing is not optional
	// configuration, just always-on proof of who is calling.
	identity ed25519.PrivateKey
}

// NewOrchestratorClient builds a client for baseURL, which must be an
// https:// address — the orchestrator no longer speaks plain HTTP at all
// (see cmd/orchestrator/main.go). orchestratorPub pins the orchestrator's
// certificate if known; pass nil to accept any well-formed certificate on
// first contact (logged loudly as a gap by the caller, same honesty pattern
// as an ungated orchestrator).
func NewOrchestratorClient(baseURL string, identity ed25519.PrivateKey, orchestratorPub ed25519.PublicKey) *OrchestratorClient {
	cert, err := mcrypto.SelfSignedCert(identity)
	if err != nil {
		// identity is always a valid, already-derived Ed25519 key by the
		// time any caller reaches this constructor; a failure here would
		// mean crypto/rand itself is broken, which nothing downstream could
		// recover from either.
		panic(fmt.Sprintf("protocol: generazione del certificato: %v", err))
	}
	tlsConfig := mcrypto.ClientTLSConfig(cert, orchestratorPub)
	return &OrchestratorClient{
		BaseURL:  baseURL,
		HTTP:     &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}},
		Stream:   &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}},
		identity: identity,
	}
}

func (c *OrchestratorClient) sign(purpose, nodeID string, body []byte) SignedRequest {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	expires := time.Now().Add(45 * time.Second).Unix()
	return SignedRequest{
		NodeID: nodeID, Nonce: nonce, ExpiresAt: expires,
		Signature: mcrypto.SignRequest(c.identity, purpose, nodeID, nonce, expires, body),
	}
}

func (c *OrchestratorClient) postJSON(path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Post(c.BaseURL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("protocol: %s -> %s: %s", path, resp.Status, string(b))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Register admits this node with the orchestrator. invite is nil for a
// deployment running in open mode; a gated deployment rejects registration
// without one (see orchestrator.Orchestrator.SetAdminKeys).
func (c *OrchestratorClient) Register(nodeID, endpoint string, invite *Invite) error {
	req := RegisterRequest{
		NodeID: nodeID, Endpoint: endpoint,
		PubKey: []byte(c.identity.Public().(ed25519.PublicKey)),
		Invite: invite,
		Request: c.sign(PurposeRegister, nodeID, []byte(endpoint)),
	}
	var resp RegisterResponse
	return c.postJSON("/register", req, &resp)
}

func (c *OrchestratorClient) AnnounceRoute(a RouteAnnounce) error {
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return c.postJSON("/route/announce", SignedRouteAnnounce{
		Request: c.sign(PurposeAnnounce, a.NodeID, body), Body: a,
	}, nil)
}

func (c *OrchestratorClient) Heartbeat(hb Heartbeat) error {
	body, err := json.Marshal(hb)
	if err != nil {
		return err
	}
	return c.postJSON("/heartbeat", SignedHeartbeat{
		Request: c.sign(PurposeHeartbeat, hb.NodeID, body), Body: hb,
	}, nil)
}

func (c *OrchestratorClient) Ack(ack MutationAck) error {
	body, err := json.Marshal(ack)
	if err != nil {
		return err
	}
	return c.postJSON("/mutation/ack", SignedMutationAck{
		Request: c.sign(PurposeAck, ack.NodeID, body), Body: ack,
	}, nil)
}

func (c *OrchestratorClient) Alert(alert ImmuneAlert) error {
	body, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	return c.postJSON("/alert", SignedAlert{
		Request: c.sign(PurposeAlert, alert.NodeID, body), Body: alert,
	}, nil)
}

// ListNodes fetches the public node directory (node_id -> endpoint), used
// for peer discovery when splitting a new secret.
func (c *OrchestratorClient) ListNodes() ([]NodeInfo, error) {
	resp, err := c.HTTP.Get(c.BaseURL + "/nodes")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var nodes []NodeInfo
	if err := json.NewDecoder(resp.Body).Decode(&nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

// GetMap fetches a full routing-table snapshot. Used for initial peer
// discovery (finding the endpoint currently serving a pseudo-ID) — the
// incremental path for staying in sync is the /events delta stream.
func (c *OrchestratorClient) GetMap() ([]RouteEntry, error) {
	resp, err := c.HTTP.Get(c.BaseURL + "/map")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var entries []RouteEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// Event is one Server-Sent Event delivered on the control channel.
type Event struct {
	Type string // "mutation_seed" | "map_delta"
	Data json.RawMessage
}

// SubscribeEvents opens the persistent control channel and streams
// server-pushed MUTATION_SEED and MAP_DELTA events until ctx is
// cancelled or the connection drops (caller is expected to retry).
//
// The subscription itself is signed — a GET carries no body, so the proof
// travels as query parameters over the same preimage every other call uses
// (see crypto.RequestPreimage with an empty body). Before this, anyone could
// subscribe under any node_id with no proof at all and silently steal that
// node's future event delivery — see the pentest finding this closes.
func (c *OrchestratorClient) SubscribeEvents(ctx context.Context, nodeID string) (<-chan Event, error) {
	env := c.sign(PurposeEvents, nodeID, nil)
	q := url.Values{}
	q.Set("node_id", nodeID)
	q.Set("nonce", fmt.Sprintf("%x", env.Nonce))
	q.Set("expires_at", strconv.FormatInt(env.ExpiresAt, 10))
	q.Set("signature", fmt.Sprintf("%x", env.Signature))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/events?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Stream.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return nil, fmt.Errorf("protocol: /events -> %s: %s", resp.Status, string(b))
	}

	ch := make(chan Event, 16)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		var evType string
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				evType = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data := strings.TrimPrefix(line, "data: ")
				select {
				case ch <- Event{Type: evType, Data: json.RawMessage(data)}:
				case <-ctx.Done():
					return
				}
			case line == "":
				// event boundary, nothing to do
			}
		}
	}()
	return ch, nil
}
