package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	mcrypto "mutant-db/crypto"
)

// Client is the outbound half of the P2P protocol: what a node uses to
// push shares, fetch shares, and gossip mutation notices to its siblings.
//
// Every connection is TLS with a self-signed certificate built from the
// node's own identity, and the server side always requires one back (see
// crypto.ServerTLSConfig) — that much is unconditional. Whether the SERVER
// side of a given call is additionally pinned to one specific expected key
// depends on whether the caller already knows who it's dialing; see Pinned.
type Client struct {
	HTTP *http.Client
	cert tls.Certificate
}

// NewClient builds a P2P client that presents identity as its TLS client
// certificate on every outbound connection.
func NewClient(identity ed25519.PrivateKey) (*Client, error) {
	cert, err := mcrypto.SelfSignedCert(identity)
	if err != nil {
		return nil, fmt.Errorf("peer: generazione del certificato: %w", err)
	}
	return &Client{
		HTTP: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: mcrypto.ClientTLSConfig(cert, nil)},
		},
		cert: cert,
	}, nil
}

// Pinned returns a client scoped to one already-known peer: every call made
// through it refuses to complete its TLS handshake unless the far end
// presents exactly this public key, on top of whatever the application
// layer's signed requests separately verify. Call sites reach for this the
// moment they have a peer's identity in hand — a roster entry, a group
// member, a manifest — which in practice is everywhere except the handful
// of calls that exist specifically to learn a peer's identity for the first
// time (Ping, FetchIdentity, and a cold recovery's first ListDescriptors),
// which stay on the base, unpinned client.
//
// An empty pubkey returns the receiver unchanged rather than erroring: a
// caller with no key yet (a legacy manifest predating identity keys) simply
// gets the same unpinned behavior it would get by not calling Pinned at all.
func (c *Client) Pinned(expectedPub []byte) *Client {
	if len(expectedPub) != ed25519.PublicKeySize {
		return c
	}
	return &Client{
		HTTP: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: mcrypto.ClientTLSConfig(c.cert, ed25519.PublicKey(expectedPub))},
		},
		cert: c.cert,
	}
}

func (c *Client) DeliverShare(endpoint string, req DeliverShareRequest) error {
	return c.postJSON(endpoint+"/peer/deliver", req)
}

// Signer produces the signed envelopes that authorize group operations. The
// caller holds either the group owner's identity key or a recovery key
// reassembled from holder fragments; both are accepted by holders, and this
// interface is what lets the same call sites serve the normal path and the
// after-device-loss path.
type Signer interface {
	SignRequest(purpose, groupID string, nonce []byte, expiresAt int64, body []byte) []byte
}

// requestTTL bounds how long a signed request stays valid. Short enough
// that a captured envelope is useless almost immediately, long enough to
// tolerate ordinary clock skew between a user's own devices.
const requestTTL = 60 * time.Second

func newEnvelope(s Signer, purpose, groupID string, body []byte) (SignedRequest, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return SignedRequest{}, err
	}
	expires := time.Now().Add(requestTTL).Unix()
	return SignedRequest{
		GroupID:   groupID,
		Purpose:   purpose,
		Nonce:     nonce,
		ExpiresAt: expires,
		Signature: s.SignRequest(purpose, groupID, nonce, expires, body),
	}, nil
}

// FetchGroupShareSigned asks a holder for its decrypted share, authorized
// by a signature instead of a shared secret.
func (c *Client) FetchGroupShareSigned(endpoint, groupID string, s Signer) (ShareResponse, error) {
	env, err := newEnvelope(s, PurposeFetch, groupID, nil)
	if err != nil {
		return ShareResponse{}, err
	}
	var out ShareResponse
	err = c.postForJSON(endpoint+"/peer/group/"+groupID+"/share", env, &out)
	return out, err
}

// CheckPresenceSigned is the no-reveal liveness check on the signed path.
func (c *Client) CheckPresenceSigned(endpoint, groupID string, s Signer) (PresenceResponse, error) {
	env, err := newEnvelope(s, PurposePresence, groupID, nil)
	if err != nil {
		return PresenceResponse{}, err
	}
	var out PresenceResponse
	if err := c.postForJSON(endpoint+"/peer/group/"+groupID+"/presence", env, &out); err != nil {
		return PresenceResponse{Present: false}, nil
	}
	return out, nil
}

// NotifyMutationSigned gossips a rotation, signed by the mutating member
// and verified by the receiver against the roster the owner handed out.
func (c *Client) NotifyMutationSigned(endpoint string, groupID string, body NoticeBody, s Signer) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	env, err := newEnvelope(s, PurposeNotice, groupID, raw)
	if err != nil {
		return err
	}
	return c.postJSON(endpoint+"/peer/mutation-notice-signed", SignedNoticeRequest{Request: env, Body: body})
}

// RefreshPrepare opens a round on one holder.
func (c *Client) RefreshPrepare(endpoint, groupID string, round uint64, dealers int, s Signer) error {
	env, err := newEnvelope(s, PurposeRefresh, groupID, roundBody(round))
	if err != nil {
		return err
	}
	return c.postJSON(endpoint+"/peer/group/"+groupID+"/refresh/prepare",
		RefreshPrepare{Request: env, Round: round, Dealers: dealers})
}

// RefreshDeal tells a holder to distribute its own updates. Separate from
// RefreshPrepare so every round is open everywhere before any update moves.
func (c *Client) RefreshDeal(endpoint, groupID string, round uint64, s Signer) error {
	env, err := newEnvelope(s, PurposeRefresh, groupID, roundBody(round))
	if err != nil {
		return err
	}
	return c.postJSON(endpoint+"/peer/group/"+groupID+"/refresh/deal",
		RefreshPrepare{Request: env, Round: round})
}

// SendRefreshDelta hands one dealer's update to one holder. Signed by the
// dealer itself: the coordinator must not be able to inject updates.
func (c *Client) SendRefreshDelta(endpoint, groupID string, dealerIndex int, round uint64, delta []byte, s Signer) error {
	body := append(roundBody(round), delta...)
	env, err := newEnvelope(s, PurposeDelta, groupID, body)
	if err != nil {
		return err
	}
	return c.postJSON(endpoint+"/peer/group/"+groupID+"/refresh/delta",
		RefreshDelta{Request: env, Round: round, DealerIndex: dealerIndex, Delta: delta})
}

// RefreshStatus asks a holder whether it has everything it needs to commit.
func (c *Client) RefreshStatus(endpoint, groupID string, round uint64, s Signer) (RefreshStatusResponse, error) {
	env, err := newEnvelope(s, PurposeRefresh, groupID, roundBody(round))
	if err != nil {
		return RefreshStatusResponse{}, err
	}
	var out RefreshStatusResponse
	err = c.postForJSON(endpoint+"/peer/group/"+groupID+"/refresh/status",
		RefreshPrepare{Request: env, Round: round}, &out)
	return out, err
}

// RefreshDecide commits or aborts a round on one holder.
func (c *Client) RefreshDecide(endpoint, groupID string, round uint64, commit bool, s Signer) error {
	env, err := newEnvelope(s, PurposeRefresh, groupID, roundBody(round))
	if err != nil {
		return err
	}
	return c.postJSON(endpoint+"/peer/group/"+groupID+"/refresh/decide",
		RefreshDecision{Request: env, Round: round, Commit: commit})
}

// Retire asks a holder to drop a migrated group's fragment.
func (c *Client) Retire(endpoint, groupID, groupToken string, s Signer) error {
	req := RetireRequest{GroupID: groupID, GroupToken: groupToken}
	if s != nil {
		env, err := newEnvelope(s, PurposeRetire, groupID, nil)
		if err != nil {
			return err
		}
		req.Request = env
	}
	return c.postJSON(endpoint+"/peer/group/"+groupID+"/retire", req)
}

func roundBody(round uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], round)
	return b[:]
}

// ListDescriptors asks a holder what groups it keeps. Used only during a
// recovery, and gated on the holder's side by an operator-opened approval
// window — the manifest that would normally answer this question died with
// the lost device.
func (c *Client) ListDescriptors(endpoint string) (DescriptorsResponse, error) {
	var out DescriptorsResponse
	err := c.postForJSON(endpoint+"/peer/recovery/descriptors", struct{}{}, &out)
	return out, err
}

// FetchRecoveryShare collects one fragment of a group's recovery seed.
func (c *Client) FetchRecoveryShare(endpoint, groupID string) (RecoveryShareResponse, error) {
	var out RecoveryShareResponse
	err := c.postForJSON(endpoint+"/peer/group/"+groupID+"/recovery-share", struct{}{}, &out)
	return out, err
}

// Ping is the cheapest possible liveness check: "is anyone home at this
// endpoint at all," with no authentication and no information beyond
// that — reachability itself already implies WireGuard-mesh membership.
func (c *Client) Ping(endpoint string) error {
	resp, err := c.HTTP.Get(endpoint + "/peer/ping")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("peer: ping %s -> %s", endpoint, resp.Status)
	}
	return nil
}

// FetchIdentity asks a peer which key it signs with.
func (c *Client) FetchIdentity(endpoint string) (IdentityResponse, error) {
	resp, err := c.HTTP.Get(endpoint + "/peer/identity")
	if err != nil {
		return IdentityResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return IdentityResponse{}, fmt.Errorf("peer: identity %s -> %s", endpoint, resp.Status)
	}
	var out IdentityResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return IdentityResponse{}, err
	}
	return out, nil
}

// CheckPresence asks whether a peer still holds a live share for
// groupID, without ever causing it to decrypt/reveal that share.
func (c *Client) CheckPresence(endpoint, groupID, groupToken string) (PresenceResponse, error) {
	httpReq, err := http.NewRequest(http.MethodGet, endpoint+"/peer/group/"+groupID+"/status", nil)
	if err != nil {
		return PresenceResponse{}, err
	}
	httpReq.Header.Set("X-Group-Token", groupToken)
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return PresenceResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return PresenceResponse{Present: false}, nil
	}
	var out PresenceResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return PresenceResponse{}, err
	}
	return out, nil
}

func (c *Client) NotifyMutation(endpoint string, req MutationNoticeRequest) error {
	return c.postJSON(endpoint+"/peer/mutation-notice", req)
}

// FetchGroupShare asks a peer for its current (already decrypted) share
// of groupID, authenticating with the group's shared token. Addressing by
// group_id rather than a specific pid means reconstruction works even if
// the peer has mutated since the requester last heard about it.
func (c *Client) FetchGroupShare(endpoint, groupID, groupToken string) (ShareResponse, error) {
	httpReq, err := http.NewRequest(http.MethodGet, endpoint+"/peer/group/"+groupID, nil)
	if err != nil {
		return ShareResponse{}, err
	}
	httpReq.Header.Set("X-Group-Token", groupToken)
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return ShareResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return ShareResponse{}, fmt.Errorf("peer: fetch gruppo %s -> %s: %s", groupID, resp.Status, string(b))
	}
	var out ShareResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ShareResponse{}, err
	}
	return out, nil
}

func (c *Client) postJSON(url string, in any) error {
	return c.postForJSON(url, in, nil)
}

func (c *Client) postForJSON(url string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("peer: POST %s -> %s: %s", url, resp.Status, string(b))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
