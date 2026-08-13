package orchestrator

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"mutant-db/protocol"
)

// NewMux builds the orchestrator's HTTP surface. Every handler here only
// ever touches pseudonyms, endpoints and epochs — see orchestrator.go's
// package doc for why that boundary matters.
func NewMux(o *Orchestrator) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.RegisterRequest
		if !decode(w, r, &req) {
			return
		}
		if err := o.Register(req); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		encode(w, protocol.RegisterResponse{OK: true})
	})

	mux.HandleFunc("POST /route/announce", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.SignedRouteAnnounce
		if !decode(w, r, &req) {
			return
		}
		if err := o.AnnounceRoute(req); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.SignedHeartbeat
		if !decode(w, r, &req) {
			return
		}
		if err := o.Heartbeat(req); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /mutation/ack", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.SignedMutationAck
		if !decode(w, r, &req) {
			return
		}
		if err := o.Ack(req); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /alert", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.SignedAlert
		if !decode(w, r, &req) {
			return
		}
		ok, err := o.Alert(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if !ok {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /map", func(w http.ResponseWriter, r *http.Request) {
		encode(w, o.Snapshot())
	})

	mux.HandleFunc("GET /nodes", func(w http.ResponseWriter, r *http.Request) {
		encode(w, o.Nodes())
	})

	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		req, err := signedRequestFromQuery(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		ch, unsubscribe, err := o.Subscribe(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		defer unsubscribe()

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		ctx := r.Context()
		for {
			select {
			case ev, open := <-ch:
				if !open {
					return
				}
				fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, ev.Data)
				flusher.Flush()
			case <-ctx.Done():
				return
			}
		}
	})

	return mux
}

// signedRequestFromQuery decodes the auth proof for /events from query
// parameters, since a GET carries no body to sign over. The preimage this
// covers is identical to any other SignedRequest's (node_id, purpose, nonce,
// expiry — see crypto.RequestPreimage with an empty body), so the client
// side reuses the exact same signing call as every other orchestrator
// request.
func signedRequestFromQuery(r *http.Request) (protocol.SignedRequest, error) {
	q := r.URL.Query()
	nodeID := q.Get("node_id")
	if nodeID == "" {
		return protocol.SignedRequest{}, fmt.Errorf("missing node_id")
	}
	var req protocol.SignedRequest
	req.NodeID = nodeID
	if nonceHex := q.Get("nonce"); nonceHex != "" {
		nonce, err := decodeHex(nonceHex)
		if err != nil {
			return protocol.SignedRequest{}, fmt.Errorf("nonce non valido")
		}
		req.Nonce = nonce
	}
	if expStr := q.Get("expires_at"); expStr != "" {
		exp, err := decodeInt(expStr)
		if err != nil {
			return protocol.SignedRequest{}, fmt.Errorf("expires_at non valido")
		}
		req.ExpiresAt = exp
	}
	if sigHex := q.Get("signature"); sigHex != "" {
		sig, err := decodeHex(sigHex)
		if err != nil {
			return protocol.SignedRequest{}, fmt.Errorf("signature non valida")
		}
		req.Signature = sig
	}
	return req, nil
}

func decodeHex(s string) ([]byte, error)  { return hex.DecodeString(s) }
func decodeInt(s string) (int64, error)   { return strconv.ParseInt(s, 10, 64) }

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func encode(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
