package orchestrator

import (
	"encoding/json"

	"mutant-db/protocol"
)

func mustEvent(evType string, payload any) protocol.Event {
	data, err := json.Marshal(payload)
	if err != nil {
		panic(err) // payload types are all local structs with only marshalable fields
	}
	return protocol.Event{Type: evType, Data: data}
}

// marshalBody is what a SignedRequest's signature is verified against: the
// exact bytes of the inner Body, so a signature covers what will actually be
// acted on, not just an envelope around it.
func marshalBody(v any) ([]byte, error) {
	return json.Marshal(v)
}
