package traversalquic

import (
	"bytes"
	"encoding/json"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/traversal"
)

type PrepareRequest struct {
	ID, BookID, PeerID, InboundID, Action, SourceIP, OutputFile string
	InterfaceIndex                                              int
	Port                                                        uint16
}
type AcceptRequest struct {
	ID, BookID, PeerID, PeerFile, OutputFile, SourceIP string
	InterfaceIndex                                     int
	Port                                               uint16
}
type ManualView struct {
	ID              string    `json:"id"`
	BookID          string    `json:"book_id"`
	PeerID          string    `json:"peer_id"`
	State           string    `json:"state"`
	LocalEndpoint   string    `json:"local_endpoint"`
	ExpiresAt       time.Time `json:"expires_at"`
	FailureCode     string    `json:"failure_code,omitempty"`
	StreamAvailable bool      `json:"stream_available"`
}

// ManualSignal is always secret-bearing because Peer includes ICE credentials.
// Only canonical private-file encoding below may export it.
type ManualSignal struct {
	Version     uint32            `json:"version"`
	Phase       string            `json:"phase"`
	ID          string            `json:"id"`
	BookID      string            `json:"book_id"`
	Initiator   identity.NodeID   `json:"initiator"`
	Target      identity.NodeID   `json:"target"`
	InboundID   string            `json:"inbound_id"`
	Action      string            `json:"action"`
	ExpiresAt   time.Time         `json:"expires_at"`
	Peer        traversal.Peer    `json:"peer"`
	Certificate []byte            `json:"certificate"`
	OfferDigest string            `json:"offer_digest,omitempty"`
	OfferWire   []byte            `json:"offer_wire,omitempty"`
	Ticket      *traversal.Ticket `json:"ticket,omitempty"`
}

func (ManualSignal) String() string   { return "[private manual traversal signal]" }
func (ManualSignal) GoString() string { return "[private manual traversal signal]" }
func EncodeManual(signal ManualSignal) ([]byte, error) {
	raw, err := json.Marshal(signal)
	if err != nil || len(raw) > 16<<10 {
		return nil, traversal.ErrInvalid
	}
	defer clear(raw)
	return addressbook.CanonicalPayload(raw)
}
func DecodeManual(raw []byte) (ManualSignal, error) {
	if len(raw) == 0 || len(raw) > 16<<10 {
		return ManualSignal{}, traversal.ErrInvalid
	}
	var value ManualSignal
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF || value.Version != 1 {
		return ManualSignal{}, traversal.ErrInvalid
	}
	canonical, err := EncodeManual(value)
	if err != nil || !bytes.Equal(canonical, raw) {
		return ManualSignal{}, traversal.ErrInvalid
	}
	return value, nil
}
