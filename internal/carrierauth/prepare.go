// Package carrierauth describes the directional pairwise carrier credentials
// of one immutable compiler generation. Since address books are removed none
// can be materialized: every pairwise binding is reported unavailable.
package carrierauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

var ErrUnavailable = errors.New("carrierauth: current directional carrier credential is unavailable")
var ErrPrivate = errors.New("carrierauth: prepared carrier credentials are private")

type Status struct {
	BindingID  string `json:"binding_id"`
	Direction  string `json:"direction"`
	PeerNodeID string `json:"peer_node_id"`
	InboundTag string `json:"inbound_tag,omitempty"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
}

type incomingKey struct{ tag, peer string }
type prepared struct {
	status Status
}

type CompilationCredentials struct {
	mu           sync.RWMutex
	closed       bool
	sourceDigest [32]byte
	digest       string
	deadline     time.Time
	incoming     map[incomingKey]prepared
	outgoing     map[string]prepared
}

func (*CompilationCredentials) String() string                 { return "[REDACTED compilation credentials]" }
func (*CompilationCredentials) GoString() string               { return "[REDACTED compilation credentials]" }
func (*CompilationCredentials) MarshalJSON() ([]byte, error)   { return nil, ErrPrivate }
func (*CompilationCredentials) MarshalText() ([]byte, error)   { return nil, ErrPrivate }
func (*CompilationCredentials) MarshalBinary() ([]byte, error) { return nil, ErrPrivate }
func (*CompilationCredentials) UnmarshalJSON([]byte) error     { return ErrPrivate }

func (c *CompilationCredentials) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	clear(c.incoming)
	clear(c.outgoing)
}
func (c *CompilationCredentials) Digest() string {
	if c == nil {
		return ""
	}
	return c.digest
}
func (c *CompilationCredentials) Deadline() time.Time {
	if c == nil {
		return time.Time{}
	}
	return c.deadline
}
func (c *CompilationCredentials) Matches(cfg configstore.Config) bool {
	if c == nil {
		return false
	}
	digest, err := configstore.ContentDigest(cfg)
	c.mu.RLock()
	defer c.mu.RUnlock()
	return err == nil && !c.closed && digest == c.sourceDigest
}
func (c *CompilationCredentials) Status() []Status {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := make([]Status, 0, len(c.incoming)+len(c.outgoing))
	copyStatus := func(p prepared) {
		s := p.status
		if c.closed {
			s.State, s.Reason = "unavailable", "generation_closed"
		}
		result = append(result, s)
	}
	for _, p := range c.incoming {
		copyStatus(p)
	}
	for _, p := range c.outgoing {
		copyStatus(p)
	}
	slices.SortFunc(result, func(a, b Status) int {
		ka, kb := a.BindingID+"/"+a.Direction+"/"+a.InboundTag, b.BindingID+"/"+b.Direction+"/"+b.InboundTag
		if ka < kb {
			return -1
		}
		if ka > kb {
			return 1
		}
		return 0
	})
	return result
}

// Prepare records every enabled pairwise binding of cfg as unavailable.
// Pairwise leaves were materialized from an address book, and books are
// removed, so no pairwise credential exists: the compiler gives those peers
// no account until realm credentials replace this package. store is not read.
// Cancellation and malformed configuration return errors.
func Prepare(ctx context.Context, cfg configstore.Config, store *statestore.Store) (*CompilationCredentials, error) {
	if ctx == nil {
		return nil, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := configstore.Validate(cfg); err != nil {
		return nil, err
	}
	digest, err := configstore.ContentDigest(cfg)
	if err != nil {
		return nil, err
	}
	result := &CompilationCredentials{sourceDigest: digest, incoming: map[incomingKey]prepared{}, outgoing: map[string]prepared{}}
	ids := make([]string, 0, len(cfg.NodeSecurity))
	for id, binding := range cfg.NodeSecurity {
		if binding.CredentialMode == "pairwise" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		binding := cfg.NodeSecurity[id]
		var peer configstore.PeerConfig
		for _, candidate := range cfg.Peers {
			if candidate.Name == binding.PeerName {
				peer = candidate
				break
			}
		}
		reason := "book_unavailable"
		if cfg.Node.Disabled || !binding.Enabled || !peer.Enabled || configstore.IsPeerCredentialQuarantined(peer) {
			reason = "disabled"
		}
		entry := func(direction, tag string) prepared {
			return prepared{status: Status{BindingID: id, Direction: direction, PeerNodeID: peer.NodeID, InboundTag: tag, State: "unavailable", Reason: reason}}
		}
		if peer.Direction.CanDialOutbound() {
			result.outgoing[peer.NodeID] = entry("outgoing", "")
		}
		if peer.Direction.CanAcceptInbound() {
			inbound, err := configstore.ResolveNodeSecurityLocalInbound(cfg, binding.LocalInboundID)
			if err != nil {
				result.Close()
				return nil, err
			}
			p := entry("incoming", configstore.InboundRuntimeTag(inbound))
			if !inbound.Enabled {
				p.status.Reason = "inbound_disabled"
			}
			result.incoming[incomingKey{p.status.InboundTag, peer.NodeID}] = p
		}
	}
	result.finishDigest()
	return result, nil
}

func (c *CompilationCredentials) finishDigest() {
	raw, _ := json.Marshal(struct {
		Config  [32]byte
		Entries []Status
	}{c.sourceDigest, c.Status()})
	digest := sha256.Sum256(append([]byte("xtier/carrier-auth-compilation/v1\x00"), raw...))
	c.digest = hex.EncodeToString(digest[:])
}

// WithOutboundProfile never yields a profile: no pairwise leaf exists.
func (c *CompilationCredentials) WithOutboundProfile(peer string, base configstore.XrayProfile, consumer func(configstore.XrayProfile) error) error {
	return ErrUnavailable
}

// WithInboundProfile never yields a profile: no pairwise leaf exists.
func (c *CompilationCredentials) WithInboundProfile(tag, peer string, base configstore.XrayProfile, consumer func(configstore.XrayProfile) error) error {
	return ErrUnavailable
}
