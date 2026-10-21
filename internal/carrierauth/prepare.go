// Package carrierauth materializes local, directional carrier leaves for one
// immutable compiler generation. No secret is written to saved peer profiles.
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

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

var ErrUnavailable = errors.New("carrierauth: current directional carrier credential is unavailable")
var ErrPrivate = errors.New("carrierauth: prepared carrier credentials are private")

type Status struct {
	BindingID  string                           `json:"binding_id"`
	Direction  string                           `json:"direction"`
	PeerNodeID string                           `json:"peer_node_id"`
	InboundTag string                           `json:"inbound_tag,omitempty"`
	State      string                           `json:"state"`
	Reason     string                           `json:"reason,omitempty"`
	Info       *bookstore.CarrierCredentialInfo `json:"credential_binding,omitempty"`
}

type incomingKey struct{ tag, peer string }
type prepared struct {
	status Status
	uuid   string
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
		if s.Info != nil {
			info := *s.Info
			s.Info = &info
			if !info.ValidUntil.After(time.Now()) {
				s.State, s.Reason = "unavailable", "credential_expired"
			}
		}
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

// Prepare may read the protected books and must be called outside ConfigLock.
// Readiness failure is retained as a deny entry; cancellation and malformed
// durable configuration return errors instead of a partly prepared generation.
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
	bindings := map[string]configstore.NodeSecurityBinding{}
	ids := make([]string, 0, len(cfg.NodeSecurity))
	for id, binding := range cfg.NodeSecurity {
		if binding.CredentialMode == "pairwise" {
			bindings[id] = binding
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	if len(ids) == 0 {
		result.finishDigest()
		return result, nil
	}
	var manager *bookstore.Manager
	if store != nil {
		var root *identity.Identity
		err = configstore.WithStoreLock(store, func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			actual, err := configstore.LoadStoreExisting(store)
			if err != nil {
				return err
			}
			actualDigest, err := configstore.ContentDigest(actual)
			if err != nil || actualDigest != digest {
				return ErrUnavailable
			}
			root, err = identity.LoadStore(store)
			if err != nil {
				return err
			}
			if actual.Node.NodeID != root.NodeID().String() || actual.Node.PublicKey != root.Public().PublicKey {
				return ErrUnavailable
			}
			return nil
		})
		if err == nil {
			manager, _ = bookstore.NewManager(store, root)
		}
	}
	local, localErr := identity.ParseNodeID(cfg.Node.NodeID)
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			result.Close()
			return nil, err
		}
		binding := bindings[id]
		var peer configstore.PeerConfig
		for _, candidate := range cfg.Peers {
			if candidate.Name == binding.PeerName {
				peer = candidate
				break
			}
		}
		peerID, peerErr := identity.ParseNodeID(peer.NodeID)
		baseReason := ""
		if cfg.Node.Disabled || !binding.Enabled || !peer.Enabled || configstore.IsPeerCredentialQuarantined(peer) {
			baseReason = "disabled"
		} else if manager == nil || localErr != nil || peerErr != nil {
			baseReason = "book_unavailable"
		}
		build := func(direction, tag, inbound string, source, target identity.NodeID) prepared {
			p := prepared{status: Status{BindingID: id, Direction: direction, PeerNodeID: peer.NodeID, InboundTag: tag, State: "unavailable", Reason: baseReason}}
			if p.status.Reason != "" {
				return p
			}
			p.status.Reason = "authorization_unavailable"
			// Every permitted protocol service uses the same direction/inbound
			// leaf. At least one explicit currently authorized use is mandatory;
			// the subsequent NodeSession still enforces its exact service grant.
			for _, service := range []string{"rendr", "relay", "forward", "address-sync", "credentials"} {
				credential, err := manager.MaterializeCarrier(ctx, binding.BookID, source, target, inbound, service, time.Now().UTC())
				if err != nil {
					continue
				}
				if err := credential.WithVLESSUUID(func(uuid string) error {
					if configstore.IsVLESSCredentialQuarantined(cfg, uuid) {
						return ErrUnavailable
					}
					p.uuid = uuid
					return nil
				}); err != nil {
					p.uuid = ""
					continue
				}
				info := credential.Info()
				p.status.Info = &info
				p.status.State, p.status.Reason = "prepared", ""
				break
			}
			return p
		}
		if peer.Direction.CanDialOutbound() {
			result.outgoing[peer.NodeID] = build("outgoing", "", binding.RemoteInboundID, local, peerID)
		}
		if peer.Direction.CanAcceptInbound() {
			inbound, err := configstore.ResolveNodeSecurityLocalInbound(cfg, binding.LocalInboundID)
			if err != nil {
				result.Close()
				return nil, err
			}
			tag := configstore.InboundRuntimeTag(inbound)
			p := build("incoming", tag, binding.LocalInboundID, peerID, local)
			if !inbound.Enabled {
				p.uuid = ""
				p.status.State, p.status.Reason = "unavailable", "inbound_disabled"
				p.status.Info = nil
			}
			result.incoming[incomingKey{tag, peer.NodeID}] = p
		}
	}
	if err := ctx.Err(); err != nil {
		result.Close()
		return nil, err
	}
	result.finishDigest()
	return result, nil
}

func (c *CompilationCredentials) finishDigest() {
	statuses := c.Status()
	for i := range statuses {
		if statuses[i].Info != nil {
			info := *statuses[i].Info
			info.NotBefore = time.Time{}
			statuses[i].Info = &info
			if c.deadline.IsZero() || info.ValidUntil.Before(c.deadline) {
				c.deadline = info.ValidUntil
			}
		}
	}
	raw, _ := json.Marshal(struct {
		Config  [32]byte
		Entries []Status
	}{c.sourceDigest, statuses})
	digest := sha256.Sum256(append([]byte("xtier/carrier-auth-compilation/v1\x00"), raw...))
	c.digest = hex.EncodeToString(digest[:])
}

func privateProfile(base configstore.XrayProfile, uuid string) (configstore.XrayProfile, error) {
	if base.Kind != "vless" || base.VLESS == nil || uuid == "" {
		return configstore.XrayProfile{}, ErrUnavailable
	}
	copy := base
	copy.Options = map[string]string{}
	for key, value := range base.Options {
		copy.Options[key] = value
	}
	vless := *base.VLESS
	vless.UUID = uuid
	vless.CredentialMode = ""
	copy.VLESS = &vless
	return copy, nil
}

func (c *CompilationCredentials) withProfile(p prepared, base configstore.XrayProfile, consumer func(configstore.XrayProfile) error) error {
	if consumer == nil || p.uuid == "" || p.status.Info == nil || time.Now().Before(p.status.Info.NotBefore) || !p.status.Info.ValidUntil.After(time.Now()) {
		return ErrUnavailable
	}
	profile, err := privateProfile(base, p.uuid)
	if err != nil {
		return err
	}
	return consumer(profile)
}
func (c *CompilationCredentials) WithOutboundProfile(peer string, base configstore.XrayProfile, consumer func(configstore.XrayProfile) error) error {
	if c == nil {
		return ErrUnavailable
	}
	c.mu.RLock()
	p, ok := c.outgoing[peer]
	closed := c.closed
	c.mu.RUnlock()
	if closed || !ok {
		return ErrUnavailable
	}
	return c.withProfile(p, base, consumer)
}
func (c *CompilationCredentials) WithInboundProfile(tag, peer string, base configstore.XrayProfile, consumer func(configstore.XrayProfile) error) error {
	if c == nil {
		return ErrUnavailable
	}
	c.mu.RLock()
	p, ok := c.incoming[incomingKey{tag, peer}]
	closed := c.closed
	c.mu.RUnlock()
	if closed || !ok {
		return ErrUnavailable
	}
	return c.withProfile(p, base, consumer)
}
