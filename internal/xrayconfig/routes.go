package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
)

// DirectRouteAssurance names the authentication a route carrier relies on:
// Xray's own authentication of the carrier, and nothing after it.
const DirectRouteAssurance = "xray_bearer"

// RouteStateWaitingForRealm marks a route whose hops cannot be reached yet:
// how each hop is reached is derived from the realm directory (M2).
const RouteStateWaitingForRealm = "waiting_for_realm"

// DirectRouteBinding describes the configured route and configuration
// revision. Runtime publication must still succeed before it is applied.
// TerminalNodeID is the configured expectation, not an authenticated
// identity. Networks select user TCP/UDP sessions.
type DirectRouteBinding struct {
	ID               string   `json:"id"`
	Revision         int64    `json:"revision"`
	DescriptorDigest string   `json:"descriptor_digest"`
	TerminalNodeID   string   `json:"terminal_node_id"`
	Networks         []string `json:"networks"`
	OutboundTag      string   `json:"outbound_tag"`
	Assurance        string   `json:"assurance"`
	State            string   `json:"state"`
	// SecurityDigest is an internal lifetime comparison, never a public proof.
	SecurityDigest string      `json:"-"`
	Strategy       string      `json:"strategy,omitempty"`
	Lanes          []RouteLane `json:"lanes,omitempty"`
}

type RouteLane struct {
	ID               string                `json:"id"`
	OutboundTag      string                `json:"outbound_tag"`
	DescriptorDigest string                `json:"descriptor_digest"`
	EntryNodeID      string                `json:"entry_node_id"`
	Path             configstore.RoutePath `json:"path"`
}

func directRouteTag(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "route-" + hex.EncodeToString(sum[:])
}

// compileRouteIntent binds one enabled route intent. No hop can be reached
// before realm directories exist, so the route's outbound refuses every
// session: traffic selected for a remote exit never leaves through this
// node's own egress instead.
func compileRouteIntent(cfg configstore.Config, id string, _ CertificateSource) ([]*core.OutboundHandlerConfig, DirectRouteBinding, error) {
	intent, err := configstore.ResolveRouteIntent(cfg, id)
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	outbound := &core.OutboundHandlerConfig{Tag: directRouteTag(intent.ID), ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}
	binding := DirectRouteBinding{
		ID:             intent.ID,
		Revision:       cfg.Revision,
		TerminalNodeID: intent.TerminalNodeID,
		Networks:       slices.Clone(intent.Networks),
		OutboundTag:    outbound.Tag,
		Assurance:      DirectRouteAssurance,
		State:          RouteStateWaitingForRealm,
		Strategy:       string(intent.Strategy),
	}
	security, err := json.Marshal(struct {
		Intent configstore.RouteIntent
		State  string
	}{intent, binding.State})
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	sum := sha256.Sum256(append([]byte("xtier/route-security/v3\x00"), security...))
	binding.SecurityDigest = hex.EncodeToString(sum[:])
	// The descriptor binds the configured paths through the security digest,
	// which the public encoding omits.
	descriptor, err := json.Marshal(struct {
		Binding  DirectRouteBinding
		Security string
	}{binding, binding.SecurityDigest})
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	sum = sha256.Sum256(append([]byte("xtier/route-descriptor/v3\x00"), descriptor...))
	binding.DescriptorDigest = hex.EncodeToString(sum[:])
	return []*core.OutboundHandlerConfig{outbound}, binding, nil
}
