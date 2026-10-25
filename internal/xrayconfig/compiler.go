package xrayconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/geoassets"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xraynative"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"

	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

const (
	EgressOutboundTag  = "xtier-egress"
	GenerationGuardTag = "xtier-generation-guard"
	UserSOCKSTag       = "xtier-user-socks"
	// NodeVLESSTag is the runtime tag of the historical node-vless listener
	// (an inbound without an ID). It is compiled like any node inbound.
	NodeVLESSTag = "xtier-node-vless"
)

type RouteKind string

const (
	RouteUser RouteKind = "user"
	// RouteNode is the route of every node and both inbound (12 §10.1): the
	// data plane resolves the authenticated handle in NodePrincipals (node
	// accounts) or ManagedPrincipals (users of a both inbound) and denies
	// any other.
	RouteNode         RouteKind = "node"
	RouteNativeDirect RouteKind = "native-direct"
	RouteNativePeer   RouteKind = "native-peer"
	RouteManagedUser  RouteKind = "managed-user"
)

type InboundRoute struct {
	Kind          RouteKind
	PeerTag       string
	InboundTag    string
	RouteIntentID string
	ManagedUsers  bool
}

type Compiled struct {
	VPNConfig *configstore.Config
	// SourceDigest is the content digest of the compiled configuration; it
	// pins a VPN device to the policy generation it was attached under.
	SourceDigest [32]byte
	Inbounds     []*core.InboundHandlerConfig
	Outbound     xrayrt.GenerationConfig
	Routes       map[string]InboundRoute
	// NodePrincipals maps CarrierAccountKey(tag, handle) of every node
	// account on a built node or both listener to its principal (12 §9.3):
	// realm accounts, and stale accounts of superseded epochs that may only
	// reach catchup. The data plane authorises by this table alone and must
	// never parse a handle. It holds no secret.
	NodePrincipals map[string]realm.Principal
	// NodeAccountFingerprints maps the same keys to the public fingerprint
	// of the realm key each account was derived from (11 §3.4). A handle
	// names realm and epoch only: when concurrent-rotation resolution
	// replaces the key of an epoch (11 §10.5 rule 6) the principal stays the
	// same and only the fingerprint changes, and the data plane must end
	// everything admitted under the replaced key.
	NodeAccountFingerprints map[string]string
	// NodeInbounds describes every enabled node and both inbound by tag,
	// without credentials.
	NodeInbounds map[string]NodeInbound
	// WaitingForRealm names enabled node and both inbounds that have no
	// account at all: this node is in no realm (and, for both, no user is
	// eligible). They open no listener.
	WaitingForRealm   map[string]bool
	Listeners         map[string]string
	RequiredListeners map[string]bool
	RouteIntents      map[string]DirectRouteBinding
	// Handoffs are the compiled onward legs of via-forward hand-offs
	// (RouteRealms.Handoffs), keyed by Handoff.Key.
	Handoffs          map[string]DirectRouteBinding
	ManagedPrincipals map[string]map[string]string
	InboundIDs        map[string]string
	Users             map[string]configstore.User
	Policy            *routingpolicy.Router
}

type CertificateSource = configstore.CertificateSource

// CompileOptions are the inputs of a compile beyond the configuration.
type CompileOptions struct {
	Certificates CertificateSource
	// Realms derives the node accounts of node and both inbounds. Nil means
	// this node is in no realm: those inbounds carry user accounts only, or
	// wait for a realm.
	Realms *NodeRealms
	// Routes is the realm state routes plan their paths over (13 §3). Nil
	// means this node is in no realm tree: every route waits for a realm.
	Routes *RouteRealms
	// Now is the compile clock for user eligibility and the catch-up window;
	// zero means time.Now().
	Now time.Time
}

func Compile(cfg configstore.Config) (Compiled, error) {
	return CompileWithCertificates(cfg, nil)
}

func CompileWithCertificates(cfg configstore.Config, certificates CertificateSource) (Compiled, error) {
	return CompileWith(cfg, CompileOptions{Certificates: certificates})
}

// CompileWith compiles cfg with the given options. Node accounts exist only
// in the returned Inbounds, which stay in memory and go to the in-process
// Xray alone.
func CompileWith(cfg configstore.Config, options CompileOptions) (Compiled, error) {
	certificates := options.Certificates
	now := options.Now
	if now.IsZero() {
		now = time.Now()
	}
	if err := configstore.Validate(cfg); err != nil {
		return Compiled{}, err
	}
	if err := configstore.ValidateCertificateReferences(cfg, certificates); err != nil {
		return Compiled{}, err
	}
	original := cfg
	var err error
	result := Compiled{
		Routes:                  make(map[string]InboundRoute),
		WaitingForRealm:         make(map[string]bool),
		NodePrincipals:          make(map[string]realm.Principal),
		NodeAccountFingerprints: make(map[string]string),
		NodeInbounds:            make(map[string]NodeInbound),
		Listeners:               make(map[string]string),
		RequiredListeners:       make(map[string]bool),
		RouteIntents:            make(map[string]DirectRouteBinding),
		ManagedPrincipals:       make(map[string]map[string]string),
		InboundIDs:              make(map[string]string),
		Users:                   maps.Clone(cfg.Users),
	}
	outbounds := []*core.OutboundHandlerConfig{{
		Tag:           GenerationGuardTag,
		ProxySettings: serial.ToTypedMessage(&blackhole.Config{}),
	}}
	// User defaults and rule targets also create real outbounds even when the
	// target is not an inbound's own default route.
	references := map[string]bool{}
	for _, u := range cfg.Users {
		if u.Enabled && u.RouteIntentID != "" {
			references[u.RouteIntentID] = true
		}
	}
	for _, rule := range cfg.Rules {
		if rule.Enabled && rule.Action == "route" {
			references[rule.RouteIntentID] = true
		}
	}
	ids := make([]string, 0, len(references))
	for id := range references {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if intent, ok := cfg.RouteIntents[id]; !ok || !intent.Enabled {
			continue
		}
		outbound, binding, err := compileRouteIntentWith(cfg, id, options.Routes)
		if err != nil {
			return Compiled{}, err
		}
		result.RouteIntents[id] = binding
		outbounds = append(outbounds, outbound...)
	}
	handoffs, handoffOutbounds, err := compileHandoffs(cfg, options.Routes)
	if err != nil {
		return Compiled{}, err
	}
	result.Handoffs = handoffs
	outbounds = append(outbounds, handoffOutbounds...)
	for _, inbound := range cfg.Inbounds {
		tag := configstore.InboundRuntimeTag(inbound)
		result.InboundIDs[tag] = configstore.EffectiveInboundID(inbound)
		vpnService, isVPN := cfg.VPN[configstore.EffectiveInboundID(inbound)]
		if isVPN && (vpnService.Protocol == "wireguard" || vpnService.Protocol == "tun") {
			if !vpnService.Enabled {
				inbound.Enabled = false
			}
			inbound.ManagedUsers = true
			principals := map[string]string{}
			for _, assignment := range vpnService.Users {
				user := cfg.Users[assignment.UserID]
				if configstore.UserEligible(user, vpnService.Protocol, now) {
					principals[configstore.ManagedUserPrincipal(user, vpnService.Protocol)] = user.ID
				}
			}
			result.ManagedPrincipals[tag] = principals
			inbound, err = deriveVPNInbound(cfg, inbound, vpnService)
			if err != nil {
				return Compiled{}, err
			}
			if len(principals) == 0 {
				inbound.Enabled = false
			}
		} else if inbound.ManagedUsers && inbound.Purpose == "user" {
			derived, principals, err := BuildManagedInbound(cfg, inbound, now.UTC())
			if err != nil {
				return Compiled{}, err
			}
			inbound = derived
			result.ManagedPrincipals[tag] = principals
		}
		result.Listeners[tag] = inbound.Listen
		result.RequiredListeners[tag] = inbound.Enabled
		if !inbound.Enabled {
			continue
		}
		switch inbound.Purpose {
		case "user":
			peerTag := ""
			if inbound.RouteIntentID != "" {
				binding, exists := result.RouteIntents[inbound.RouteIntentID]
				if !exists {
					outbound, resolved, err := compileRouteIntentWith(cfg, inbound.RouteIntentID, options.Routes)
					if err != nil {
						return Compiled{}, err
					}
					outbounds = append(outbounds, outbound...)
					binding = resolved
					result.RouteIntents[inbound.RouteIntentID] = binding
				}
				peerTag = binding.OutboundTag
			}
			if inbound.Native != nil {
				compiled, err := compileNativeInbound(inbound, tag, certificates)
				if err != nil {
					return Compiled{}, err
				}
				route := InboundRoute{Kind: RouteNativeDirect, InboundTag: tag, RouteIntentID: inbound.RouteIntentID, ManagedUsers: inbound.ManagedUsers}
				if inbound.RouteIntentID != "" {
					route.Kind, route.PeerTag = RouteNativePeer, peerTag
					if route.PeerTag == "" {
						return Compiled{}, errors.New("xrayconfig: inbound exit peer is unavailable")
					}
				}
				if inbound.ManagedUsers || len(cfg.Rules) != 0 || cfg.DNS != nil {
					route.Kind = RouteManagedUser
				}
				result.Inbounds = append(result.Inbounds, compiled)
				result.Routes[tag] = route
				continue
			}
			return Compiled{}, fmt.Errorf("xrayconfig: user inbound %q has no native settings", configstore.EffectiveInboundID(inbound))
		case "node", "both":
			route := InboundRoute{Kind: RouteNode, InboundTag: tag, RouteIntentID: inbound.RouteIntentID, ManagedUsers: inbound.Purpose == "both"}
			if inbound.Purpose == "both" && inbound.RouteIntentID != "" {
				binding, exists := result.RouteIntents[inbound.RouteIntentID]
				if !exists {
					outbound, resolved, err := compileRouteIntentWith(cfg, inbound.RouteIntentID, options.Routes)
					if err != nil {
						return Compiled{}, err
					}
					outbounds = append(outbounds, outbound...)
					binding = resolved
					result.RouteIntents[inbound.RouteIntentID] = binding
				}
				route.PeerTag = binding.OutboundTag
			}
			built, principals, fingerprints, users, status, err := compileNodeInbound(cfg, inbound, tag, certificates, options.Realms, now.UTC())
			if err != nil {
				return Compiled{}, err
			}
			result.Routes[tag] = route
			result.NodeInbounds[tag] = status
			if inbound.Purpose == "both" {
				result.ManagedPrincipals[tag] = users
			}
			if built == nil {
				result.RequiredListeners[tag] = false
				result.WaitingForRealm[tag] = true
				continue
			}
			result.Inbounds = append(result.Inbounds, built)
			for handle, principal := range principals {
				result.NodePrincipals[CarrierAccountKey(tag, handle)] = principal
				result.NodeAccountFingerprints[CarrierAccountKey(tag, handle)] = fingerprints[handle]
			}
		default:
			return Compiled{}, fmt.Errorf("xrayconfig: inbound %q has unsupported purpose %q", configstore.EffectiveInboundID(inbound), inbound.Purpose)
		}
	}
	generation, err := xrayrt.NewGenerationConfig(outbounds)
	if err != nil {
		return Compiled{}, err
	}
	result.Outbound = generation
	policy, err := BuildRoutingPolicy(context.Background(), cfg, certificates)
	if err != nil {
		return Compiled{}, err
	}
	result.Policy = policy
	rawVPN, _ := json.Marshal(original)
	defer clear(rawVPN)
	var detachedVPN configstore.Config
	if json.Unmarshal(rawVPN, &detachedVPN) != nil {
		_ = policy.Close(context.Background())
		return Compiled{}, errors.New("xrayconfig: invalid VPN snapshot")
	}
	result.VPNConfig = &detachedVPN
	result.SourceDigest, err = configstore.ContentDigest(original)
	if err != nil {
		_ = policy.Close(context.Background())
		return Compiled{}, err
	}
	return result, nil
}

func BuildRoutingPolicy(ctx context.Context, cfg configstore.Config, source CertificateSource) (*routingpolicy.Router, error) {
	options := routingpolicy.Options{}
	if len(cfg.GeoData) != 0 {
		store, ok := source.(*statestore.Store)
		if !ok {
			return nil, errors.New("xrayconfig: protected geodata store required")
		}
		assets, err := geoassets.New(store)
		if err != nil {
			return nil, err
		}
		provider, err := assets.Provider(cfg.GeoData)
		if err != nil {
			return nil, err
		}
		options.Assets = provider
	}
	return routingpolicy.Build(ctx, cfg, options)
}

// CarrierAccountKey scopes an account handle to its listener tag, the key of
// NodePrincipals. The historical node-vless listener has no exception: its
// old per-peer handles are gone with the peers (12 §9.3).
func CarrierAccountKey(tag, account string) string {
	return tag + "\x00" + account
}

func compileNativeInbound(inbound configstore.InboundConfig, tag string, source CertificateSource) (*core.InboundHandlerConfig, error) {
	config := xraynative.Config{Protocol: configstore.EffectiveInboundProtocol(inbound), Listen: inbound.Listen, Tag: tag,
		ManagedUsers: inbound.ManagedUsers,
		Settings:     inbound.Native.Settings, StreamSettings: inbound.Native.StreamSettings, Sniffing: inbound.Native.Sniffing}
	if inbound.CertificateID != "" {
		if source == nil {
			return nil, errors.New("xrayconfig: certificate source is unavailable")
		}
		var err error
		config.TLSCertificate, config.TLSPrivateKey, err = source.LoadCertificate(inbound.CertificateID)
		if err != nil {
			return nil, errors.New("xrayconfig: inbound certificate is unavailable")
		}
		defer clear(config.TLSPrivateKey)
	}
	compiled, err := xraynative.Build(config)
	if err != nil {
		return nil, fmt.Errorf("xrayconfig: inbound %s configuration is invalid: %w", configstore.EffectiveInboundID(inbound), err)
	}
	return compiled, nil
}
