package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/carrierauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
)

// CompileWithAuthentication consumes an already prepared credential snapshot.
// It performs no private book reads and is safe under the caller's ConfigLock.
func CompileWithAuthentication(cfg configstore.Config, certificates CertificateSource, credentials *carrierauth.CompilationCredentials) (Compiled, error) {
	return compileWithAuthentication(cfg, certificates, credentials)
}

type carrierCompilation struct {
	original      configstore.Config
	credentials   *carrierauth.CompilationCredentials
	pairwise      map[string]configstore.NodeSecurityBinding
	bound         map[string]configstore.NodeSecurityBinding
	denied        map[string]bool
	outPrincipals map[string]string
	inPrincipals  map[string]string
	digest        string
	deadline      time.Time
}

func pairwiseCompilationPlaceholder(peer string) string {
	raw := sha256.Sum256([]byte("xtier/non-dialable-compiler-shape/v1\x00" + peer))
	raw[6] = raw[6]&15 | 0x40
	raw[8] = raw[8]&63 | 0x80
	text := hex.EncodeToString(raw[:16])
	return text[:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:]
}

func prepareCarrierCompilation(cfg configstore.Config, credentials *carrierauth.CompilationCredentials) (configstore.Config, *carrierCompilation, error) {
	auth := &carrierCompilation{original: cfg, pairwise: map[string]configstore.NodeSecurityBinding{}, bound: map[string]configstore.NodeSecurityBinding{}, denied: map[string]bool{}, outPrincipals: map[string]string{}, inPrincipals: map[string]string{}}
	if credentials != nil && credentials.Matches(cfg) {
		auth.credentials = credentials
		auth.digest = credentials.Digest()
		auth.deadline = credentials.Deadline()
	}
	for _, binding := range cfg.NodeSecurity {
		auth.bound[binding.PeerName] = binding
		if binding.CredentialMode == "pairwise" {
			auth.pairwise[binding.PeerName] = binding
		}
	}
	if len(auth.pairwise) == 0 {
		auth.digest = ""
		auth.deadline = time.Time{}
		return cfg, auth, nil
	}
	if auth.digest == "" {
		digest, err := configstore.ContentDigest(cfg)
		if err != nil {
			return cfg, nil, err
		}
		sum := sha256.Sum256(append([]byte("xtier/carrier-auth-denied/v1\x00"), digest[:]...))
		auth.digest = hex.EncodeToString(sum[:])
	}
	working := cfg
	working.Peers = slices.Clone(cfg.Peers)
	working.XrayProfiles = maps.Clone(cfg.XrayProfiles)
	for index, peer := range working.Peers {
		binding, required := auth.pairwise[peer.Name]
		if !required {
			continue
		}
		base, ok := cfg.XrayProfiles[peer.XrayProfileID]
		if !ok || base.Kind != "vless" || base.VLESS == nil {
			if !peer.Enabled {
				continue
			}
			return cfg, nil, errors.New("xrayconfig: pairwise peer transport profile required")
		}
		private := base
		vless := *base.VLESS
		private.VLESS = &vless
		private.VLESS.CredentialMode = ""
		private.VLESS.UUID = pairwiseCompilationPlaceholder(peer.NodeID)
		auth.denied[peer.NodeID] = true
		if binding.Enabled && peer.Enabled && !configstore.IsPeerCredentialQuarantined(peer) && auth.credentials != nil && peer.Direction.CanDialOutbound() {
			err := auth.credentials.WithOutboundProfile(peer.NodeID, base, func(profile configstore.XrayProfile) error {
				private = profile
				copy := *profile.VLESS
				private.VLESS = &copy
				private.VLESS.CredentialMode = ""
				principal, err := NodeCarrierPrincipal(cfg.Node.NodeID, private)
				if err != nil {
					return err
				}
				auth.outPrincipals[peer.NodeID] = principal
				return nil
			})
			if err == nil {
				auth.denied[peer.NodeID] = false
			}
		}
		// The placeholder is used solely to run existing transport builders.
		// Denied outbounds are replaced with blackhole before any publication.
		digest := sha256.Sum256([]byte("xtier/private-compiled-peer-profile/v1\x00" + peer.NodeID))
		id := "compiled-pairwise-" + hex.EncodeToString(digest[:12])
		private.ID = id
		working.XrayProfiles[id] = private
		working.Peers[index].XrayProfileID = id
	}
	return working, auth, nil
}

func (a *carrierCompilation) inboundCredentials(inbound configstore.InboundConfig) ([]inboundPeerCredential, error) {
	result := []inboundPeerCredential{}
	tag := configstore.InboundRuntimeTag(inbound)
	for _, peer := range a.original.Peers {
		if !peer.Enabled || !peer.Direction.CanAcceptInbound() {
			continue
		}
		profile, ok := a.original.XrayProfiles[peer.XrayProfileID]
		if !ok || profile.Kind != "vless" || profile.VLESS == nil {
			return nil, errors.New("xrayconfig: inbound peer transport profile unavailable")
		}
		// A node-security binding admits its peer only on its local inbound
		// and only while it is enabled. The removed session layer enforced
		// this after Xray; Xray's own authentication is now the only gate,
		// so the account is not compiled anywhere else.
		if binding, bound := a.bound[peer.Name]; bound && (!binding.Enabled || binding.LocalInboundID != configstore.EffectiveInboundID(inbound)) {
			continue
		}
		if _, pairwise := a.pairwise[peer.Name]; !pairwise {
			result = append(result, inboundPeerCredential{NodeID: peer.NodeID, Profile: profile})
			continue
		}
		if a.credentials == nil {
			continue
		}
		err := a.credentials.WithInboundProfile(tag, peer.NodeID, profile, func(private configstore.XrayProfile) error {
			copy := *private.VLESS
			copy.CredentialMode = ""
			private.VLESS = &copy
			principal, err := NodeCarrierPrincipal(peer.NodeID, private)
			if err != nil {
				return err
			}
			a.inPrincipals[peer.NodeID] = principal
			result = append(result, inboundPeerCredential{NodeID: peer.NodeID, Profile: private})
			return nil
		})
		if err != nil {
			continue
		}
	}
	return result, nil
}

func authCommit(label, prior, digest string) string {
	sum := sha256.Sum256([]byte(label + "\x00" + prior + "\x00" + digest))
	return hex.EncodeToString(sum[:])
}

func (a *carrierCompilation) finalizeOutbounds(compiled *Compiled, outbounds []*core.OutboundHandlerConfig) {
	if len(a.pairwise) == 0 {
		return
	}
	deniedTags := map[string]bool{}
	for peer, denied := range a.denied {
		if denied {
			deniedTags[peerTag(peer)] = true
		}
	}
	for id, route := range compiled.RouteIntents {
		changed := false
		if len(route.Lanes) == 0 {
			if _, pairwise := a.denied[route.TerminalNodeID]; pairwise {
				changed = true
				if a.denied[route.TerminalNodeID] {
					deniedTags[route.OutboundTag] = true
				}
			}
		} else {
			route.Lanes = slices.Clone(route.Lanes)
			for index, lane := range route.Lanes {
				if _, pairwise := a.denied[lane.EntryNodeID]; pairwise {
					changed = true
					route.Lanes[index].DescriptorDigest = authCommit("xtier/authenticated-lane/v1", lane.DescriptorDigest, a.digest)
					if a.denied[lane.EntryNodeID] {
						deniedTags[lane.OutboundTag] = true
					}
				}
			}
		}
		if changed {
			route.SecurityDigest = authCommit("xtier/authenticated-route-security/v1", route.SecurityDigest, a.digest)
			route.DescriptorDigest = authCommit("xtier/authenticated-route-descriptor/v1", route.DescriptorDigest, a.digest)
			compiled.RouteIntents[id] = route
		}
	}
	for index, outbound := range outbounds {
		if outbound != nil && deniedTags[outbound.Tag] {
			outbounds[index] = &core.OutboundHandlerConfig{Tag: outbound.Tag, ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}
		}
	}
	compiled.AuthDigest, compiled.AuthDeadline = a.digest, a.deadline
}

func (a *carrierCompilation) finalizePlan(plan *NodeSecurityPlan) {
	if plan == nil {
		return
	}
	plan.AuthDigest, plan.AuthDeadline = a.digest, a.deadline
	for peer, spec := range plan.Peers {
		if spec.Binding.CredentialMode != "pairwise" {
			continue
		}
		spec.ClientPrincipal = a.outPrincipals[peer]
		spec.ServerPrincipal = a.inPrincipals[peer]
		plan.Peers[peer] = spec
	}
}
