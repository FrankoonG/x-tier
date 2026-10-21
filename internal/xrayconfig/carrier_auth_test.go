package xrayconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/carrierauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
)

func pairwiseCompilerFixture(t *testing.T) configstore.Config {
	t.Helper()
	cfg := directRouteConfig(t)
	peer := cfg.Peers[0]
	peer.Direction = route.DirectionBidirectional
	cfg.Peers[0] = peer
	in := configstore.InboundConfig{ID: "pair-node", Protocol: "vless", Purpose: "node", Listen: "127.0.0.1:25445", Enabled: true}
	cfg.NodeInbound = append(cfg.NodeInbound, in)
	cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"pairwise": {Version: 1, Mode: configstore.NodeSecurityDirectV1, CredentialMode: "pairwise", BookID: strings.Repeat("a", 64), PeerName: peer.Name, LocalInboundID: in.ID, RemoteInboundID: "remote-main", ExpectedRuntimeInstanceID: strings.Repeat("b", 32), Enabled: true}}
	profile := cfg.XrayProfiles[peer.XrayProfileID]
	copy := *profile.VLESS
	copy.UUID = ""
	copy.CredentialMode = "pairwise"
	profile.VLESS = &copy
	cfg.XrayProfiles[peer.XrayProfileID] = profile
	return cfg
}

func TestMissingPairwiseAuthorizationCompilesOnlyDenyWithoutBookReads(t *testing.T) {
	cfg := pairwiseCompilerFixture(t)
	original, _ := json.Marshal(cfg)
	prepared, err := carrierauth.Prepare(context.Background(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	for _, credentials := range []*carrierauth.CompilationCredentials{nil, prepared} {
		compiled, err := CompileWithAuthentication(cfg, nil, credentials)
		if err != nil {
			t.Fatal("unavailable auth blocked startup/control", err)
		}
		if compiled.Policy != nil {
			defer compiled.Policy.Close(context.Background())
		}
		if compiled.AuthDigest == "" || compiled.NodeSecurity.AuthDigest != compiled.AuthDigest || compiled.NodeSecurity.SourceDigest == ([32]byte{}) {
			t.Fatal("auth generation metadata missing")
		}
		peer := cfg.Peers[0].NodeID
		security := compiled.NodeSecurity.Peers[peer]
		if security.ClientPrincipal != "" || security.ServerPrincipal != "" {
			t.Fatal("denied pairwise plan retained a static principal")
		}
		for _, node := range compiled.CarrierPeers {
			if node == peer {
				t.Fatal("denied pairwise peer compiled a bearer account")
			}
		}
		wire, err := compiled.Outbound.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(wire, []byte(pairwiseCompilationPlaceholder(peer))) {
			t.Fatal("non-authorizing schema placeholder escaped into live outbound")
		}
		if compiled.VPNConfig.XrayProfiles[cfg.Peers[0].XrayProfileID].VLESS.UUID != "" {
			t.Fatal("private compiled profile escaped through VPN config")
		}
		digest, err := configstore.ContentDigest(cfg)
		if err != nil || compiled.NodeSecurity.SourceDigest != digest {
			t.Fatal("private compilation changed configured source digest", err)
		}
	}
	after, _ := json.Marshal(cfg)
	if !bytes.Equal(original, after) {
		t.Fatal("compiler mutated source profile or peer references")
	}
}

func TestPairwiseDenyReplacesEveryRouteLaneActualOutbound(t *testing.T) {
	cfg := pairwiseCompilerFixture(t)
	work, auth, err := prepareCarrierCompilation(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, binding, err := compileDirectRoute(work, "lane-one", nil)
	if err != nil {
		t.Fatal(err)
	}
	compiled := Compiled{RouteIntents: map[string]DirectRouteBinding{"lane-one": binding}}
	outputs := []*core.OutboundHandlerConfig{out}
	auth.finalizeOutbounds(&compiled, outputs)
	message, err := outputs[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := message.(*blackhole.Config); !ok {
		t.Fatal("pairwise deny still used VLESS transport")
	}
	if outputs[0].Tag != binding.OutboundTag || compiled.RouteIntents["lane-one"].SecurityDigest == binding.SecurityDigest {
		t.Fatal("deny lost route identity or did not bind auth generation")
	}
}
