package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/xtls/xray-core/core"
)

func compileRouteIntent(cfg configstore.Config, id string, certificates CertificateSource) ([]*core.OutboundHandlerConfig, DirectRouteBinding, error) {
	intent, _, err := configstore.ResolveRouteIntent(cfg, id)
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	if intent.Version == configstore.RouteIntentVersion {
		out, binding, err := compileDirectRoute(cfg, id, certificates)
		return []*core.OutboundHandlerConfig{out}, binding, err
	}
	compiled := DirectRouteBinding{ID: id, Revision: cfg.Revision, TerminalNodeID: intent.TerminalNodeID, Networks: slices.Clone(intent.Networks), Assurance: "node_session_required", Strategy: string(intent.Strategy), PeakTargets: slices.Clone(intent.PeakTargets)}
	outputs := []*core.OutboundHandlerConfig{}
	security := []string{}
	for _, path := range intent.Paths {
		first := path.Hops[0]
		sum := sha256.Sum256([]byte("xtier/route-lane-tag/v1\x00" + id + "\x00" + path.ID))
		laneID := "l-" + hex.EncodeToString(sum[:20])
		synthetic := cfg
		synthetic.RouteIntents = maps.Clone(cfg.RouteIntents)
		synthetic.RouteIntents[laneID] = configstore.RouteIntent{Version: 1, ID: laneID, Name: intent.Name, Enabled: true, TerminalNodeID: first.NodeID, Locator: first.Locator, SourceIP: first.SourceIP, Networks: slices.Clone(intent.Networks), Strategy: route.StrategySelector}
		out, binding, err := compileDirectRoute(synthetic, laneID, certificates)
		if err != nil {
			return nil, DirectRouteBinding{}, err
		}
		if binding.NodeSecurityID == "" {
			return nil, DirectRouteBinding{}, errors.New("xrayconfig: route path requires node security")
		}
		path.Hops = slices.Clone(path.Hops)
		lane := RouteLane{ID: path.ID, OutboundTag: out.Tag, EntryNodeID: first.NodeID, Path: path}
		raw, _ := json.Marshal(struct {
			Lane    RouteLane
			Carrier string
		}{lane, binding.DescriptorDigest})
		sum = sha256.Sum256(append([]byte("xtier/complete-route-lane/v1\x00"), raw...))
		lane.DescriptorDigest = hex.EncodeToString(sum[:])
		compiled.Lanes = append(compiled.Lanes, lane)
		outputs = append(outputs, out)
		security = append(security, binding.SecurityDigest)
	}
	compiled.OutboundTag = outputs[0].Tag
	raw, _ := json.Marshal(struct {
		Intent   configstore.RouteIntent
		Security []string
	}{intent, security})
	sum := sha256.Sum256(append([]byte("xtier/route-group-security/v1\x00"), raw...))
	compiled.SecurityDigest = hex.EncodeToString(sum[:])
	raw, _ = json.Marshal(compiled)
	sum = sha256.Sum256(append([]byte("xtier/route-group-descriptor/v1\x00"), raw...))
	compiled.DescriptorDigest = hex.EncodeToString(sum[:])
	return outputs, compiled, nil
}
