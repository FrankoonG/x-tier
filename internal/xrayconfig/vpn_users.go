package xrayconfig

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

func deriveVPNInbound(cfg configstore.Config, in configstore.InboundConfig, service configstore.VPNService) (configstore.InboundConfig, error) {
	if service.Protocol != "wireguard" {
		return in, nil
	}
	if in.Native == nil {
		return in, errors.New("VPN WireGuard native config unavailable")
	}
	native := *in.Native
	var settings map[string]json.RawMessage
	if json.Unmarshal(native.Settings, &settings) != nil {
		return in, errors.New("VPN WireGuard settings unavailable")
	}
	var old []map[string]json.RawMessage
	_ = json.Unmarshal(settings["peers"], &old)
	byKey := map[string]map[string]json.RawMessage{}
	for _, peer := range old {
		var key string
		_ = json.Unmarshal(peer["publicKey"], &key)
		if key != "" {
			byKey[key] = peer
		}
	}
	peers := []map[string]any{}
	now := time.Now()
	for _, assignment := range service.Users {
		u := cfg.Users[assignment.UserID]
		if !configstore.UserEligible(u, "wireguard", now) {
			continue
		}
		key := u.Credentials["wireguard"].Secret
		peer := map[string]any{"publicKey": key, "allowedIPs": assignment.Addresses}
		if previous := byKey[key]; previous != nil {
			if shared, ok := previous["preSharedKey"]; ok {
				peer["preSharedKey"] = shared
			}
		}
		peers = append(peers, peer)
	}
	if len(peers) == 0 {
		in.Enabled = false
		return in, nil
	}
	raw, _ := json.Marshal(peers)
	settings["peers"] = raw
	native.Settings, _ = json.Marshal(settings)
	in.Native = &native
	return in, nil
}
