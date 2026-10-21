package configstore

import (
	"encoding/json"
	"slices"

	"github.com/FrankoonG/x-tier/internal/forwarding"
)

// ForwardIntent is explicit local operator consent plus an independently signed
// origin request. Only the owning daemon can verify book permissions and install.
type ForwardIntent struct {
	Enabled  bool            `json:"enabled"`
	Spec     forwarding.Spec `json:"spec"`
	Manifest json.RawMessage `json:"manifest"`
}

func ValidateForwarding(cfg Config) error {
	if len(cfg.Forwarding) > forwarding.MaxLeases {
		return configErrorf("config.forward_limit")
	}
	for id, v := range cfg.Forwarding {
		if id != v.Spec.ID || !ValidInboundID(id) || forwarding.ValidateSpec(v.Spec) != nil || len(v.Manifest) == 0 || len(v.Manifest) > 16<<10 || ValidateJSONObject(v.Manifest) != nil || v.Spec.Forward.String() != cfg.Node.NodeID {
			return configErrorf("config.forward_invalid")
		}
	}
	return nil
}
func CloneForwarding(v ForwardIntent) ForwardIntent {
	raw, _ := json.Marshal(v)
	var out ForwardIntent
	_ = json.Unmarshal(raw, &out)
	return out
}
func ForwardIntents(cfg Config) []ForwardIntent {
	ids := []string{}
	for id := range cfg.Forwarding {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := []ForwardIntent{}
	for _, id := range ids {
		out = append(out, CloneForwarding(cfg.Forwarding[id]))
	}
	return out
}
