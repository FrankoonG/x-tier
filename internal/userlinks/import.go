package userlinks

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

// Import returns a disabled, validated User draft. It never applies that draft,
// replaces an existing user, changes a listener, or drops incompatible transport
// options. The existing user put command remains the explicit application step.
func Import(cfg configstore.Config, draft Draft, options ImportOptions) (configstore.User, error) {
	if _, exists := cfg.Users[options.UserID]; exists {
		return configstore.User{}, ErrExists
	}
	if !configstore.ValidInboundID(options.UserID) || options.ExpectedProtocol == "" {
		return configstore.User{}, ErrInvalid
	}
	inbound, protocol, err := inboundFor(cfg, options.InboundID)
	if err != nil {
		return configstore.User{}, err
	}
	if protocol != options.ExpectedProtocol {
		return configstore.User{}, ErrMismatch
	}
	draft, err = validateDraft(draft)
	if err != nil {
		return configstore.User{}, err
	}
	if protocol == "mixed" {
		if draft.Protocol != "socks" && draft.Protocol != "http" {
			return configstore.User{}, ErrMismatch
		}
		draft.Endpoint.MixedClient = draft.ClientProtocol
	} else if draft.Protocol != protocol {
		return configstore.User{}, ErrMismatch
	}
	username := options.Username
	if username == "" {
		username = draft.Username
	}
	if username == "" {
		return configstore.User{}, ErrInvalid
	}
	if (draft.ClientProtocol == "socks" || draft.ClientProtocol == "http") && username != draft.Username {
		return configstore.User{}, ErrMismatch
	}
	user := configstore.User{Version: configstore.UserVersion, ID: options.UserID, Username: username, Comment: draft.Endpoint.Name, Enabled: false, InboundIDs: []string{options.InboundID}, Credentials: map[string]configstore.UserCredential{protocol: draft.Credential}}
	if _, err := configstore.PutUser(cfg, user); err != nil {
		return configstore.User{}, ErrMismatch
	}
	expected, err := prepare(user, inbound, protocol, draft.Endpoint)
	if err != nil {
		return configstore.User{}, err
	}
	if expected.ServerKey != draft.ServerKey || expected.Flow != draft.Flow || !sameStream(expected.StreamSettings, draft.StreamSettings) {
		return configstore.User{}, ErrMismatch
	}
	return user, nil
}

func sameStream(left, right json.RawMessage) bool {
	var a, b any
	if json.Unmarshal(left, &a) != nil || json.Unmarshal(right, &b) != nil {
		return false
	}
	normalize := func(value any) any { return normalizeJSON(value) }
	return bytes.Equal(encode(normalize(a)), encode(normalize(b)))
}

func normalizeJSON(value any) any {
	switch current := value.(type) {
	case map[string]any:
		result := map[string]any{}
		for key, child := range current {
			child = normalizeJSON(child)
			if meaningful(encode(child)) {
				result[key] = child
			}
		}
		// The pinned WS builder accepts legacy Host headers and normalizes them
		// to its separate host field. Mirror that equivalence for import checks.
		if headers, ok := result["headers"].(map[string]any); ok {
			for key, host := range headers {
				if strings.EqualFold(key, "Host") {
					if _, exists := result["host"]; !exists {
						result["host"] = host
					}
					delete(headers, key)
				}
			}
			if len(headers) == 0 {
				delete(result, "headers")
			}
		}
		return result
	case []any:
		for index := range current {
			current[index] = normalizeJSON(current[index])
		}
		return current
	default:
		return value
	}
}
