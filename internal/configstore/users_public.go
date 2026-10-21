package configstore

import "encoding/json"

// UserCredentialKind is the credential kind a user must supply for a
// credential protocol key (see ManagedInboundProtocol), or "" if none.
func UserCredentialKind(protocol string) string { return userCredentialKind(protocol) }

// ManagedInboundMethod returns the configured Shadowsocks method of a managed
// inbound, or "" when it has none. It is public metadata, not a secret.
func ManagedInboundMethod(in InboundConfig) string {
	settings, err := managedSettings(in)
	if err != nil {
		return ""
	}
	var method string
	if json.Unmarshal(settings["method"], &method) != nil {
		return ""
	}
	return method
}
