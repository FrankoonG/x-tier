package configstore

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/xraynative"
)

// Native blocks are private configuration. Their contents never form a read DTO.
type NativeInbound struct {
	Settings       json.RawMessage `json:"settings,omitempty"`
	StreamSettings json.RawMessage `json:"stream_settings,omitempty"`
	Sniffing       json.RawMessage `json:"sniffing,omitempty"`
}

type PublicNativeInbound struct {
	SettingsConfigured       bool `json:"settings_configured"`
	StreamSettingsConfigured bool `json:"stream_settings_configured"`
	SniffingConfigured       bool `json:"sniffing_configured"`
}

type PublicInbound struct {
	ID            string               `json:"id"`
	Name          string               `json:"name"`
	Protocol      string               `json:"protocol"`
	Kind          string               `json:"kind,omitempty"`
	Purpose       string               `json:"purpose"`
	Listen        string               `json:"listen"`
	Enabled       bool                 `json:"enabled"`
	CertificateID string               `json:"certificate_id,omitempty"`
	RouteIntentID string               `json:"route_intent_id,omitempty"`
	ManagedUsers  bool                 `json:"managed_users"`
	DisabledCause string               `json:"disabled_cause,omitempty"`
	RuntimeTag    string               `json:"runtime_tag"`
	Native        *PublicNativeInbound `json:"native,omitempty"`
}

func EffectiveInboundID(in InboundConfig) string {
	if in.ID != "" {
		return in.ID
	}
	return in.Kind
}
func EffectiveInboundProtocol(in InboundConfig) string {
	if in.Protocol != "" {
		return in.Protocol
	}
	if in.Kind == "node-vless" {
		return "vless"
	}
	return in.Kind
}
func InboundRuntimeTag(in InboundConfig) string {
	if in.ID == "" {
		if in.Kind == "node-vless" {
			return "xtier-node-vless"
		}
	}
	return "xtier-inbound/" + in.Purpose + "/" + in.ID
}
func PublicInboundView(in InboundConfig) PublicInbound {
	name := in.Name
	if name == "" {
		name = EffectiveInboundID(in)
	}
	view := PublicInbound{ID: EffectiveInboundID(in), Name: name, Protocol: EffectiveInboundProtocol(in), Kind: in.Kind, Purpose: in.Purpose, Listen: in.Listen, Enabled: in.Enabled, CertificateID: in.CertificateID, RouteIntentID: in.RouteIntentID, DisabledCause: in.DisabledCause, RuntimeTag: InboundRuntimeTag(in)}
	view.ManagedUsers = in.ManagedUsers
	if in.Native != nil {
		view.Native = &PublicNativeInbound{SettingsConfigured: len(in.Native.Settings) > 0, StreamSettingsConfigured: len(in.Native.StreamSettings) > 0, SniffingConfigured: len(in.Native.Sniffing) > 0}
	}
	return view
}
func PublicInboundViews(inbounds []InboundConfig) []PublicInbound {
	if inbounds == nil {
		return nil
	}
	result := make([]PublicInbound, len(inbounds))
	for i, in := range inbounds {
		result[i] = PublicInboundView(in)
	}
	return result
}
func FindInbound(inbounds []InboundConfig, id string) (InboundConfig, int, bool) {
	for index, in := range inbounds {
		if EffectiveInboundID(in) == id {
			return in, index, true
		}
	}
	return InboundConfig{}, -1, false
}

var inboundIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func ValidInboundID(id string) bool { return inboundIDPattern.MatchString(id) }

type InboundPatch struct {
	Name, Protocol, Purpose, Listen, CertificateID, RouteIntentID *string
	Native                                                        *NativeInbound
}

// Every native block is an atomic replacement; an omitted block keeps its
// exact saved bytes. Clone before assignment so failed dry runs cannot mutate
// another snapshot sharing the original pointer.
func PatchInbound(in InboundConfig, patch InboundPatch) (InboundConfig, error) {
	if in.ID == "" && (patch.Name != nil || patch.Protocol != nil || patch.Native != nil) {
		return in, configErrorf("config.inbound_legacy_conversion_required")
	}
	if patch.Name != nil {
		in.Name = *patch.Name
	}
	if patch.Protocol != nil {
		in.Protocol = *patch.Protocol
	}
	if patch.Purpose != nil {
		in.Purpose = *patch.Purpose
	}
	if patch.Listen != nil {
		in.Listen = *patch.Listen
	}
	if patch.CertificateID != nil {
		in.CertificateID = *patch.CertificateID
	}
	if patch.RouteIntentID != nil {
		wasBound := in.RouteIntentID != ""
		in.RouteIntentID = *patch.RouteIntentID
		if wasBound && in.RouteIntentID == "" {
			in.Enabled = false
			in.DisabledCause = RouteIntentUnboundInboundCause
		}
	}
	if patch.Native != nil {
		native := NativeInbound{}
		if in.Native != nil {
			native = *in.Native
		}
		for _, pair := range []struct {
			source json.RawMessage
			target *json.RawMessage
		}{{patch.Native.Settings, &native.Settings}, {patch.Native.StreamSettings, &native.StreamSettings}, {patch.Native.Sniffing, &native.Sniffing}} {
			if len(pair.source) > 0 {
				if err := ValidateNativeInboundBlock(pair.source); err != nil {
					return in, err
				}
				*pair.target = append(json.RawMessage(nil), pair.source...)
			}
		}
		in.Native = &native
	}
	return in, nil
}

func validateExplicitInbound(in InboundConfig) error {
	if !ValidInboundID(in.ID) {
		return configErrorf("config.inbound_id_invalid")
	}
	if in.Kind != "" {
		return configErrorf("config.inbound_legacy_kind_forbidden")
	}
	if !utf8.ValidString(in.Name) || utf8.RuneCountInString(in.Name) > 128 || strings.TrimSpace(in.Name) != in.Name {
		return configErrorf("config.inbound_name_invalid")
	}
	if in.Protocol == "" {
		return configErrorf("config.inbound_protocol_required")
	}
	if in.CertificateID != "" && !ValidCertificateID(in.CertificateID) {
		return configErrorf("config.certificate_id_invalid")
	}
	switch in.Purpose {
	case "node", "both":
		return validateNodePurposeInbound(in)
	case "user":
	default:
		return configErrorf("config.inbound_purpose_invalid")
	}
	if in.Native == nil {
		return configErrorf("config.inbound_native_required")
	}
	for _, block := range []json.RawMessage{in.Native.Settings, in.Native.StreamSettings, in.Native.Sniffing} {
		if len(block) > 0 {
			if err := ValidateNativeInboundBlock(block); err != nil {
				return err
			}
		}
	}
	if in.ManagedUsers {
		if err := ValidateManagedInbound(in); err != nil {
			return err
		}
	} else if err := xraynative.Validate(in.Protocol, in.Listen, in.Native.Settings, in.Native.StreamSettings, in.Native.Sniffing); err != nil {
		return configErrorf("config.inbound_native_invalid")
	}
	needsCertificate, err := xraynative.RequiresCertificate(in.Protocol, in.Native.StreamSettings)
	if err != nil {
		return configErrorf("config.inbound_native_invalid")
	}
	if needsCertificate && in.CertificateID == "" {
		return configErrorf("config.inbound_certificate_required")
	}
	return nil
}

// NodeInboundProtocols are the protocols a node or both inbound may use.
// Shadowsocks 2022 is excluded: it has no forward secrecy and every member
// could impersonate the server.
var NodeInboundProtocols = []string{"vless", "trojan", "vmess", "hysteria"}

// nodeReservedSettings are generated by x-tier for node accounts. A user
// value would add accounts outside realm control; a fallback would hand an
// unauthenticated connection to another service.
var nodeReservedSettings = []string{"clients", "users", "accounts", "email", "fallbacks", "fallback"}

// validateNodePurposeInbound checks the shape of a node or both inbound. Its
// node accounts are derived from realm keys at compile time (M2); its user
// half, if any, follows the managed-user rules.
func validateNodePurposeInbound(in InboundConfig) error {
	if !slices.Contains(NodeInboundProtocols, in.Protocol) {
		return configErrorf("config.inbound_node_protocol_invalid")
	}
	if in.Purpose == "node" && (in.ManagedUsers || in.RouteIntentID != "") {
		return configErrorf("config.inbound_node_routing_forbidden")
	}
	if in.Purpose == "both" && !in.ManagedUsers {
		return configErrorf("config.inbound_user_management_required")
	}
	if in.Native != nil {
		for _, block := range []json.RawMessage{in.Native.Settings, in.Native.StreamSettings, in.Native.Sniffing} {
			if len(block) > 0 {
				if err := ValidateNativeInboundBlock(block); err != nil {
					return err
				}
			}
		}
		if len(in.Native.Settings) > 0 {
			var settings map[string]json.RawMessage
			if json.Unmarshal(in.Native.Settings, &settings) != nil {
				return configErrorf("config.inbound_native_invalid")
			}
			for _, field := range nodeReservedSettings {
				if _, exists := settings[field]; exists {
					return configErrorf("config.inbound_node_account_fields_reserved")
				}
			}
		}
		if len(in.Native.StreamSettings) > 0 {
			needsCertificate, err := xraynative.RequiresCertificate(in.Protocol, in.Native.StreamSettings)
			if err != nil {
				return configErrorf("config.inbound_native_invalid")
			}
			if needsCertificate && in.CertificateID == "" {
				return configErrorf("config.inbound_certificate_required")
			}
		}
	}
	return validateNodeListener(in)
}
func ValidateNativeInboundBlock(block json.RawMessage) error {
	if len(block) > 256<<10 {
		return configErrorf("config.inbound_native_invalid")
	}
	return ValidateInboundJSON(block)
}

func ValidateInboundJSON(block json.RawMessage) error {
	return ValidateJSONObject(block)
}

// ValidateJSONObject applies the shared bounded, duplicate-free JSON-object
// boundary before a domain request is decoded into fields.
func ValidateJSONObject(block json.RawMessage) error {
	if len(block) > 1<<20 || len(bytes.TrimSpace(block)) == 0 || bytes.TrimSpace(block)[0] != '{' {
		return configErrorf("config.inbound_native_invalid")
	}
	if err := preflightConfigJSON(block); err != nil {
		return configErrorf("config.inbound_native_invalid")
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(block, &value) != nil || value == nil {
		return configErrorf("config.inbound_native_invalid")
	}
	return nil
}
