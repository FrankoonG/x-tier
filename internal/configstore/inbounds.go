package configstore

import (
	"bytes"
	"encoding/json"
	"regexp"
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
	XrayProfileID string               `json:"xray_profile_id,omitempty"`
	CertificateID string               `json:"certificate_id,omitempty"`
	ExitPeer      string               `json:"exit_peer,omitempty"`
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
		if in.Kind == "socks" {
			return "xtier-user-socks"
		}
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
	view := PublicInbound{ID: EffectiveInboundID(in), Name: name, Protocol: EffectiveInboundProtocol(in), Kind: in.Kind, Purpose: in.Purpose, Listen: in.Listen, Enabled: in.Enabled, XrayProfileID: in.XrayProfileID, CertificateID: in.CertificateID, ExitPeer: in.ExitPeer, RouteIntentID: in.RouteIntentID, DisabledCause: in.DisabledCause, RuntimeTag: InboundRuntimeTag(in)}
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
	Name, Protocol, Purpose, Listen, CertificateID, ExitPeer, RouteIntentID *string
	Native                                                                  *NativeInbound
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
	if patch.ExitPeer != nil {
		in.ExitPeer = *patch.ExitPeer
	}
	if patch.RouteIntentID != nil {
		wasBound := in.RouteIntentID != ""
		in.RouteIntentID = *patch.RouteIntentID
		if wasBound && in.RouteIntentID == "" && in.ExitPeer == "" {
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

func validateExplicitInbound(in InboundConfig, profiles map[string]XrayProfile, peers []PeerConfig) error {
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
	if in.Purpose == "node" {
		if in.Protocol != "vless" || in.Native != nil {
			return configErrorf("config.inbound_node_protocol_invalid")
		}
		legacy := in
		legacy.ID = ""
		legacy.Name = ""
		legacy.Protocol = ""
		legacy.Kind = "node-vless"
		return validateInbound(legacy, profiles, peers)
	}
	if in.Purpose != "user" {
		return configErrorf("config.inbound_purpose_invalid")
	}
	if in.XrayProfileID != "" {
		return configErrorf("config.inbound_profile_forbidden")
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
	if in.Enabled && in.ExitPeer != "" {
		peer, _, ok := FindPeer(peers, in.ExitPeer)
		if !ok || !peer.Enabled || !peer.Direction.CanDialOutbound() {
			return configErrorf("config.inbound_exit_peer_unavailable")
		}
	}
	return nil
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

// Frozen v1 nested shape: future inbound fields must never enter historical
// migration through the current struct's JSON tags.
type inboundConfigV1 struct {
	Kind          string `json:"kind"`
	Purpose       string `json:"purpose,omitempty"`
	Listen        string `json:"listen"`
	Enabled       bool   `json:"enabled"`
	XrayProfileID string `json:"xray_profile_id,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
	ExitPeer      string `json:"exit_peer,omitempty"`
	DisabledCause string `json:"disabled_cause,omitempty"`
}

func migrateV1Inbounds(legacy []inboundConfigV1) []InboundConfig {
	if legacy == nil {
		return nil
	}
	result := make([]InboundConfig, len(legacy))
	for i, in := range legacy {
		result[i] = InboundConfig{Kind: in.Kind, Purpose: in.Purpose, Listen: in.Listen, Enabled: in.Enabled, XrayProfileID: in.XrayProfileID, CertificateID: in.CertificateID, ExitPeer: in.ExitPeer, DisabledCause: in.DisabledCause}
	}
	return result
}
