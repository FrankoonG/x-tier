package configstore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/xraycredential"
	"github.com/FrankoonG/x-tier/internal/xraynative"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/shadowsocks"
)

const UserVersion uint32 = 1
const MaxUsers = 4096
const MaxUserNumeric uint64 = 1<<53 - 1
const ManagedUsersEmptyInboundCause = "disabled because no managed users are currently eligible"

// User and UserCredential are PRIVATE configuration DTOs. Their JSON is for
// the protected config store; read APIs must use PublicUserView instead.
type User struct {
	Version                uint32                    `json:"version"`
	ID                     string                    `json:"id"`
	Username               string                    `json:"username"`
	Enabled                bool                      `json:"enabled"`
	Comment                string                    `json:"comment,omitempty"`
	ExpiresAt              uint64                    `json:"expires_at,omitempty"`
	TrafficLimitBytes      uint64                    `json:"traffic_limit_bytes,omitempty"`
	UploadBytesPerSecond   uint64                    `json:"upload_bytes_per_second,omitempty"`
	DownloadBytesPerSecond uint64                    `json:"download_bytes_per_second,omitempty"`
	MaxSessions            uint32                    `json:"max_sessions,omitempty"`
	TrafficResetGeneration uint64                    `json:"traffic_reset_generation,omitempty"`
	InboundIDs             []string                  `json:"inbound_ids"`
	RouteIntentID          string                    `json:"route_intent_id,omitempty"`
	Credentials            map[string]UserCredential `json:"credentials"`
}
type UserCredential struct {
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
	Secret  string `json:"secret"`
	Method  string `json:"method,omitempty"`
}

func (User) String() string             { return "[REDACTED managed user]" }
func (User) GoString() string           { return "[REDACTED managed user]" }
func (UserCredential) String() string   { return "[REDACTED protocol credential]" }
func (UserCredential) GoString() string { return "[REDACTED protocol credential]" }

type PublicUserCredential struct {
	Enabled    bool   `json:"enabled"`
	Kind       string `json:"kind"`
	Method     string `json:"method,omitempty"`
	Configured bool   `json:"configured"`
}
type PublicUser struct {
	Version                uint32                          `json:"version"`
	ID                     string                          `json:"id"`
	Username               string                          `json:"username"`
	Enabled                bool                            `json:"enabled"`
	Comment                string                          `json:"comment,omitempty"`
	ExpiresAt              uint64                          `json:"expires_at,omitempty"`
	TrafficLimitBytes      uint64                          `json:"traffic_limit_bytes,omitempty"`
	UploadBytesPerSecond   uint64                          `json:"upload_bytes_per_second,omitempty"`
	DownloadBytesPerSecond uint64                          `json:"download_bytes_per_second,omitempty"`
	MaxSessions            uint32                          `json:"max_sessions,omitempty"`
	TrafficResetGeneration uint64                          `json:"traffic_reset_generation,omitempty"`
	InboundIDs             []string                        `json:"inbound_ids"`
	RouteIntentID          string                          `json:"route_intent_id,omitempty"`
	Credentials            map[string]PublicUserCredential `json:"credentials"`
}

func PublicUserView(u User) PublicUser {
	view := PublicUser{Version: u.Version, ID: u.ID, Username: u.Username, Enabled: u.Enabled, Comment: u.Comment, ExpiresAt: u.ExpiresAt, TrafficLimitBytes: u.TrafficLimitBytes, UploadBytesPerSecond: u.UploadBytesPerSecond, DownloadBytesPerSecond: u.DownloadBytesPerSecond, MaxSessions: u.MaxSessions, TrafficResetGeneration: u.TrafficResetGeneration, InboundIDs: slices.Clone(u.InboundIDs), RouteIntentID: u.RouteIntentID, Credentials: map[string]PublicUserCredential{}}
	for p, c := range u.Credentials {
		view.Credentials[p] = PublicUserCredential{Enabled: c.Enabled, Kind: c.Kind, Method: c.Method, Configured: c.Secret != ""}
	}
	return view
}
func PublicUsers(cfg Config) []PublicUser {
	ids := make([]string, 0, len(cfg.Users))
	for id := range cfg.Users {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	result := make([]PublicUser, 0, len(ids))
	for _, id := range ids {
		result = append(result, PublicUserView(cfg.Users[id]))
	}
	return result
}
func cloneUser(u User) User {
	u.InboundIDs = slices.Clone(u.InboundIDs)
	credentials := make(map[string]UserCredential, len(u.Credentials))
	for p, c := range u.Credentials {
		credentials[p] = c
	}
	u.Credentials = credentials
	return u
}
func userText(value string, maxRunes int, empty bool) bool {
	if !utf8.ValidString(value) || strings.TrimSpace(value) != value || utf8.RuneCountInString(value) > maxRunes || !empty && value == "" {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func userCredentialKind(protocol string) string {
	if kind := VPNCredentialKind(protocol); kind != "" {
		return kind
	}
	switch protocol {
	case "socks", "http", "mixed", "trojan", "hysteria", "shadowsocks":
		return "password"
	case "vless", "vmess":
		return "uuid"
	case "shadowsocks-2022":
		return "shadowsocks-key"
	}
	return ""
}

// ManagedUserPrincipal is the actual authenticated Xray principal. SOCKS/HTTP
// emit the login username; other protocols use a stable, case-safe synthetic
// email bound to the user ID. It is an identifier, not an authorization token.
func ManagedUserPrincipal(u User, protocol string) string {
	if protocol == "socks" || protocol == "http" || protocol == "mixed" {
		return u.Username
	}
	h := sha256.Sum256([]byte("xtier/managed-user-principal/v1\x00" + u.ID))
	return "xtier-user-" + hex.EncodeToString(h[:])
}
func managedAccount(u User, protocol string, c UserCredential) map[string]any {
	email := ManagedUserPrincipal(u, protocol)
	switch protocol {
	case "socks", "http", "mixed":
		return map[string]any{"user": u.Username, "pass": c.Secret}
	case "vless", "vmess":
		return map[string]any{"id": c.Secret, "email": email, "level": 0}
	case "trojan":
		return map[string]any{"password": c.Secret, "email": email, "level": 0}
	case "hysteria":
		return map[string]any{"auth": c.Secret, "email": email, "level": 0}
	case "shadowsocks":
		return map[string]any{"method": c.Method, "password": c.Secret, "email": email, "level": 0}
	case "shadowsocks-2022":
		return map[string]any{"password": c.Secret, "email": email, "level": 0}
	}
	return nil
}

func validSSMethod(method string, modern bool) bool {
	if modern {
		return method == "2022-blake3-aes-128-gcm" || method == "2022-blake3-aes-256-gcm"
	}
	switch method {
	case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305":
		return true
	}
	return false
}
func validateSSKey(method, secret string) error {
	if !validSSMethod(method, true) {
		return configErrorf("config.user_credential_invalid")
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != secret {
		return configErrorf("config.user_credential_invalid")
	}
	defer clear(raw)
	want := 32
	if method == "2022-blake3-aes-128-gcm" {
		want = 16
	}
	if len(raw) != want {
		return configErrorf("config.user_credential_invalid")
	}
	if _, err := shadowaead_2022.NewWithPassword(method, secret, nil); err != nil {
		return configErrorf("config.user_credential_invalid")
	}
	return nil
}

func validateUserCredential(u User, protocol string, c UserCredential) (lookup string, err error) {
	if VPNCredentialKind(protocol) != "" {
		return ValidateVPNCredential(u, protocol, c)
	}
	defer func() {
		if recover() != nil {
			lookup = ""
			err = configErrorf("config.user_credential_invalid")
		}
	}()
	if userCredentialKind(protocol) == "" || c.Kind != userCredentialKind(protocol) {
		return "", configErrorf("config.user_credential_kind_invalid")
	}
	ss := protocol == "shadowsocks" || protocol == "shadowsocks-2022"
	if !ss && c.Method != "" || ss && !validSSMethod(c.Method, protocol == "shadowsocks-2022") {
		return "", configErrorf("config.user_credential_method_invalid")
	}
	if c.Secret == "" && !c.Enabled {
		return "", nil
	}
	if len(c.Secret) == 0 || len(c.Secret) > 4096 || !utf8.ValidString(c.Secret) || strings.ContainsAny(c.Secret, "\x00\r\n") {
		return "", configErrorf("config.user_credential_invalid")
	}
	lookup = c.Secret
	switch protocol {
	case "socks", "http", "mixed":
		if len(c.Secret) > 255 {
			return "", configErrorf("config.user_credential_invalid")
		}
		lookup = u.Username
	case "vless":
		lookup, err = xraycredential.VLESSKey(c.Secret)
		if err != nil {
			return "", configErrorf("config.user_credential_invalid")
		}
	case "vmess":
		parsed, e := uuid.ParseString(c.Secret)
		if e != nil || parsed.String() != c.Secret {
			return "", configErrorf("config.user_credential_invalid")
		}
		lookup = parsed.String()
	case "shadowsocks-2022":
		if err = validateSSKey(c.Method, c.Secret); err != nil {
			return "", err
		}
	}
	account := managedAccount(u, protocol, c)
	settings := map[string]any{"clients": []any{account}}
	actualProtocol := protocol
	var stream json.RawMessage
	switch protocol {
	case "socks", "mixed":
		settings = map[string]any{"auth": "password", "accounts": []any{account}, "udp": false}
	case "http":
		settings = map[string]any{"accounts": []any{account}}
	case "vless":
		settings["decryption"] = "none"
	case "shadowsocks":
		settings["method"] = c.Method
		settings["network"] = "tcp,udp"
	case "shadowsocks-2022":
		actualProtocol = "shadowsocks"
		settings["method"] = c.Method
		settings["password"] = c.Secret
		settings["network"] = "tcp,udp"
	case "hysteria":
		settings = map[string]any{"version": 2, "users": []any{account}}
		stream = json.RawMessage(`{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2}}`)
	}
	raw, e := json.Marshal(settings)
	if e != nil {
		return "", configErrorf("config.user_credential_invalid")
	}
	defer clear(raw)
	if xraynative.Validate(actualProtocol, "127.0.0.1:1", raw, stream, nil) != nil {
		return "", configErrorf("config.user_credential_invalid")
	}
	if protocol == "shadowsocks" {
		var spec conf.ShadowsocksServerConfig
		if json.Unmarshal(raw, &spec) != nil {
			return "", configErrorf("config.user_credential_invalid")
		}
		built, e := spec.Build()
		if e != nil {
			return "", configErrorf("config.user_credential_invalid")
		}
		server, ok := built.(*shadowsocks.ServerConfig)
		if !ok || len(server.Users) != 1 {
			return "", configErrorf("config.user_credential_invalid")
		}
		memory, e := server.Users[0].ToMemoryUser()
		if e != nil {
			return "", configErrorf("config.user_credential_invalid")
		}
		key := memory.Account.(*shadowsocks.MemoryAccount).Key
		lookup = hex.EncodeToString(key)
		clear(key)
	}
	return lookup, nil
}

// ManagedUserAccount returns PRIVATE generated account JSON to the compiler.
func ManagedUserAccount(u User, protocol string) (json.RawMessage, string, error) {
	c, ok := u.Credentials[protocol]
	if !ok || !c.Enabled || c.Secret == "" {
		return nil, "", configErrorf("config.user_credential_unavailable")
	}
	if _, err := validateUserCredential(u, protocol, c); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(managedAccount(u, protocol, c))
	if err != nil {
		return nil, "", configErrorf("config.user_credential_invalid")
	}
	return raw, ManagedUserPrincipal(u, protocol), nil
}

func managedSettings(in InboundConfig) (map[string]json.RawMessage, error) {
	if in.Native == nil {
		return nil, configErrorf("config.managed_users_native_required")
	}
	raw := in.Native.Settings
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if ValidateJSONObject(raw) != nil {
		return nil, configErrorf("config.managed_users_settings_invalid")
	}
	var settings map[string]json.RawMessage
	if json.Unmarshal(raw, &settings) != nil {
		return nil, configErrorf("config.managed_users_settings_invalid")
	}
	return settings, nil
}
func ManagedInboundProtocol(in InboundConfig) (string, error) {
	protocol := EffectiveInboundProtocol(in)
	if protocol == "shadowsocks" {
		settings, err := managedSettings(in)
		if err != nil {
			return "", err
		}
		var method string
		if json.Unmarshal(settings["method"], &method) != nil {
			return "", configErrorf("config.managed_users_method_required")
		}
		if strings.HasPrefix(method, "2022-") {
			return "shadowsocks-2022", nil
		}
	}
	if userCredentialKind(protocol) == "" {
		return "", configErrorf("config.managed_users_protocol_unsupported")
	}
	return protocol, nil
}

func ValidateManagedInbound(in InboundConfig) error {
	if !in.ManagedUsers {
		return nil
	}
	if in.ID == "" || in.Purpose != "user" || in.Native == nil || in.XrayProfileID != "" {
		return configErrorf("config.managed_users_user_native_required")
	}
	protocol, err := ManagedInboundProtocol(in)
	if err != nil {
		return err
	}
	settings, err := managedSettings(in)
	if err != nil {
		return err
	}
	for _, field := range []string{"users", "clients", "accounts", "email"} {
		if _, exists := settings[field]; exists {
			return configErrorf("config.managed_users_account_fields_reserved")
		}
	}
	if protocol == "socks" || protocol == "mixed" {
		var udp bool
		if raw, ok := settings["udp"]; ok && (json.Unmarshal(raw, &udp) != nil) {
			return configErrorf("config.managed_users_socks_udp_invalid")
		}
		var auth string
		if raw, ok := settings["auth"]; ok && (json.Unmarshal(raw, &auth) != nil || auth != "password") {
			return configErrorf("config.managed_users_auth_required")
		}
	}
	if protocol == "http" {
		var transparent bool
		if raw, ok := settings["allowTransparent"]; ok && (json.Unmarshal(raw, &transparent) != nil || transparent) {
			return configErrorf("config.managed_users_transparent_forbidden")
		}
	}
	if protocol == "shadowsocks" || protocol == "shadowsocks-2022" {
		var method string
		if json.Unmarshal(settings["method"], &method) != nil || !validSSMethod(method, protocol == "shadowsocks-2022") {
			return configErrorf("config.managed_users_method_required")
		}
		if protocol == "shadowsocks-2022" {
			var secret string
			if json.Unmarshal(settings["password"], &secret) != nil || validateSSKey(method, secret) != nil {
				return configErrorf("config.managed_users_server_key_invalid")
			}
		} else if _, ok := settings["password"]; ok {
			return configErrorf("config.managed_users_account_fields_reserved")
		}
	}
	return validateManagedShape(in, protocol, settings)
}

// A syntactically valid validation-only account lets the same pinned native
// builder check the account-free template, even before a user exists. These
// bytes are discarded here; they are never returned or used by a listener.
func validateManagedShape(in InboundConfig, protocol string, settings map[string]json.RawMessage) error {
	credential := UserCredential{Enabled: true, Kind: userCredentialKind(protocol), Secret: "managed-shape-validation-only"}
	if credential.Kind == "uuid" {
		credential.Secret = "00000000-0000-4000-8000-000000000001"
	}
	if protocol == "shadowsocks" || protocol == "shadowsocks-2022" {
		_ = json.Unmarshal(settings["method"], &credential.Method)
	}
	if protocol == "shadowsocks-2022" {
		size := 32
		if credential.Method == "2022-blake3-aes-128-gcm" {
			size = 16
		}
		credential.Secret = base64.StdEncoding.EncodeToString(make([]byte, size))
	}
	account := managedAccount(User{ID: "shape-only", Username: "shape-only"}, protocol, credential)
	field := "clients"
	if protocol == "socks" || protocol == "mixed" || protocol == "http" {
		field = "accounts"
	}
	if protocol == "hysteria" {
		field = "users"
	}
	settings[field], _ = json.Marshal([]any{account})
	if protocol == "socks" || protocol == "mixed" {
		settings["auth"] = json.RawMessage(`"password"`)
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return configErrorf("config.managed_users_settings_invalid")
	}
	defer clear(raw)
	if xraynative.Validate(EffectiveInboundProtocol(in), in.Listen, raw, in.Native.StreamSettings, in.Native.Sniffing) != nil {
		return configErrorf("config.managed_users_settings_invalid")
	}
	return nil
}

func ValidateUsers(cfg Config) error {
	if len(cfg.Users) > MaxUsers {
		return configErrorf("config.user_limit")
	}
	inbounds := map[string]InboundConfig{}
	for _, in := range cfg.NodeInbound {
		if err := ValidateManagedInbound(in); err != nil {
			return err
		}
		inbounds[EffectiveInboundID(in)] = in
	}
	names := map[string]string{}
	credentials := map[string]string{}
	nodeCredentials := map[string]bool{}
	for _, profile := range cfg.XrayProfiles {
		if profile.Kind == "vless" && profile.VLESS != nil {
			nodeCredentials[credentialSeparationKey(profile.VLESS.UUID)] = true
		}
	}
	conflictsWithNode := func(value string) bool {
		if value == "" {
			return false
		}
		if nodeCredentials[credentialSeparationKey(value)] {
			return true
		}
		parsed, err := uuid.ParseString(value)
		return err == nil && IsVLESSCredentialQuarantined(cfg, parsed.String())
	}
	ids := make([]string, 0, len(cfg.Users))
	for id := range cfg.Users {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		u := cfg.Users[id]
		if u.Version != UserVersion || u.ID != id || !ValidInboundID(id) || !userText(u.Username, 128, false) || len(u.Username) > 255 || strings.Contains(u.Username, ":") || !userText(u.Comment, 1024, true) {
			return configErrorf("config.user_invalid")
		}
		name := strings.ToLower(u.Username)
		if _, ok := names[name]; ok {
			return configErrorf("config.user_username_conflict")
		}
		names[name] = id
		if conflictsWithNode(u.Username) {
			return configErrorf("config.user_node_credential_conflict")
		}
		if u.ExpiresAt >= 253402300799 || u.TrafficLimitBytes > MaxUserNumeric || u.UploadBytesPerSecond > MaxUserNumeric || u.DownloadBytesPerSecond > MaxUserNumeric || u.TrafficResetGeneration > MaxUserNumeric || u.MaxSessions > 65535 {
			return configErrorf("config.user_numeric_invalid")
		}
		if u.RouteIntentID != "" {
			if _, ok := cfg.RouteIntents[u.RouteIntentID]; !ok || !ValidInboundID(u.RouteIntentID) {
				return configErrorf("config.user_route_unknown")
			}
		}
		for protocol, c := range u.Credentials {
			key, err := validateUserCredential(u, protocol, c)
			if err != nil {
				return err
			}
			if key != "" {
				key = protocol + "\x00" + key
				if other, ok := credentials[key]; ok && other != id {
					return configErrorf("config.user_credential_conflict")
				}
				credentials[key] = id
			}
			if conflictsWithNode(c.Secret) {
				return configErrorf("config.user_node_credential_conflict")
			}
		}
		seen := map[string]bool{}
		for _, inboundID := range u.InboundIDs {
			if _, vpn := cfg.VPN[inboundID]; vpn {
				if !ValidInboundID(inboundID) || seen[inboundID] {
					return configErrorf("config.user_inbound_invalid")
				}
				seen[inboundID] = true
				if err := ValidateVPNUserBinding(cfg, inboundID, u); err != nil {
					return err
				}
				continue
			}
			in, ok := inbounds[inboundID]
			if !ok || !ValidInboundID(inboundID) || seen[inboundID] || !in.ManagedUsers || in.Purpose != "user" {
				return configErrorf("config.user_inbound_invalid")
			}
			seen[inboundID] = true
			protocol, err := ManagedInboundProtocol(in)
			if err != nil {
				return err
			}
			credential, ok := u.Credentials[protocol]
			if !ok {
				return configErrorf("config.user_protocol_credential_required")
			}
			if protocol == "shadowsocks" || protocol == "shadowsocks-2022" {
				settings, _ := managedSettings(in)
				var method, serverKey string
				_ = json.Unmarshal(settings["method"], &method)
				_ = json.Unmarshal(settings["password"], &serverKey)
				if credential.Method != method {
					return configErrorf("config.user_credential_method_mismatch")
				}
				if protocol == "shadowsocks-2022" && credential.Secret != "" && credential.Secret == serverKey {
					return configErrorf("config.user_server_key_conflict")
				}
			}
		}
	}
	return nil
}

func UserEligible(u User, protocol string, now time.Time) bool {
	if now.IsZero() || now.Unix() <= 0 {
		return false
	}
	c, ok := u.Credentials[protocol]
	return u.Enabled && ok && c.Enabled && c.Secret != "" && (u.ExpiresAt == 0 || now.Unix() >= 0 && uint64(now.Unix()) < u.ExpiresAt)
}
func PutUser(source Config, user User) (Config, error) {
	if old, ok := source.Users[user.ID]; ok {
		if user.TrafficResetGeneration != old.TrafficResetGeneration {
			return Config{}, configErrorf("config.user_reset_generation_reserved")
		}
	} else if user.TrafficResetGeneration != 0 {
		return Config{}, configErrorf("config.user_reset_generation_reserved")
	}
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	if candidate.Users == nil {
		candidate.Users = map[string]User{}
	}
	candidate.Users[user.ID] = cloneUser(user)
	if err := ValidateUsers(candidate); err != nil {
		return Config{}, err
	}
	return candidate, nil
}
func RemoveUser(source Config, id string) (Config, error) {
	if _, ok := source.Users[id]; !ok {
		return Config{}, configErrorf("config.user_unknown")
	}
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	delete(candidate.Users, id)
	if err := ValidateUsers(candidate); err != nil {
		return Config{}, err
	}
	return candidate, nil
}
func SetUserEnabled(source Config, id string, enabled bool) (Config, error) {
	u, ok := source.Users[id]
	if !ok {
		return Config{}, configErrorf("config.user_unknown")
	}
	u.Enabled = enabled
	return PutUser(source, u)
}
func ResetUserTraffic(source Config, id string) (Config, error) {
	if source.Revision < 0 || uint64(source.Revision) >= MaxUserNumeric {
		return Config{}, configErrorf("config.user_reset_generation_invalid")
	}
	if _, ok := source.Users[id]; !ok {
		return Config{}, configErrorf("config.user_unknown")
	}
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	u := candidate.Users[id]
	u.TrafficResetGeneration = uint64(source.Revision + 1)
	candidate.Users[id] = u
	if err := ValidateUsers(candidate); err != nil {
		return Config{}, err
	}
	return candidate, nil
}
