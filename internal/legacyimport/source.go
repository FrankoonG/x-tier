// Package legacyimport previews hy2scale's persisted schema without opening
// referenced files, contacting peers, changing configuration or discarding data.
package legacyimport

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const MaxSourceBytes = 1 << 20
const MaxPlanBytes = 4 << 20

var (
	ErrSource       = errors.New("legacyimport: source does not match the strict hy2scale configuration schema")
	ErrPlan         = errors.New("legacyimport: invalid private migration plan")
	ErrMismatch     = errors.New("legacyimport: source, plan or target configuration changed")
	ErrNotSupported = errors.New("legacyimport: migration has unresolved unsupported fields or required state adoption")
)

// These private DTOs mirror the actual hy2scale checkout's internal/app
// config.go, app.go, ss.go, l2tp.go, ikev2.go and wireguard.go. JSON input uses
// the persisted YAML field names, including the legacy name/socks5 shims.
type sourceConfig struct {
	NodeID                string                   `yaml:"node_id" json:"node_id"`
	Name                  string                   `yaml:"name" json:"name"`
	ExitNode              bool                     `yaml:"exit_node" json:"exit_node"`
	Hy2UserAuth           bool                     `yaml:"hy2_user_auth" json:"hy2_user_auth"`
	Server                *serverConfig            `yaml:"server" json:"server"`
	Clients               []clientConfig           `yaml:"clients" json:"clients"`
	Peers                 map[string]peerConfig    `yaml:"peers" json:"peers"`
	SOCKS5                *socksConfig             `yaml:"socks5" json:"socks5"`
	Users                 []userConfig             `yaml:"users" json:"users"`
	Proxies               []proxyConfig            `yaml:"proxies" json:"proxies"`
	SS                    *ssConfig                `yaml:"ss" json:"ss"`
	L2TP                  *l2tpConfig              `yaml:"l2tp" json:"l2tp"`
	IKEv2                 *ikev2Config             `yaml:"ikev2" json:"ikev2"`
	WireGuard             *wireGuardConfig         `yaml:"wireguard" json:"wireguard"`
	Rules                 []ruleConfig             `yaml:"rules" json:"rules"`
	TunMode               *tunModeConfig           `yaml:"tun_mode" json:"tun_mode"`
	UIListen              string                   `yaml:"ui_listen" json:"ui_listen"`
	UIBasePath            string                   `yaml:"ui_base_path" json:"ui_base_path"`
	WebUsername           string                   `yaml:"web_username" json:"web_username"`
	WebPassword           string                   `yaml:"web_password" json:"web_password"`
	DNS                   string                   `yaml:"dns" json:"dns"`
	ForceHTTPS            bool                     `yaml:"force_https" json:"force_https"`
	HTTPSCertID           string                   `yaml:"https_cert_id" json:"https_cert_id"`
	SessionTimeoutH       int                      `yaml:"session_timeout_h" json:"session_timeout_h"`
	GraphLayout           map[string]graphPosition `yaml:"graph_layout" json:"graph_layout"`
	MaxNestedDepth        int                      `yaml:"max_nested_depth" json:"max_nested_depth"`
	MaxResponseNodes      int                      `yaml:"max_response_nodes" json:"max_response_nodes"`
	MaxCacheEntries       int                      `yaml:"max_cache_entries" json:"max_cache_entries"`
	MaxResponseBytes      int                      `yaml:"max_response_bytes" json:"max_response_bytes"`
	MaxFetchFanOut        int                      `yaml:"max_fetch_fan_out" json:"max_fetch_fan_out"`
	RelayAdminPassthrough bool                     `yaml:"relay_admin_passthrough" json:"relay_admin_passthrough"`
	DNSResolver           dnsConfig                `yaml:"dns_resolver" json:"dns_resolver"`
	KnownInboundIDs       map[string]string        `yaml:"known_inbound_ids" json:"known_inbound_ids"`
}
type serverConfig struct {
	Listen   string `yaml:"listen" json:"listen"`
	Password string `yaml:"password" json:"password"`
	TLSCert  string `yaml:"tls_cert" json:"tls_cert"`
	TLSKey   string `yaml:"tls_key" json:"tls_key"`
}
type socksConfig struct {
	Listen  string `yaml:"listen" json:"listen"`
	ExitVia string `yaml:"exit_via" json:"exit_via"`
}
type clientConfig struct {
	Name             string   `yaml:"name" json:"name"`
	Addr             string   `yaml:"addr" json:"addr"`
	Addrs            []string `yaml:"addrs" json:"addrs"`
	Password         string   `yaml:"password" json:"password"`
	SNI              string   `yaml:"sni" json:"sni"`
	Insecure         bool     `yaml:"insecure" json:"insecure"`
	CA               string   `yaml:"ca" json:"ca"`
	MaxTx            int      `yaml:"max_tx" json:"max_tx"`
	MaxRx            int      `yaml:"max_rx" json:"max_rx"`
	InitStreamWindow int      `yaml:"init_stream_window" json:"init_stream_window"`
	MaxStreamWindow  int      `yaml:"max_stream_window" json:"max_stream_window"`
	InitConnWindow   int      `yaml:"init_conn_window" json:"init_conn_window"`
	MaxConnWindow    int      `yaml:"max_conn_window" json:"max_conn_window"`
	FastOpen         bool     `yaml:"fast_open" json:"fast_open"`
	BBRProfile       string   `yaml:"bbr_profile" json:"bbr_profile"`
	Disabled         bool     `yaml:"disabled" json:"disabled"`
}
type peerConfig struct {
	Nested   bool `yaml:"nested" json:"nested"`
	Disabled bool `yaml:"disabled" json:"disabled"`
}
type userConfig struct {
	ID             string            `yaml:"id" json:"id"`
	Username       string            `yaml:"username" json:"username"`
	Password       string            `yaml:"password" json:"password"`
	ProxyPasswords map[string]string `yaml:"proxy_passwords" json:"proxy_passwords"`
	ProxyDisabled  []string          `yaml:"proxy_disabled" json:"proxy_disabled"`
	ExitVia        string            `yaml:"exit_via" json:"exit_via"`
	ExitPaths      []string          `yaml:"exit_paths" json:"exit_paths"`
	ExitMode       string            `yaml:"exit_mode" json:"exit_mode"`
	TrafficLimit   int64             `yaml:"traffic_limit" json:"traffic_limit"`
	TrafficUsed    int64             `yaml:"traffic_used" json:"traffic_used"`
	ExpiryDate     string            `yaml:"expiry_date" json:"expiry_date"`
	Enabled        bool              `yaml:"enabled" json:"enabled"`
}
type proxyConfig struct {
	ID        string   `yaml:"id" json:"id"`
	Protocol  string   `yaml:"protocol" json:"protocol"`
	Listen    string   `yaml:"listen" json:"listen"`
	Enabled   bool     `yaml:"enabled" json:"enabled"`
	TLSCert   string   `yaml:"tls_cert" json:"tls_cert"`
	Method    string   `yaml:"method" json:"method"`
	ExitVia   string   `yaml:"exit_via" json:"exit_via"`
	ExitPaths []string `yaml:"exit_paths" json:"exit_paths"`
	ExitMode  string   `yaml:"exit_mode" json:"exit_mode"`
}
type ssConfig struct {
	Listen  string `yaml:"listen" json:"listen"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Method  string `yaml:"method" json:"method"`
}
type l2tpConfig struct {
	Listen    string `yaml:"listen" json:"listen"`
	Enabled   bool   `yaml:"enabled" json:"enabled"`
	Pool      string `yaml:"pool" json:"pool"`
	PSK       string `yaml:"psk" json:"psk"`
	ProxyPort int    `yaml:"proxy_port" json:"proxy_port"`
	MTU       int    `yaml:"mtu" json:"mtu"`
}
type ikev2Config struct {
	Enabled         bool   `yaml:"enabled" json:"enabled"`
	Mode            string `yaml:"mode" json:"mode"`
	Pool            string `yaml:"pool" json:"pool"`
	CertID          string `yaml:"cert_id" json:"cert_id"`
	PSK             string `yaml:"psk" json:"psk"`
	LocalID         string `yaml:"local_id" json:"local_id"`
	RemoteID        string `yaml:"remote_id" json:"remote_id"`
	PSKUserMode     bool   `yaml:"psk_user_mode" json:"psk_user_mode"`
	DefaultExit     string `yaml:"default_exit" json:"default_exit"`
	DefaultExitMode string `yaml:"default_exit_mode" json:"default_exit_mode"`
	DNS             string `yaml:"dns" json:"dns"`
	ProxyPort       int    `yaml:"proxy_port" json:"proxy_port"`
	MTU             int    `yaml:"mtu" json:"mtu"`
}
type wireGuardConfig struct {
	Enabled    bool            `yaml:"enabled" json:"enabled"`
	ListenPort int             `yaml:"listen_port" json:"listen_port"`
	PrivateKey string          `yaml:"private_key" json:"private_key"`
	Address    string          `yaml:"address" json:"address"`
	DNS        string          `yaml:"dns" json:"dns"`
	MTU        int             `yaml:"mtu" json:"mtu"`
	Peers      []wireGuardPeer `yaml:"peers" json:"peers"`
}
type wireGuardPeer struct {
	Name       string   `yaml:"name" json:"name"`
	PublicKey  string   `yaml:"public_key" json:"public_key"`
	PrivateKey string   `yaml:"private_key" json:"private_key"`
	AllowedIPs string   `yaml:"allowed_ips" json:"allowed_ips"`
	Keepalive  int      `yaml:"keepalive" json:"keepalive"`
	ExitVia    string   `yaml:"exit_via" json:"exit_via"`
	ExitPaths  []string `yaml:"exit_paths" json:"exit_paths"`
	ExitMode   string   `yaml:"exit_mode" json:"exit_mode"`
}
type ruleConfig struct {
	ID        string   `yaml:"id" json:"id"`
	Name      string   `yaml:"name" json:"name"`
	Type      string   `yaml:"type" json:"type"`
	Targets   []string `yaml:"targets" json:"targets"`
	ExitVia   string   `yaml:"exit_via" json:"exit_via"`
	ExitPaths []string `yaml:"exit_paths" json:"exit_paths"`
	ExitMode  string   `yaml:"exit_mode" json:"exit_mode"`
	Enabled   bool     `yaml:"enabled" json:"enabled"`
	Priority  int      `yaml:"priority" json:"priority"`
	UseTun    bool     `yaml:"use_tun" json:"use_tun"`
}
type tunModeConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Mode    string `yaml:"mode" json:"mode"`
}
type graphPosition struct {
	X float64 `yaml:"x" json:"x"`
	Y float64 `yaml:"y" json:"y"`
}
type dnsConfig struct {
	Enabled        *bool `yaml:"enabled" json:"enabled"`
	CacheTTL       int   `yaml:"cache_ttl" json:"cache_ttl"`
	NegativeTTL    int   `yaml:"negative_ttl" json:"negative_ttl"`
	CacheSize      int   `yaml:"cache_size" json:"cache_size"`
	QueryTimeoutMS int   `yaml:"query_timeout_ms" json:"query_timeout_ms"`
}

type Source struct {
	config sourceConfig
	raw    []byte
	fields []string
}

func (*Source) String() string               { return "[REDACTED legacy source]" }
func (*Source) GoString() string             { return "[REDACTED legacy source]" }
func (*Source) MarshalJSON() ([]byte, error) { return nil, ErrSource }

func Parse(raw []byte, maximum int) (*Source, error) {
	if maximum < 1 || maximum > MaxSourceBytes || len(raw) == 0 || len(raw) > maximum {
		return nil, ErrSource
	}
	var tree yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&tree) != nil || decoder.Decode(new(yaml.Node)) != io.EOF || len(tree.Content) != 1 || tree.Content[0].Kind != yaml.MappingNode {
		return nil, ErrSource
	}
	count := 0
	var fields []string
	if err := inspectNode(tree.Content[0], reflect.TypeFor[sourceConfig](), "", 0, &count, &fields); err != nil {
		return nil, err
	}
	var config sourceConfig
	strict := yaml.NewDecoder(bytes.NewReader(raw))
	strict.KnownFields(true)
	if strict.Decode(&config) != nil || strict.Decode(new(yaml.Node)) != io.EOF {
		return nil, ErrSource
	}
	allowedProxy := []string{"hy2", "ss", "socks5", "http", "l2tp", "ikev2"}
	for _, user := range config.Users {
		for key := range user.ProxyPasswords {
			if !slices.Contains(allowedProxy, key) {
				return nil, ErrSource
			}
		}
		seen := map[string]bool{}
		for _, key := range user.ProxyDisabled {
			if !slices.Contains(allowedProxy, key) || seen[key] {
				return nil, ErrSource
			}
			seen[key] = true
		}
	}
	slices.Sort(fields)
	return &Source{config: config, raw: bytes.Clone(raw), fields: slices.Compact(fields)}, nil
}

func inspectNode(node *yaml.Node, typ reflect.Type, path string, depth int, count *int, fields *[]string) error {
	*count++
	if depth > 32 || *count > 100000 || node.Kind == yaml.AliasNode || node.Anchor != "" {
		return ErrSource
	}
	if node.Tag == "!!null" {
		return nil
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch typ.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode || node.Tag != "!!map" || len(node.Content)%2 != 0 {
			return ErrSource
		}
		known := map[string]reflect.Type{}
		for index := 0; index < typ.NumField(); index++ {
			field := typ.Field(index)
			known[strings.Split(field.Tag.Get("yaml"), ",")[0]] = field.Type
		}
		seen := map[string]bool{}
		for index := 0; index < len(node.Content); index += 2 {
			key := node.Content[index]
			child, ok := known[key.Value]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || !ok || seen[key.Value] {
				return ErrSource
			}
			seen[key.Value] = true
			field := key.Value
			if path != "" {
				field = path + "." + field
			}
			*fields = append(*fields, field)
			if err := inspectNode(node.Content[index+1], child, field, depth+1, count, fields); err != nil {
				return err
			}
		}
	case reflect.Map:
		if node.Kind != yaml.MappingNode || node.Tag != "!!map" || len(node.Content)%2 != 0 {
			return ErrSource
		}
		seen := map[string]bool{}
		for index := 0; index < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "<<" || seen[key.Value] {
				return ErrSource
			}
			seen[key.Value] = true
			if err := inspectNode(node.Content[index+1], typ.Elem(), path+"[*]", depth+1, count, fields); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if node.Kind != yaml.SequenceNode || node.Tag != "!!seq" {
			return ErrSource
		}
		for _, child := range node.Content {
			if err := inspectNode(child, typ.Elem(), path+"[*]", depth+1, count, fields); err != nil {
				return err
			}
		}
	case reflect.Bool:
		if node.Kind != yaml.ScalarNode || node.Tag != "!!bool" {
			return ErrSource
		}
	case reflect.Int, reflect.Int64:
		if node.Kind != yaml.ScalarNode || node.Tag != "!!int" {
			return ErrSource
		}
	case reflect.Float64:
		if node.Kind != yaml.ScalarNode || node.Tag != "!!int" && node.Tag != "!!float" {
			return ErrSource
		}
	case reflect.String:
		if node.Kind != yaml.ScalarNode || node.Tag != "!!str" && node.Tag != "!!timestamp" {
			return ErrSource
		}
	default:
		return ErrSource
	}
	return nil
}

// FieldInventory contains schema paths only. Dynamic user/peer/map keys and
// their values are never included in public migration output.
func (s *Source) FieldInventory() []string {
	if s == nil {
		return nil
	}
	return slices.Clone(s.fields)
}

func strictJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrPlan
	}
	return nil
}
