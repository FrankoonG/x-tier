package xraynative

import (
	"encoding/json"
	"net"
	"reflect"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

type vlessUser struct {
	ID         string   `json:"id"`
	Email      string   `json:"email"`
	Level      uint32   `json:"level"`
	Flow       string   `json:"flow"`
	Encryption string   `json:"encryption"`
	XorMode    uint32   `json:"xorMode"`
	Seconds    uint32   `json:"seconds"`
	Padding    string   `json:"padding"`
	Testpre    uint32   `json:"testpre"`
	Testseed   []uint32 `json:"testseed"`
}
type vmessUser struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	Level       uint32 `json:"level"`
	Security    string `json:"security"`
	Experiments string `json:"experiments"`
}
type tcpHeader struct {
	Type     string                     `json:"type"`
	Request  conf.AuthenticatorRequest  `json:"request"`
	Response conf.AuthenticatorResponse `json:"response"`
}

func checkRaw(value any, section, protocol string, parent reflect.Type, field string, siblings map[string]any, maskTCP bool) error {
	var schema reflect.Type
	switch parent.Name() {
	case "VLessInboundConfig":
		schema = reflect.TypeFor[vlessUser]()
	case "VMessInboundConfig":
		schema = reflect.TypeFor[vmessUser]()
	case "TCPConfig":
		schema = reflect.TypeFor[tcpHeader]()
		object, ok := value.(map[string]any)
		if !ok {
			return invalid(section, "an object is required")
		}
		if object["type"] != "none" && object["type"] != "http" {
			return invalid(section, "unknown header type")
		}
		if object["type"] == "none" && len(object) != 1 {
			return invalid(section, "no-auth header has no extra settings")
		}
	case "KCPConfig", "Xdns":
		return invalid(section, "setting was removed by the pinned Xray version")
	case "SplitHTTPConfig":
		schema = reflect.TypeFor[conf.SplitHTTPConfig]()
	case "REALITYConfig", "VLessInboundFallback", "TrojanInboundFallback":
		if !tcpDestination(value) {
			return invalid(section, "only a TCP host and port is supported")
		}
		return nil
	case "TCPItem", "UDPItem", "NoiseItem", "CustomTransformArg":
		switch data := value.(type) {
		case string:
			return nil
		case []any:
			for _, item := range data {
				if _, ok := item.(json.Number); !ok {
					return invalid(section, "byte array or encoded string required")
				}
			}
			return nil
		default:
			return invalid(section, "byte array or encoded string required")
		}
	case "Mask":
		kind, _ := siblings["type"].(string)
		schema = maskType(kind, maskTCP)
		if schema == nil {
			return invalid(section, "unknown transport mask")
		}
	default:
		return invalid(section, "unrecognized native extension schema")
	}
	if err := checkShape(value, schema, section, protocol, nil, "", nil, maskTCP); err != nil {
		return err
	}
	// RawMessage fields are not decoded by the parent's UnmarshalJSON. Decode
	// their known schema independently to enforce scalar types and ranges too.
	encoded, err := json.Marshal(value)
	if err != nil || json.Unmarshal(encoded, reflect.New(schema).Interface()) != nil {
		return invalid(section, "invalid field type or range")
	}
	return nil
}

func tcpDestination(value any) bool {
	text, ok := value.(string)
	if number, numberOK := value.(json.Number); numberOK {
		text, ok = string(number), true
	}
	if !ok || text == "" || strings.ContainsAny(text, "/\\@\x00\r\n") {
		return false
	}
	if port, err := strconv.ParseUint(text, 10, 16); err == nil {
		return port != 0
	}
	host, portText, err := net.SplitHostPort(text)
	if err != nil || host == "" || strings.HasPrefix(host, "env:") {
		return false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	return err == nil && port != 0
}

func maskType(kind string, tcp bool) reflect.Type {
	if tcp {
		switch kind {
		case "header-custom":
			return reflect.TypeFor[conf.HeaderCustomTCP]()
		case "fragment":
			return reflect.TypeFor[conf.FragmentMask]()
		case "sudoku":
			return reflect.TypeFor[conf.Sudoku]()
		default:
			return nil
		}
	}
	switch kind {
	case "header-custom":
		return reflect.TypeFor[conf.HeaderCustomUDP]()
	case "header-dns":
		return reflect.TypeFor[conf.Dns]()
	case "header-dtls":
		return reflect.TypeFor[conf.Dtls]()
	case "header-srtp":
		return reflect.TypeFor[conf.Srtp]()
	case "header-utp":
		return reflect.TypeFor[conf.Utp]()
	case "header-wechat":
		return reflect.TypeFor[conf.Wechat]()
	case "header-wireguard":
		return reflect.TypeFor[conf.Wireguard]()
	case "mkcp-original":
		return reflect.TypeFor[conf.Original]()
	case "mkcp-aes128gcm":
		return reflect.TypeFor[conf.Aes128Gcm]()
	case "noise":
		return reflect.TypeFor[conf.NoiseMask]()
	case "salamander":
		return reflect.TypeFor[conf.Salamander]()
	case "sudoku":
		return reflect.TypeFor[conf.Sudoku]()
	case "xdns":
		return reflect.TypeFor[conf.Xdns]()
	case "xicmp":
		return reflect.TypeFor[conf.Xicmp]()
	default:
		return nil
	}
}
