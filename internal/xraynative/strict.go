package xraynative

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
)

const MaxBlockBytes = 128 << 10
const maxJSONDepth = 32

type ValidationError struct{ Section, Reason string }

func (e *ValidationError) Error() string           { return "xraynative: " + e.Section + ": " + e.Reason }
func (e *ValidationError) PublicErrorCode() string { return "config.inbound_native_invalid" }
func invalid(section, reason string) error         { return &ValidationError{Section: section, Reason: reason} }

// Decode tokens ourselves so nested duplicate keys are rejected before the
// upstream decoder's last-value-wins behavior. No input value is in an error.
func parseObject(data json.RawMessage, section string) (map[string]any, error) {
	if len(data) == 0 {
		data = json.RawMessage(`{}`)
	}
	if len(data) > MaxBlockBytes {
		return nil, invalid(section, "configuration is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := parseValue(decoder, 0)
	if err != nil {
		return nil, invalid(section, "invalid JSON, duplicate field, or nesting limit")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid(section, "trailing JSON data")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, invalid(section, "an object is required")
	}
	return object, nil
}

func parseValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, io.ErrUnexpectedEOF
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, compound := token.(json.Delim)
	if !compound {
		return token, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			if _, exists := object[key]; exists {
				return nil, io.ErrUnexpectedEOF
			}
			value, err := parseValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
			return nil, io.ErrUnexpectedEOF
		}
		return object, nil
	case '[':
		var array []any
		for decoder.More() {
			value, err := parseValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
			return nil, io.ErrUnexpectedEOF
		}
		return array, nil
	default:
		return nil, io.ErrUnexpectedEOF
	}
}

var rawType = reflect.TypeFor[json.RawMessage]()
var unmarshalType = reflect.TypeFor[json.Unmarshaler]()

func checkShape(value any, typ reflect.Type, section, protocol string, parent reflect.Type, field string, siblings map[string]any, maskTCP bool) error {
	if value == nil {
		return invalid(section, "null values are not supported")
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == rawType {
		return checkRaw(value, section, protocol, parent, field, siblings, maskTCP)
	}
	// Upstream scalar wrappers accept strings/numbers/lists rather than their
	// exported implementation fields. HappyEyeballs is an object or a boolean.
	if reflect.PointerTo(typ).Implements(unmarshalType) {
		if typ.Name() == "HappyEyeballsConfig" {
			if _, ok := value.(bool); ok {
				return nil
			}
		} else {
			if _, object := value.(map[string]any); object {
				return invalid(section, "invalid scalar representation")
			}
			if typ.Name() == "Address" {
				if text, ok := value.(string); !ok || strings.HasPrefix(text, "env:") {
					return invalid(section, "literal address required; environment lookup is not supported")
				}
			}
			if typ.Name() == "PortList" || typ.Name() == "PortRange" {
				if text, ok := value.(string); ok && strings.Contains(text, "env:") {
					return invalid(section, "environment lookup is not supported")
				}
			}
			return nil
		}
	}
	switch typ.Kind() {
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return invalid(section, "an object is required")
		}
		fields := map[string]reflect.StructField{}
		for i := 0; i < typ.NumField(); i++ {
			candidate := typ.Field(i)
			if !candidate.IsExported() {
				continue
			}
			name, tagged := candidate.Tag.Lookup("json")
			name = strings.Split(name, ",")[0]
			if tagged && (name == "-" || name == "") {
				continue
			}
			if !tagged {
				name = strings.ToLower(candidate.Name[:1]) + candidate.Name[1:]
			}
			fields[name] = candidate
		}
		for name, item := range object {
			candidate, ok := fields[name]
			if !ok {
				return invalid(section, "unknown field")
			}
			if err := checkFieldPolicy(typ.Name(), name, item, section); err != nil {
				return err
			}
			nextTCP := maskTCP
			if typ.Name() == "FinalMask" {
				nextTCP = name == "tcp"
			}
			if err := checkShape(item, candidate.Type, section+"."+name, protocol, typ, candidate.Name, object, nextTCP); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		object, ok := value.(map[string]any)
		if !ok {
			return invalid(section, "an object is required")
		}
		for _, item := range object {
			if err := checkShape(item, typ.Elem(), section+".value", protocol, parent, field, siblings, maskTCP); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		if typ.Elem().Kind() == reflect.Uint8 {
			if _, ok := value.(string); ok {
				return nil
			}
		}
		array, ok := value.([]any)
		if !ok {
			return invalid(section, "an array is required")
		}
		for _, item := range array {
			if err := checkShape(item, typ.Elem(), section+"[]", protocol, parent, field, siblings, maskTCP); err != nil {
				return err
			}
		}
		return nil
	case reflect.Interface:
		// The only interface-valued supported setting is sockopt.tcpFastOpen.
		switch value.(type) {
		case bool, json.Number:
			return nil
		default:
			return invalid(section, "boolean or number required")
		}
	default:
		if _, ok := value.(map[string]any); ok {
			return invalid(section, "invalid field type")
		}
		if _, ok := value.([]any); ok {
			return invalid(section, "invalid field type")
		}
		return nil // The typed decoder checks exact scalar type and range.
	}
}

func checkFieldPolicy(owner, name string, value any, section string) error {
	forbidden := false
	switch owner {
	case "VLessInboundConfig", "TrojanServerConfig":
		if name == "fallbacks" {
			fallbacks, array := value.([]any)
			if !array || len(fallbacks) != 0 {
				return invalid(section, "authentication fallback requires a managed decoy service")
			}
		}
	case "StreamConfig":
		if name == "security" {
			switch value {
			case "", "none", "tls", "reality":
			default:
				return invalid(section, "security must use a supported lowercase value")
			}
		}
	case "TLSConfig":
		forbidden = name == "certificates" || name == "masterKeyLog" || name == "echServerKeys"
		if name == "allowInsecure" && value != false {
			forbidden = true
		}
	case "REALITYConfig":
		forbidden = name == "masterKeyLog" || (name == "show" && value != false)
		if name == "type" && value != "tcp" && value != "" {
			forbidden = true
		}
	case "SocketConfig":
		forbidden = name == "dialerProxy"
	case "QuicParamsConfig":
		// The pinned builder enables these debug modes with os.Setenv, even
		// during a dry run. Reject before invoking any upstream builder.
		if name == "debug" && value != false {
			return invalid(section, "process-wide transport debugging is not allowed")
		}
	case "TunConfig":
		// Upstream installs a process-global dialer controller with no matching
		// unregister; even the implicit "auto" route mode escapes this inbound.
		if (name == "autoOutboundsInterface" && value != "") || (name == "autoSystemRoutingTable" && len(stringValues(value)) != 0) {
			return invalid(section, "global outbound routing is managed by X-Tier")
		}
	case "Masquerade":
		forbidden = name == "dir" || (name == "type" && value == "file") || (name == "insecure" && value != false)
	case "SniffingConfig":
		if name == "domainsExcluded" || name == "ipsExcluded" {
			for _, item := range stringValues(value) {
				for _, prefix := range []string{"ext:", "ext-ip:", "ext-domain:", "geoip:", "geosite:"} {
					if strings.HasPrefix(item, prefix) {
						forbidden = true
					}
				}
			}
		}
	case "VLessInboundFallback", "TrojanInboundFallback":
		forbidden = name == "type" && value != "tcp" && value != ""
	}
	if forbidden {
		return invalid(section, "field crosses a managed file, certificate, or routing boundary")
	}
	return nil
}

func stringValues(value any) []string {
	if text, ok := value.(string); ok {
		return strings.Split(text, ",")
	}
	var result []string
	if values, ok := value.([]any); ok {
		for _, item := range values {
			if text, ok := item.(string); ok {
				result = append(result, text)
			}
		}
	}
	return result
}
