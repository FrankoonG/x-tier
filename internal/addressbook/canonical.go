package addressbook

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"unicode/utf8"
)

// CanonicalPayload defines the v1 JSON subset, not RFC 8785: ASCII object keys
// sorted lexicographically, Go JSON string escapes, literal UTF-8, arrays in
// order, booleans/null, and canonical unsigned uint64 integers. Floating point,
// signed numbers, duplicate keys, invalid Unicode and unknown envelope fields
// are rejected. Payload schemas may further restrict this subset.
func CanonicalPayload(raw []byte) (json.RawMessage, error) {
	return canonicalJSON(raw, 64<<10, false)
}

func canonicalJSON(raw []byte, maxBytes int, requireCanonical bool) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxBytes || !utf8.Valid(raw) || !validUnicodeEscapes(raw) {
		return nil, ErrEncoding
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := 0
	value, err := jsonValue(decoder, 0, &nodes, maxBytes)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrEncoding
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, ErrEncoding
	}
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) > maxBytes {
		return nil, ErrEncoding
	}
	if requireCanonical && !bytes.Equal(encoded, raw) {
		return nil, ErrEncoding
	}
	return encoded, nil
}

func jsonValue(decoder *json.Decoder, depth int, nodes *int, maxNodes int) (any, error) {
	*nodes++
	maxDepth := 24
	if maxNodes > 128<<10 {
		maxDepth = 48
	} // Stored witnesses add wrappers around envelope JSON.
	if depth > maxDepth || *nodes > maxNodes {
		return nil, ErrLimit
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, ErrEncoding
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			result := make(map[string]any)
			for decoder.More() {
				token, err := decoder.Token()
				key, ok := token.(string)
				if err != nil || !ok || !validObjectKey(key) {
					return nil, ErrEncoding
				}
				if _, exists := result[key]; exists {
					return nil, ErrEncoding
				}
				item, err := jsonValue(decoder, depth+1, nodes, maxNodes)
				if err != nil {
					return nil, err
				}
				result[key] = item
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
				return nil, ErrEncoding
			}
			return result, nil
		case '[':
			result := make([]any, 0)
			for decoder.More() {
				item, err := jsonValue(decoder, depth+1, nodes, maxNodes)
				if err != nil {
					return nil, err
				}
				result = append(result, item)
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
				return nil, ErrEncoding
			}
			return result, nil
		default:
			return nil, ErrEncoding
		}
	case json.Number:
		text := value.String()
		if text == "" || len(text) > 20 || (len(text) > 1 && text[0] == '0') {
			return nil, ErrEncoding
		}
		for _, digit := range text {
			if digit < '0' || digit > '9' {
				return nil, ErrEncoding
			}
		}
		if _, err := strconv.ParseUint(text, 10, 64); err != nil {
			return nil, ErrEncoding
		}
		return value, nil
	case string, bool, nil:
		return value, nil
	default:
		return nil, ErrEncoding
	}
}

func validObjectKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for _, character := range key {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

// encoding/json replaces lone UTF-16 surrogates with U+FFFD. Reject them before
// decoding so distinct invalid inputs cannot normalize into the same record.
func validUnicodeEscapes(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '"' {
			inString = !inString
			continue
		}
		if !inString || raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		value, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		if value >= 0xd800 && value <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !inString
}

func strictDecode(raw []byte, output any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(output) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrSchema
	}
	return nil
}
