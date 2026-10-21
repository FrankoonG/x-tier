package nodekeys

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

// This intentionally accepts only the exact bounded v1 encoding emitted by
// our fixed structs. It is not a general JSON canonicalizer or RFC 8785.
func strictCanonicalDecode(raw []byte, target any, limit int) error {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) {
		return ErrEncoding
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := 0
	if err := scanValue(decoder, 0, &nodes); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrEncoding
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrSchema
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(canonical, raw) {
		return ErrEncoding
	}
	return nil
}

func scanValue(decoder *json.Decoder, depth int, nodes *int) error {
	*nodes++
	if depth > 8 || *nodes > 256 {
		return ErrEncoding
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrEncoding
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		if token == nil {
			return ErrEncoding
		}
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			token, err := decoder.Token()
			key, ok := token.(string)
			if err != nil || !ok || seen[key] {
				return ErrEncoding
			}
			seen[key] = true
			if err := scanValue(decoder, depth+1, nodes); err != nil {
				return err
			}
		}
		if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
			return ErrEncoding
		}
	case '[':
		for decoder.More() {
			if err := scanValue(decoder, depth+1, nodes); err != nil {
				return err
			}
		}
		if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
			return ErrEncoding
		}
	default:
		return ErrEncoding
	}
	return nil
}
