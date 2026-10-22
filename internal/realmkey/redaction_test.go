package realmkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// fill is the byte every secret is filled with; its decimal (90), hex (5a)
// and ASCII ("Z") forms must not appear in any formatted output.
const fill = 0x5a

func filled() [KeySize]byte {
	var value [KeySize]byte
	for index := range value {
		value[index] = fill
	}
	return value
}

func secretValues() map[string]any {
	value := filled()
	key := Key{value: value, initialized: true}
	return map[string]any{
		"Key":               key,
		"Root":              Root{value: value, valid: true},
		"DirectoryKey":      DirectoryKey{value: value, valid: true},
		"Grant":             Grant{value: value, valid: true},
		"InboundCredential": InboundCredential{value: value, valid: true},
		"RecipientKey":      RecipientKey{value: value, valid: true},
		"JoinToken":         JoinToken{RealmName: "n", Key: key},
		"TokenText":         TokenText{text: bytes.Repeat([]byte{fill}, 8)},
		"KeyRing":           &KeyRing{},
		"EpochKey":          EpochKey{Key: key},
	}
}

func TestSecretTypesRedactUnderEveryVerb(t *testing.T) {
	for name, secret := range secretValues() {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%o", "%b"} {
			out := fmt.Sprintf(verb, secret)
			if strings.Contains(out, "90") || strings.Contains(strings.ToLower(out), "5a") || strings.Contains(out, "Z") {
				t.Errorf("%s formatted with %s leaked secret bytes: %q", name, verb, out)
			}
			if !strings.Contains(out, "REDACTED") {
				t.Errorf("%s formatted with %s lacks the redaction marker: %q", name, verb, out)
			}
		}
	}
}

func TestSecretTypesRefuseMarshaling(t *testing.T) {
	for name, secret := range secretValues() {
		if out, err := json.Marshal(secret); err == nil {
			t.Errorf("json.Marshal(%s) succeeded: %q", name, out)
		}
		if out, err := json.Marshal(map[string]any{"nested": secret}); err == nil {
			t.Errorf("json.Marshal of nested %s succeeded: %q", name, out)
		}
	}
}

func TestSecretTypesRefuseUnmarshaling(t *testing.T) {
	targets := map[string]any{
		"Key": &Key{}, "Root": &Root{}, "DirectoryKey": &DirectoryKey{}, "Grant": &Grant{},
		"InboundCredential": &InboundCredential{}, "RecipientKey": &RecipientKey{},
		"JoinToken": &JoinToken{}, "TokenText": &TokenText{}, "KeyRing": &KeyRing{},
	}
	for name, target := range targets {
		if err := json.Unmarshal([]byte(`"x"`), target); !errors.Is(err, ErrSecretExport) {
			t.Errorf("json.Unmarshal into %s: got %v, want ErrSecretExport", name, err)
		}
	}
}
