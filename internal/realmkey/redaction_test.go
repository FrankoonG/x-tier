package realmkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// fill is the byte every secret is filled with; its decimal (90), hex (5a)
// and ASCII ("Z") forms must not appear in any formatted output.
const fill = 0x5a

func filled() *secret {
	value := newSecret()
	for index := range value.b {
		value.b[index] = fill
	}
	return value
}

func secretValues() map[string]any {
	value := filled()
	key := Key{value: value}
	text := bytes.Repeat([]byte{fill}, 8)
	ring := &KeyRing{
		realms: map[realm.RealmID][]EpochKey{"r": {{Key: key}}},
		grants: map[grantKey]Grant{{}: {value: value}},
	}
	return map[string]any{
		"Key":               key,
		"Root":              Root{value: value},
		"DirectoryKey":      DirectoryKey{value: value},
		"Grant":             Grant{value: value},
		"InboundCredential": InboundCredential{value: value},
		"RecipientKey":      RecipientKey{ikm: value},
		"JoinToken":         JoinToken{RealmName: "n", Key: key},
		"TokenText":         TokenText{text: &secretText{b: &text}},
		"KeyRing":           ring,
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

// TestSecretTypesSurviveFormatBypass covers the paths where fmt never calls
// Format: %p, and values reached through unexported fields. The secret bytes
// sit behind pointers, which fmt prints as addresses on those paths.
func TestSecretTypesSurviveFormatBypass(t *testing.T) {
	type holder struct{ secret any }
	type typed struct {
		key   Key
		root  Root
		grant Grant
		cred  InboundCredential
		recip RecipientKey
		text  TokenText
		token JoinToken
		ring  KeyRing
	}
	values := secretValues()
	ring := values["KeyRing"].(*KeyRing)
	bypass := map[string]any{
		"typed": typed{
			key: values["Key"].(Key), root: values["Root"].(Root), grant: values["Grant"].(Grant),
			cred: values["InboundCredential"].(InboundCredential), recip: values["RecipientKey"].(RecipientKey),
			text: values["TokenText"].(TokenText), token: values["JoinToken"].(JoinToken),
			ring: KeyRing{realms: ring.realms, grants: ring.grants},
		},
	}
	for name, secret := range values {
		bypass["holder "+name] = holder{secret}
		bypass["value "+name] = secret
	}
	// Addresses are printed on these paths, so look for runs of the fill
	// byte in each notation rather than single occurrences.
	runs := []string{"90 90 90 90", "5a5a5a5a", "ZZZZ", "132 132 132", "1011010 1011010"}
	for name, value := range bypass {
		for _, verb := range []string{"%p", "%v", "%+v", "%#v", "%d", "%x", "%X", "%s", "%q", "%t", "%c", "%o", "%b", "%U", "%e"} {
			out := fmt.Sprintf(verb, value)
			for _, run := range runs {
				if strings.Contains(strings.ToLower(out), strings.ToLower(run)) {
					t.Errorf("%s formatted with %s leaked secret bytes: %q", name, verb, out)
				}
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
