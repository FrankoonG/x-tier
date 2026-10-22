package identity

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestIdentityObjectNeverFormatsItsSigningKey(t *testing.T) {
	root := testIdentity(t)
	for _, value := range []any{root, *root, struct{ Root *Identity }{root}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%x"} {
			printed := fmt.Sprintf(format, value)
			if strings.Contains(printed, "privateKey") || strings.Contains(printed, hex.EncodeToString(*root.privateKey.key)) ||
				strings.Contains(printed, fmt.Sprint([]byte(*root.privateKey.key))) {
				t.Fatal("formatting an identity object disclosed its signing-key fields")
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("ordinary JSON accepted a private identity object; use Public instead")
		}
	}
	if _, err := json.Marshal(root.Public()); err != nil {
		t.Fatal("public identity export must remain available")
	}
}

// redactionVerbs covers the verbs fmt does not route through String: %d, %o
// and %b used to print NodeSeed and Identity bytes field by field.
var redactionVerbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%o", "%O", "%b", "%c", "%U", "%e", "%t"}

// bypassVerbs reach the value without Format: %p is handled before any
// method, and an unexported field is printed without consulting its methods,
// with verbs that do not fit a pointer printing what it points to. None may
// show the bytes; none can show the marker.
var bypassVerbs = []string{"%p", "%v", "%+v", "%#v", "%d", "%x", "%s", "%q", "%t", "%c", "%e", "%U"}

func TestSecretsRedactUnderEveryVerb(t *testing.T) {
	// 0x5a is "Z" in ASCII, 90 in decimal, 5a in hex, 132 in octal and
	// 1011010 in binary; none of those may appear in formatted output.
	seed, err := NewNodeSeed(bytes.Repeat([]byte{0x5a}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	root, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	privateHex := hex.EncodeToString(*root.privateKey.key)
	for name, value := range map[string]any{
		"NodeSeed": seed, "*NodeSeed": &seed, "Identity": *root, "*Identity": root,
		"nested": struct {
			Seed NodeSeed
			Root *Identity
		}{seed, root},
	} {
		for _, verb := range redactionVerbs {
			out := scrubPublic(fmt.Sprintf(verb, value), root)
			lower := strings.ToLower(out)
			if strings.Contains(out, "90") || strings.Contains(lower, "5a") || strings.Contains(out, "Z") ||
				strings.Contains(out, "132") || strings.Contains(out, "1011010") || strings.Contains(lower, privateHex[:16]) {
				t.Errorf("%s formatted with %s leaked secret bytes: %q", name, verb, out)
			}
			if !strings.Contains(out, "REDACTED") {
				t.Errorf("%s formatted with %s lacks the redaction marker: %q", name, verb, out)
			}
		}
	}
	type holder struct {
		seed NodeSeed
		root Identity
	}
	for name, value := range map[string]any{
		"NodeSeed": seed, "Identity": *root, "unexported": holder{seed, *root}, "*unexported": &holder{seed, *root},
	} {
		for _, verb := range bypassVerbs {
			out := scrubAddresses(scrubPublic(fmt.Sprintf(verb, value), root), seed.value, root.privateKey)
			lower := strings.ToLower(out)
			if strings.Contains(out, "90") || strings.Contains(lower, "5a") || strings.Contains(out, "Z") ||
				strings.Contains(out, "132") || strings.Contains(out, "1011010") || strings.Contains(lower, privateHex[:16]) {
				t.Errorf("%s formatted with %s bypassed redaction: %q", name, verb, out)
			}
		}
	}
}

var addressPattern = regexp.MustCompile(`0x[0-9a-f]+`)

// scrubAddresses removes the given pointers in the bases the bypass verbs
// print them without a 0x prefix (%d and a nested %x or %X), whose digits can
// spell a secret pattern by chance.
func scrubAddresses(out string, pointers ...any) string {
	for _, pointer := range pointers {
		address := uint64(reflect.ValueOf(pointer).Pointer())
		hex := strconv.FormatUint(address, 16)
		out = strings.NewReplacer(hex, "", strings.ToUpper(hex), "", strconv.FormatUint(address, 10), "").Replace(out)
	}
	return out
}

// scrubPublic removes what may legitimately appear, pointer addresses and the
// public identity, so the byte patterns above only match secret material.
func scrubPublic(out string, root *Identity) string {
	out = addressPattern.ReplaceAllString(out, "")
	public := root.Public()
	return strings.NewReplacer(public.NodeID.String(), "", public.PublicKey, "").Replace(out)
}
