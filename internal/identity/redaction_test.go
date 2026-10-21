package identity

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestIdentityObjectNeverFormatsItsSigningKey(t *testing.T) {
	root := testIdentity(t)
	for _, value := range []any{root, *root, struct{ Root *Identity }{root}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%x"} {
			printed := fmt.Sprintf(format, value)
			if strings.Contains(printed, "privateKey") || strings.Contains(printed, hex.EncodeToString(root.privateKey)) ||
				strings.Contains(printed, fmt.Sprint([]byte(root.privateKey))) {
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
