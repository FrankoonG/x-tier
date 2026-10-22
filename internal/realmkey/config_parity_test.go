package realmkey_test

import (
	"crypto/sha256"
	"encoding/base32"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// realmkey repeats configstore's inbound ID syntax so key material does not
// import the config package; derivation must accept exactly the IDs the
// configuration accepts.
func TestInboundIDRuleMatchesConfigstore(t *testing.T) {
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, realm.RealmIDSize)
	id := realm.RealmID(realm.RealmIDPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)))
	root, err := realmkey.DeriveRoot(key, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("node"))
	node := identity.NodeID(identity.NodeIDPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])))
	candidates := []string{
		"", "a", "A", "0", "node-in", "node_in", "node.in", "a-", "-a", "_a", ".a", "a b", "a/b", "a:b", "é",
		strings.Repeat("a", 64), strings.Repeat("a", 65), "a\x00", "a\n", "UPPER", "in-1.2_3",
	}
	for _, inbound := range candidates {
		_, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: node, InboundID: inbound, Protocol: realmkey.ProtocolVLESS})
		if accepted, want := err == nil, configstore.ValidInboundID(inbound); accepted != want {
			t.Errorf("inbound ID %q: derivation accepts=%v, configstore accepts=%v", inbound, accepted, want)
		}
	}
}
