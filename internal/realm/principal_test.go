package realm

import (
	"errors"
	"strings"
	"testing"
)

func TestRealmIDCanonicalForm(t *testing.T) {
	id, err := NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != RealmIDTextLength || !strings.HasPrefix(string(id), RealmIDPrefix) || !id.Valid() {
		t.Fatalf("NewRealmID = %q", id)
	}
	if parsed, err := ParseRealmID(string(id)); err != nil || parsed != id {
		t.Fatalf("ParseRealmID(%q) = %q, %v", id, parsed, err)
	}
	raw, err := id.Raw()
	if err != nil || realmIDFromRaw(raw) != id {
		t.Fatalf("Raw round trip: %v", err)
	}
	if len(id.Body()) != 26 {
		t.Fatalf("Body = %q", id.Body())
	}
	other, _ := NewRealmID()
	if other == id {
		t.Fatal("two fresh realm IDs are equal")
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	last := strings.IndexByte(alphabet, id[len(id)-1])
	for _, bad := range []string{
		"", "realm-", string(id) + "a", strings.ToUpper(string(id)),
		"Realm-" + id.Body(), "realm_" + id.Body(),
		string(id[:len(id)-1]) + "1", // not base32
		// A final character with the two unused bits set decodes to the
		// same bytes but is not canonical.
		string(id[:len(id)-1]) + string(alphabet[last^1]),
	} {
		if _, err := ParseRealmID(bad); !errors.Is(err, ErrInvalidRealmID) {
			t.Errorf("ParseRealmID(%q) accepted", bad)
		}
	}
}

func TestPrincipalValidate(t *testing.T) {
	r, z := testRealmID('R'), testRealmID('Z')
	realmAccount := Principal{Class: ClassRealm, Tree: TreeOf(r), Realm: r, Epoch: 3, Tier: TierFullControl}
	grantAccount := Principal{Class: ClassGrant, Tree: TreeOf(r), Realm: r, Grantee: z, Epoch: 3, GranteeEpoch: 9, Tier: TierDirectForward}
	staleRealm := Principal{Class: ClassStale, Tree: TreeOf(r), Realm: r, Epoch: 2}
	staleGrant := Principal{Class: ClassStale, Tree: TreeOf(r), Realm: r, Grantee: z, Epoch: 2, GranteeEpoch: 8}
	for name, p := range map[string]Principal{
		"realm": realmAccount, "grant": grantAccount, "stale realm": staleRealm,
		"stale grant": staleGrant, "user": {Class: ClassUser},
	} {
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	mutate := func(p Principal, change func(*Principal)) Principal { change(&p); return p }
	for name, p := range map[string]Principal{
		"zero":                 {},
		"unknown class":        mutate(realmAccount, func(p *Principal) { p.Class = "member" }),
		"realm wrong tree":     mutate(realmAccount, func(p *Principal) { p.Tree = TreeOf(z) }),
		"realm empty tree":     mutate(realmAccount, func(p *Principal) { p.Tree = "" }),
		"realm zero epoch":     mutate(realmAccount, func(p *Principal) { p.Epoch = 0 }),
		"realm bad id":         mutate(realmAccount, func(p *Principal) { p.Realm, p.Tree = "realm-x", "realm-x" }),
		"realm with grantee":   mutate(realmAccount, func(p *Principal) { p.Grantee, p.GranteeEpoch = z, 1 }),
		"realm wrong tier":     mutate(realmAccount, func(p *Principal) { p.Tier = TierDirectForward }),
		"grant no grantee":     mutate(grantAccount, func(p *Principal) { p.Grantee, p.GranteeEpoch = "", 0 }),
		"grant self grantee":   mutate(grantAccount, func(p *Principal) { p.Grantee = r }),
		"grant zero epoch":     mutate(grantAccount, func(p *Principal) { p.GranteeEpoch = 0 }),
		"grant half grantee":   mutate(grantAccount, func(p *Principal) { p.Grantee = "" }),
		"grant wrong tier":     mutate(grantAccount, func(p *Principal) { p.Tier = TierFullControl }),
		"stale with tier":      mutate(staleRealm, func(p *Principal) { p.Tier = TierFullControl }),
		"stale half grantee":   mutate(staleGrant, func(p *Principal) { p.GranteeEpoch = 0 }),
		"user with realm":      {Class: ClassUser, Realm: r},
		"user with tier":       {Class: ClassUser, Tier: TierFullControl},
		"user with tree":       {Class: ClassUser, Tree: TreeOf(r)},
		"user with grantee":    {Class: ClassUser, Grantee: z},
		"stale bad grantee id": mutate(staleGrant, func(p *Principal) { p.Grantee = "realm-z" }),
	} {
		if err := p.Validate(); !errors.Is(err, ErrInvalidPrincipal) {
			t.Errorf("%s: Validate = %v", name, err)
		}
		if _, _, ok := p.CatchupScope(); ok {
			t.Errorf("%s: CatchupScope answered for an invalid principal", name)
		}
	}
}

func TestPrincipalCatchupScope(t *testing.T) {
	r, z := testRealmID('R'), testRealmID('Z')
	for name, test := range map[string]struct {
		p     Principal
		chain RealmID
		from  Epoch
		ok    bool
	}{
		"realm":       {Principal{Class: ClassRealm, Tree: TreeOf(r), Realm: r, Epoch: 4, Tier: TierFullControl}, r, 4, true},
		"stale realm": {Principal{Class: ClassStale, Tree: TreeOf(r), Realm: r, Epoch: 3}, r, 3, true},
		// A grant, current or former, reaches only the grantee's chain.
		"grant":       {Principal{Class: ClassGrant, Tree: TreeOf(r), Realm: r, Grantee: z, Epoch: 4, GranteeEpoch: 6, Tier: TierDirectForward}, z, 6, true},
		"stale grant": {Principal{Class: ClassStale, Tree: TreeOf(r), Realm: r, Grantee: z, Epoch: 3, GranteeEpoch: 5}, z, 5, true},
		"user":        {Principal{Class: ClassUser}, "", 0, false},
	} {
		chain, from, ok := test.p.CatchupScope()
		if chain != test.chain || from != test.from || ok != test.ok {
			t.Errorf("%s: CatchupScope = %s, %d, %v", name, chain, from, ok)
		}
	}
}

func TestPrincipalHandle(t *testing.T) {
	r, z := testRealmID('R'), testRealmID('Z')
	realmAccount := Principal{Class: ClassRealm, Tree: TreeOf(r), Realm: r, Epoch: 12, Tier: TierFullControl}
	handle, err := realmAccount.Handle()
	if err != nil || handle != "r:"+r.Body()+":m:12" {
		t.Fatalf("realm handle = %q, %v", handle, err)
	}
	grant := Principal{Class: ClassGrant, Tree: TreeOf(r), Realm: r, Grantee: z, Epoch: 12, GranteeEpoch: 3, Tier: TierDirectForward}
	handle, err = grant.Handle()
	if err != nil || handle != "r:"+r.Body()+":f:12:"+z.Body()+":3" {
		t.Fatalf("grant handle = %q, %v", handle, err)
	}
	// Superseding an account keeps its handle.
	stale := grant
	stale.Class, stale.Tier = ClassStale, ""
	if again, err := stale.Handle(); err != nil || again != handle {
		t.Fatalf("stale grant handle = %q, %v", again, err)
	}
	if strings.Contains(handle, "realm-") {
		t.Fatal("handle carries the realm- prefix")
	}
	if _, err := (Principal{Class: ClassUser}).Handle(); err == nil {
		t.Fatal("user principal produced a realm handle")
	}
	if _, err := (Principal{}).Handle(); err == nil {
		t.Fatal("zero principal produced a handle")
	}
}
