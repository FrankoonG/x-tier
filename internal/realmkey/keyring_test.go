package realmkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
)

var ringEpoch = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

func mustInstall(t *testing.T, ring *KeyRing, id realm.RealmID, epoch realm.Epoch, at time.Time) Key {
	t.Helper()
	key := mustGenerate(t)
	if err := ring.Install(id, epoch, key, at); err != nil {
		t.Fatalf("install %s@%d: %v", id, epoch, err)
	}
	return key
}

func mustGrant(t *testing.T, ancestor realm.RealmID, ancestorEpoch realm.Epoch, grantee realm.RealmID, granteeEpoch realm.Epoch) Grant {
	t.Helper()
	grant, err := mustRoot(t, mustGenerate(t), ancestor, ancestorEpoch).ForwardGrant(grantee, granteeEpoch)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func epochsOf(held []EpochKey) []realm.Epoch {
	out := make([]realm.Epoch, 0, len(held))
	for _, key := range held {
		out = append(out, key.Epoch)
	}
	return out
}

func TestKeyRingInstallKeepsHistoryNewestFirst(t *testing.T) {
	ring := NewKeyRing()
	id := testRealmID(1)
	if _, ok := ring.Current(id); ok {
		t.Fatal("empty ring has a current key")
	}
	first := mustInstall(t, ring, id, 1, ringEpoch)
	second := mustInstall(t, ring, id, 2, ringEpoch.Add(time.Hour))
	fifth := mustInstall(t, ring, id, 5, ringEpoch.Add(2*time.Hour)) // joining or catching up may skip

	current, ok := ring.Current(id)
	if !ok || current.Epoch != 5 || !current.Key.Equal(fifth) || !current.SupersededAt.IsZero() {
		t.Fatalf("current %d", current.Epoch)
	}
	if got := fmt.Sprint(epochsOf(ring.Epochs(id))); got != "[5 2 1]" {
		t.Fatalf("epochs %s", got)
	}
	old, ok := ring.At(id, 1)
	if !ok || !old.Key.Equal(first) || !old.SupersededAt.Equal(ringEpoch.Add(time.Hour)) {
		t.Fatalf("epoch 1 superseded at %v", old.SupersededAt)
	}
	middle, _ := ring.At(id, 2)
	if !middle.Key.Equal(second) || !middle.SupersededAt.Equal(ringEpoch.Add(2*time.Hour)) {
		t.Fatal("epoch 2 history wrong")
	}
	if _, ok := ring.At(id, 3); ok {
		t.Fatal("a skipped epoch has a key")
	}
	// Epochs returns a copy.
	held := ring.Epochs(id)
	held[0].Epoch = 99
	if current, _ := ring.Current(id); current.Epoch != 5 {
		t.Fatal("Epochs exposed the ring's storage")
	}

	for name, attempt := range map[string]func() error{
		"same epoch":    func() error { return ring.Install(id, 5, mustGenerate(t), ringEpoch) },
		"older epoch":   func() error { return ring.Install(id, 4, mustGenerate(t), ringEpoch) },
		"replayed key":  func() error { return ring.Install(id, 6, first, ringEpoch) },
		"current key":   func() error { return ring.Install(id, 6, fifth, ringEpoch) },
		"zero key":      func() error { return ring.Install(id, 6, Key{}, ringEpoch) },
		"epoch 0":       func() error { return ring.Install(testRealmID(2), 0, mustGenerate(t), ringEpoch) },
		"bad realm":     func() error { return ring.Install("realm-x", 1, mustGenerate(t), ringEpoch) },
		"no timestamp":  func() error { return ring.Install(testRealmID(2), 1, mustGenerate(t), time.Time{}) },
		"replace other": func() error { return ring.ReplaceCurrent(id, 4, mustGenerate(t)) },
		"replace none":  func() error { return ring.ReplaceCurrent(testRealmID(3), 1, mustGenerate(t)) },
		"replace old":   func() error { return ring.ReplaceCurrent(id, 5, second) },
	} {
		if err := attempt(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if current, _ := ring.Current(id); current.Epoch != 5 || !current.Key.Equal(fifth) {
		t.Fatal("a refused operation changed the ring")
	}
	if got := fmt.Sprint(ring.Realms()); got != fmt.Sprint([]realm.RealmID{id}) {
		t.Fatalf("realms %s", got)
	}
}

func TestKeyRingReplaceCurrentDropsGrantsOfTheLosingKey(t *testing.T) {
	ring := NewKeyRing()
	z, ancestor, child := testRealmID(1), testRealmID(2), testRealmID(3)
	mustInstall(t, ring, z, 4, ringEpoch)
	toZ := mustGrant(t, ancestor, 2, z, 4)            // unwrapped with the losing root of z@4
	fromZ := mustGrant(t, z, 4, child, 1)             // derived from the losing key
	olderToZ := mustGrant(t, testRealmID(5), 1, z, 3) // unrelated epoch, kept
	for _, grant := range []Grant{toZ, fromZ, olderToZ} {
		if err := ring.InstallGrant(grant); err != nil {
			t.Fatal(err)
		}
	}
	winner := mustGenerate(t)
	if err := ring.ReplaceCurrent(z, 4, winner); err != nil {
		t.Fatal(err)
	}
	current, _ := ring.Current(z)
	if current.Epoch != 4 || !current.Key.Equal(winner) {
		t.Fatal("ReplaceCurrent did not install the winning key")
	}
	if _, ok := ring.Grant(ancestor, z); ok {
		t.Error("grant to z@4 survived the key replacement")
	}
	if _, ok := ring.Grant(z, child); ok {
		t.Error("grant from z@4 survived the key replacement")
	}
	if _, ok := ring.Grant(testRealmID(5), z); !ok {
		t.Error("grant at another epoch was dropped")
	}
	if err := ring.ReplaceCurrent(z, 4, winner); err != nil {
		t.Fatalf("replacing with the same key is not a no-op: %v", err)
	}
}

func TestKeyRingGrantOrdering(t *testing.T) {
	ring := NewKeyRing()
	a, z := testRealmID(1), testRealmID(2)
	g11 := mustGrant(t, a, 1, z, 1)
	if err := ring.InstallGrant(g11); err != nil {
		t.Fatal(err)
	}
	if err := ring.InstallGrant(g11); err != nil {
		t.Fatalf("reinstalling the same grant: %v", err)
	}
	g12 := mustGrant(t, a, 1, z, 2)
	g21 := mustGrant(t, a, 2, z, 1)
	if err := ring.InstallGrant(g12); err != nil {
		t.Fatal(err)
	}
	for name, grant := range map[string]Grant{
		"older grantee epoch":  g11,
		"mixed epochs":         g21,
		"same epochs, differs": mustGrant(t, a, 1, z, 2),
	} {
		if err := ring.InstallGrant(grant); !errors.Is(err, ErrStaleGrant) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if held, _ := ring.Grant(a, z); !held.Equal(g12) {
		t.Fatal("held grant changed")
	}
	g22 := mustGrant(t, a, 2, z, 2)
	if err := ring.InstallGrant(g22); err != nil {
		t.Fatal(err)
	}
	if held, _ := ring.Grant(a, z); !held.Equal(g22) {
		t.Fatal("newer grant not installed")
	}
	for name, grant := range map[string]Grant{"zero": {}} {
		if err := ring.InstallGrant(grant); err == nil {
			t.Errorf("%s grant installed", name)
		}
	}
}

func TestKeyRingForget(t *testing.T) {
	ring := NewKeyRing()
	a, z, other := testRealmID(1), testRealmID(2), testRealmID(3)
	mustInstall(t, ring, z, 1, ringEpoch)
	mustInstall(t, ring, other, 1, ringEpoch)
	for _, grant := range []Grant{mustGrant(t, a, 1, z, 1), mustGrant(t, z, 1, other, 1), mustGrant(t, a, 1, other, 1)} {
		if err := ring.InstallGrant(grant); err != nil {
			t.Fatal(err)
		}
	}
	ring.Forget(z)
	if _, ok := ring.Current(z); ok || len(ring.Epochs(z)) != 0 {
		t.Fatal("Forget kept a key")
	}
	if _, ok := ring.Grant(a, z); ok {
		t.Fatal("Forget kept a grant to the realm")
	}
	if _, ok := ring.Grant(z, other); ok {
		t.Fatal("Forget kept a grant from the realm")
	}
	if _, ok := ring.Grant(a, other); !ok {
		t.Fatal("Forget dropped an unrelated grant")
	}
	if _, ok := ring.Current(other); !ok {
		t.Fatal("Forget dropped another realm")
	}
}

func TestKeyRingPruneKeepsWindowAndCount(t *testing.T) {
	ring := NewKeyRing()
	id := testRealmID(1)
	// Epoch e is superseded at day e; 20 epochs, so 1..19 are superseded.
	for epoch := realm.Epoch(1); epoch <= 20; epoch++ {
		mustInstall(t, ring, id, epoch, ringEpoch.Add(time.Duration(epoch-1)*24*time.Hour))
	}
	ring.Prune(ringEpoch.Add(20 * 24 * time.Hour))
	// Count rule: at most 16 superseded epochs (19..4) survive.
	if got := epochsOf(ring.Epochs(id)); len(got) != 1+CatchupEpochs || got[0] != 20 || got[len(got)-1] != 4 {
		t.Fatalf("after count prune: %v", got)
	}
	// Window rule: 30 days after epoch 10 was superseded (day 10), it goes.
	ring.Prune(ringEpoch.Add((10 + 30) * 24 * time.Hour).Add(time.Second))
	if got := epochsOf(ring.Epochs(id)); got[len(got)-1] != 11 {
		t.Fatalf("after window prune: %v", got)
	}
	// Far in the future only the current key remains.
	ring.Prune(ringEpoch.Add(10 * 365 * 24 * time.Hour))
	if got := epochsOf(ring.Epochs(id)); len(got) != 1 || got[0] != 20 {
		t.Fatalf("current key pruned: %v", got)
	}
}

func filledRing(t *testing.T) *KeyRing {
	t.Helper()
	ring := NewKeyRing()
	for n := byte(1); n <= 3; n++ {
		for epoch := realm.Epoch(1); epoch <= realm.Epoch(n); epoch++ {
			mustInstall(t, ring, testRealmID(n), epoch, ringEpoch.Add(time.Duration(epoch)*time.Minute))
		}
	}
	for _, grant := range []Grant{mustGrant(t, testRealmID(4), 2, testRealmID(1), 1), mustGrant(t, testRealmID(5), 1, testRealmID(2), 2)} {
		if err := ring.InstallGrant(grant); err != nil {
			t.Fatal(err)
		}
	}
	return ring
}

func TestKeyRingExportImportRoundTrip(t *testing.T) {
	ring := filledRing(t)
	exported, err := ring.ExportSecret()
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ImportKeyRing(exported)
	if err != nil {
		t.Fatal(err)
	}
	again, err := imported.ExportSecret()
	if err != nil || !bytes.Equal(again, exported) {
		t.Fatalf("export is not stable across import: %v", err)
	}
	for _, id := range ring.Realms() {
		want, got := ring.Epochs(id), imported.Epochs(id)
		if len(want) != len(got) {
			t.Fatalf("%s: %d epochs, want %d", id, len(got), len(want))
		}
		for index := range want {
			if want[index].Epoch != got[index].Epoch || !want[index].Key.Equal(got[index].Key) ||
				!want[index].SupersededAt.Equal(got[index].SupersededAt) || got[index].Realm != id {
				t.Fatalf("%s epoch %d differs after import", id, want[index].Epoch)
			}
		}
	}
	grant, ok := imported.Grant(testRealmID(4), testRealmID(1))
	if want, _ := ring.Grant(testRealmID(4), testRealmID(1)); !ok || !grant.Equal(want) {
		t.Fatal("grant differs after import")
	}
	empty, err := NewKeyRing().ExportSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportKeyRing(empty); err != nil {
		t.Fatalf("empty ring does not import: %v", err)
	}
}

func TestKeyRingReplaceAllSwapsContentInPlace(t *testing.T) {
	held := NewKeyRing()
	mustInstall(t, held, testRealmID(9), 1, ringEpoch)
	source := filledRing(t)
	want, err := source.ExportSecret()
	if err != nil {
		t.Fatal(err)
	}
	held.ReplaceAll(source)
	got, err := held.ExportSecret()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ring after ReplaceAll differs from its source: %v", err)
	}
	if _, ok := held.Current(testRealmID(9)); ok {
		t.Fatal("ReplaceAll kept a realm the source does not hold")
	}
	if len(source.Realms()) != 0 {
		t.Fatal("source still shares its maps with the ring")
	}
	held.ReplaceAll(held)
	held.ReplaceAll(nil)
	if len(held.Realms()) != 0 {
		t.Fatal("ReplaceAll(nil) left keys behind")
	}
	mustInstall(t, held, testRealmID(9), 1, ringEpoch)
}

func TestImportKeyRingRejectsMalformedDocuments(t *testing.T) {
	exported, err := filledRing(t).ExportSecret()
	if err != nil {
		t.Fatal(err)
	}
	var doc keyringWire
	if err := json.Unmarshal(exported, &doc); err != nil {
		t.Fatal(err)
	}
	edit := func(change func(*keyringWire)) []byte {
		var copyDoc keyringWire
		if err := json.Unmarshal(exported, &copyDoc); err != nil {
			t.Fatal(err)
		}
		change(&copyDoc)
		out, err := json.Marshal(copyDoc)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	at := ringEpoch
	for name, data := range map[string][]byte{
		"empty":            nil,
		"not json":         []byte("nope"),
		"trailing":         append(bytes.Clone(exported), []byte(" {}")...),
		"unknown field":    bytes.Replace(exported, []byte(`"version":1`), []byte(`"version":1,"x":1`), 1),
		"version":          edit(func(d *keyringWire) { d.Version = 2 }),
		"bad realm":        edit(func(d *keyringWire) { d.Realms[0].Realm = "realm-x" }),
		"duplicate realm":  edit(func(d *keyringWire) { d.Realms = append(d.Realms, d.Realms[0]) }),
		"no epochs":        edit(func(d *keyringWire) { d.Realms[0].Epochs = nil }),
		"short key":        edit(func(d *keyringWire) { d.Realms[0].Epochs[0].Key = "AAAA" }),
		"zero key":         edit(func(d *keyringWire) { d.Realms[0].Epochs[0].Key = strings.Repeat("A", 43) }),
		"padded key":       edit(func(d *keyringWire) { d.Realms[0].Epochs[0].Key += "=" }),
		"epoch 0":          edit(func(d *keyringWire) { d.Realms[0].Epochs[0].Epoch = 0 }),
		"current dated":    edit(func(d *keyringWire) { d.Realms[0].Epochs[0].SupersededAt = &at }),
		"old undated":      edit(func(d *keyringWire) { d.Realms[2].Epochs[1].SupersededAt = nil }),
		"zero date":        edit(func(d *keyringWire) { d.Realms[2].Epochs[1].SupersededAt = &time.Time{} }),
		"epochs ascending": edit(func(d *keyringWire) { e := d.Realms[2].Epochs; e[0].Epoch, e[1].Epoch = e[1].Epoch, e[0].Epoch }),
		"repeated key":     edit(func(d *keyringWire) { d.Realms[2].Epochs[1].Key = d.Realms[2].Epochs[0].Key }),
		"grant self":       edit(func(d *keyringWire) { d.Grants[0].Grantee = d.Grants[0].Ancestor }),
		"grant epoch 0":    edit(func(d *keyringWire) { d.Grants[0].GranteeEpoch = 0 }),
		"grant bad key":    edit(func(d *keyringWire) { d.Grants[0].Grant = "x" }),
		"duplicate grant":  edit(func(d *keyringWire) { d.Grants = append(d.Grants, d.Grants[0]) }),
		"oversize":         append(bytes.Clone(exported), bytes.Repeat([]byte(" "), MaxKeyRingSize)...),
	} {
		ring, err := ImportKeyRing(data)
		if !errors.Is(err, ErrInvalidKeyRing) && !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: %v", name, err)
		}
		if ring != nil {
			t.Errorf("%s: returned a ring", name)
		}
		if err != nil && strings.Contains(err.Error(), doc.Realms[0].Epochs[0].Key[:12]) {
			t.Errorf("%s: error echoes key material", name)
		}
	}
}

func TestKeyRingIsSafeForConcurrentUse(t *testing.T) {
	ring := NewKeyRing()
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := testRealmID(byte(worker))
			for epoch := realm.Epoch(1); epoch <= 20; epoch++ {
				key, err := GenerateKey()
				if err != nil {
					t.Error(err)
					return
				}
				if err := ring.Install(id, epoch, key, ringEpoch.Add(time.Duration(epoch)*time.Hour)); err != nil {
					t.Error(err)
					return
				}
				ring.Current(id)
				ring.Epochs(id)
				ring.Realms()
				ring.Prune(ringEpoch)
				if _, err := ring.ExportSecret(); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if len(ring.Realms()) != 8 {
		t.Fatalf("realms %d", len(ring.Realms()))
	}
}
