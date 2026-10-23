package forwarding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// A lease belongs to a current realm or grant principal of the realm its
// spec names, at the spec's epoch (13 §5.7).
func TestSpecBindsAPrincipalAndRefusesOthers(t *testing.T) {
	if err := ValidateSpec(testSpec(t, TCP)); err != nil {
		t.Fatalf("realm principal refused: %v", err)
	}
	grant := testSpec(t, TCP)
	grant.Principal = realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(testRealm), Realm: testRealm, Epoch: 3,
		Grantee: "realm-bbbbbbbbbbbbbbbbbbbbbbbbba", GranteeEpoch: 1, Tier: realm.TierDirectForward}
	if err := ValidateSpec(grant); err != nil {
		t.Fatalf("grant principal refused: %v", err)
	}
	for name, mutate := range map[string]func(*Spec){
		"stale":           func(s *Spec) { s.Principal.Class, s.Principal.Tier = realm.ClassStale, "" },
		"user":            func(s *Spec) { s.Principal = realm.Principal{Class: realm.ClassUser} },
		"zero":            func(s *Spec) { s.Principal = realm.Principal{} },
		"other realm":     func(s *Spec) { s.RealmID = "realm-ccccccccccccccccccccccccca" },
		"other epoch":     func(s *Spec) { s.Epoch = 4 },
		"no realm":        func(s *Spec) { s.RealmID = "" },
		"bad node":        func(s *Spec) { s.TargetNode = "node-one" },
		"locator differs": func(s *Spec) { s.TargetLocatorID = "127.0.0.1:1" },
		"locator port":    func(s *Spec) { s.TargetLocatorID = "t.example:34103" },
		"locator junk":    func(s *Spec) { s.TargetLocatorID = "t example:34102" },
		"short idle":      func(s *Spec) { s.Limits.IdleTimeout = MinIdleTimeout - time.Second },
	} {
		spec := testSpec(t, TCP)
		mutate(&spec)
		if ValidateSpec(spec) == nil {
			t.Errorf("%s: spec accepted", name)
		}
	}
}

// UDP mappings always run in userspace (13 §5.1): no kernel reservation, no
// kernel preference, and the default order has no kernel step.
func TestUDPNeverUsesTheKernelBackend(t *testing.T) {
	spec := testSpec(t, UDP)
	spec.Preference = []Backend{KernelNFT, UserspacePacket}
	if ValidateSpec(spec) == nil {
		t.Fatal("a UDP spec preferring the kernel backend was accepted")
	}
	spec = testSpec(t, UDP)
	spec.Kernel = &KernelSpec{IngressInterface: "eth0", EgressInterface: "eth1", ConntrackZone: 9, FlowMark: 9, EgressPorts: PortRange{First: 40000, Last: 40003}}
	if ValidateSpec(spec) == nil {
		t.Fatal("a UDP spec with a kernel reservation was accepted")
	}
	if got := normalizedPreference(testSpec(t, UDP)); !reflect.DeepEqual(got, []Backend{UserspacePacket}) {
		t.Fatalf("UDP preference = %v", got)
	}
}

// legacyJournal is a version 1 journal as the frozen decoder sees it, with
// the fields of the old Spec it no longer reads.
func legacyJournal(t *testing.T, tables ...string) []byte {
	t.Helper()
	var records []any
	for i, table := range tables {
		records = append(records, map[string]any{
			"view": map[string]any{"handle": map[string]any{"id": "lease-" + table[10:14]}, "spec": map[string]any{"book_id": strings.Repeat("a", 64)}},
			"kernel": map[string]any{"family": "ip", "table": table, "ownership": "xtier-forward-" + table[10:],
				"spec": map[string]any{"protocol": "tcp", "ordered_hops": []string{"x"}, "kernel": map[string]any{"conntrack_zone": 31000 + i, "flow_mark": 17 + i}}},
		})
	}
	records = append(records, map[string]any{"view": map[string]any{"backend": "userspace_stream"}})
	raw, err := json.Marshal(map[string]any{"version": 1, "records": records})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type legacyRemover struct {
	removed []LegacyKernelTable
	fail    string
}

func (r *legacyRemover) RemoveLegacyTable(_ context.Context, table LegacyKernelTable) error {
	if table.Table == r.fail {
		return ErrUncertain
	}
	r.removed = append(r.removed, table)
	return nil
}

func TestLegacyJournalSweepRemovesOnlyOwnedTables(t *testing.T) {
	first, second := "xtier_fwd_"+strings.Repeat("ab", 16), "xtier_fwd_"+strings.Repeat("cd", 16)
	raw := legacyJournal(t, first, second)
	remover := &legacyRemover{}
	tables, err := SweepLegacyKernel(context.Background(), raw, remover)
	if err != nil || len(tables) != 2 || len(remover.removed) != 2 {
		t.Fatalf("sweep = %v, %v, removed %v", tables, err, remover.removed)
	}
	if got := remover.removed[1]; got.Table != second || got.Ownership != "xtier-forward-"+second[10:] || got.ConntrackZone != 31001 || got.FlowMark != 18 || got.Protocol != TCP || got.Family != "ip" {
		t.Fatalf("second table = %+v", got)
	}
	if _, err := SweepLegacyKernel(context.Background(), raw, nil); !errors.Is(err, ErrLegacySweep) {
		t.Fatalf("tables without a driver = %v, want ErrLegacySweep", err)
	}
	if _, err := SweepLegacyKernel(context.Background(), raw, &legacyRemover{fail: first}); !errors.Is(err, ErrLegacySweep) {
		t.Fatalf("a failed removal = %v, want ErrLegacySweep", err)
	}
	empty := legacyJournal(t)
	if tables, err := SweepLegacyKernel(context.Background(), empty, nil); err != nil || len(tables) != 0 {
		t.Fatalf("a journal without kernel leases = %v, %v", tables, err)
	}
	for name, bad := range map[string][]byte{
		"version 2":      bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1),
		"foreign table":  legacyJournal(t, "inet_filter_"+strings.Repeat("ab", 15)),
		"foreign owner":  bytes.Replace(raw, []byte(`"xtier-forward-`+first[10:]+`"`), []byte(`"someone-else"`), 1),
		"trailing value": append(append([]byte{}, raw...), []byte(` {}`)...),
	} {
		if _, err := LegacyKernelTables(bad); !errors.Is(err, ErrJournal) {
			t.Errorf("%s: %v, want ErrJournal", name, err)
		}
	}
}

func TestNFTLegacyRemovalFlushesDeletesConntrackAndVerifies(t *testing.T) {
	table := LegacyKernelTable{Family: "ip", Table: "xtier_fwd_" + strings.Repeat("ef", 16), Ownership: "xtier-forward-" + strings.Repeat("ef", 16),
		Protocol: TCP, ConntrackZone: 31007, FlowMark: 21}
	for _, comment := range []string{table.Ownership, "unrelated-owner"} {
		exists := true
		var calls []string
		d := &nftDriver{nft: "nft", conntrack: "conntrack"}
		d.run = func(_ context.Context, binary string, args []string, input []byte) commandResult {
			switch {
			case binary == "nft" && reflect.DeepEqual(args, []string{"--json", "list", "tables"}):
				objects := []any{}
				if exists {
					objects = append(objects, nftObject{"table": nftObject{"family": "ip", "name": table.Table, "comment": comment, "handle": 9}})
				}
				raw, _ := json.Marshal(nftObject{"nftables": objects})
				return commandResult{output: raw}
			case binary == "conntrack":
				want := []string{args[0], "--family", "ipv4", "--zone", "31007", "--mark", "21", "--proto", "tcp"}
				if !reflect.DeepEqual(args, want) {
					t.Fatalf("conntrack selector = %v", args)
				}
				calls = append(calls, "conntrack"+args[0])
				return commandResult{}
			case bytes.Contains(input, []byte(`"flush"`)):
				calls = append(calls, "flush")
				return commandResult{}
			case bytes.Contains(input, []byte(`"delete"`)):
				if !bytes.Contains(input, []byte(`"handle":9`)) {
					t.Fatal("legacy table delete did not pin the observed handle")
				}
				calls = append(calls, "delete")
				exists = false
				return commandResult{}
			}
			t.Fatalf("unexpected operation %s %v", binary, args)
			return commandResult{}
		}
		err := d.RemoveLegacyTable(context.Background(), table)
		if comment != table.Ownership {
			if !errors.Is(err, ErrOwnership) || len(calls) != 0 {
				t.Fatalf("a foreign table: %v, calls %v", err, calls)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"flush", "conntrack--delete", "delete", "conntrack--delete", "conntrack--dump"}; !reflect.DeepEqual(calls, want) {
			t.Fatalf("legacy removal order = %v, want %v", calls, want)
		}
	}
}

// nftables before 1.0.6 (Ubuntu 22.04 ships 1.0.2) leaves table comments
// out of its JSON. The owner is then read from the table's own comment line
// in the text listing; a rule's trailing comment never stands in for it.
func TestNFTOwnershipFallsBackToTheTextListing(t *testing.T) {
	table := "xtier_fwd_" + strings.Repeat("3c", 16)
	ownership := "xtier-forward-" + strings.Repeat("3c", 16)
	for name, test := range map[string]struct {
		text string
		ok   bool
	}{
		"table comment":      {"table ip " + table + " {\n\tcomment \"" + ownership + "\"\n\tset active {\n\t}\n}\n", true},
		"crlf":               {"table ip " + table + " {\r\n\tcomment \"" + ownership + "\"\r\n}\r\n", true},
		"rule comment only":  {"table ip " + table + " {\n\tchain raw {\n\t\tip daddr 1.2.3.4 jump ingress comment \"" + ownership + "\"\n\t}\n}\n", false},
		"other owner":        {"table ip " + table + " {\n\tcomment \"someone\"\n}\n", false},
		"another table text": {"table ip other {\n\tcomment \"" + ownership + "\"\n}\n", false},
	} {
		d := &nftDriver{nft: "nft", conntrack: "conntrack"}
		d.run = func(_ context.Context, _ string, args []string, _ []byte) commandResult {
			if args[0] == "--json" {
				return commandResult{output: []byte(`{"nftables":[{"metainfo":{"version":"1.0.2"}},{"table":{"family":"ip","name":"` + table + `","handle":12}}]}`)}
			}
			return commandResult{output: []byte(test.text)}
		}
		_, exists, err := d.inspect(context.Background(), KernelLease{Family: "ip", Table: table, Ownership: ownership})
		if !exists || (err == nil) != test.ok || !test.ok && !errors.Is(err, ErrOwnership) {
			t.Errorf("%s: exists %v, err %v", name, exists, err)
		}
	}
}

// Install creates the table in the text syntax, which keeps its owner
// comment on every nftables version, and fills it with a JSON batch that
// does not create it again.
func TestNFTInstallCreatesTheOwnedTableInText(t *testing.T) {
	k := testKernelLease(t)
	var calls []string
	created := false
	d := &nftDriver{nft: "nft", conntrack: "conntrack"}
	d.run = func(_ context.Context, _ string, args []string, input []byte) commandResult {
		switch {
		case len(args) == 2 && args[0] == "--file":
			calls = append(calls, "text:"+string(input))
			created = true
		case args[0] == "--json" && args[1] == "--file":
			if bytes.Contains(input, []byte(`"create"`)) {
				t.Fatal("the JSON batch creates the table again")
			}
			calls = append(calls, "json")
		case args[0] == "--json" && args[1] == "list":
			objects := []any{}
			if created {
				objects = append(objects, nftObject{"table": nftObject{"family": k.Family, "name": k.Table, "handle": 4}})
			}
			raw, _ := json.Marshal(nftObject{"nftables": objects})
			return commandResult{output: raw}
		case args[0] == "list":
			return commandResult{output: []byte("table " + k.Family + " " + k.Table + " {\n\tcomment \"" + k.Ownership + "\"\n}\n")}
		}
		return commandResult{}
	}
	if err := d.Install(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	want := "text:create table " + k.Family + " " + k.Table + " { comment \"" + k.Ownership + "\"; }\n"
	if len(calls) != 2 || calls[0] != want || calls[1] != "json" {
		t.Fatalf("install calls = %q", calls)
	}
}

// A version 1 table without any comment (nftables before 1.0.6 dropped
// it) is removed: its name is the journal's random one. One with another
// owner's comment is not.
func TestNFTLegacyRemovalTakesACommentlessTable(t *testing.T) {
	table := LegacyKernelTable{Family: "ip", Table: "xtier_fwd_" + strings.Repeat("5e", 16), Ownership: "xtier-forward-" + strings.Repeat("5e", 16),
		Protocol: TCP, ConntrackZone: 9, FlowMark: 9}
	exists := true
	d := &nftDriver{nft: "nft", conntrack: "conntrack"}
	d.run = func(_ context.Context, _ string, args []string, input []byte) commandResult {
		switch {
		case args[0] == "--json" && args[1] == "list":
			objects := []any{}
			if exists {
				objects = append(objects, nftObject{"table": nftObject{"family": "ip", "name": table.Table, "handle": 8}})
			}
			raw, _ := json.Marshal(nftObject{"nftables": objects})
			return commandResult{output: raw}
		case args[0] == "list":
			return commandResult{output: []byte("table ip " + table.Table + " {\n}\n")}
		case bytes.Contains(input, []byte(`"delete"`)):
			exists = false
		}
		return commandResult{}
	}
	if err := d.RemoveLegacyTable(context.Background(), table); err != nil || exists {
		t.Fatalf("a commentless legacy table: %v, still there %v", err, exists)
	}
}
