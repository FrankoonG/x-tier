package forwarding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func testKernelLease(t *testing.T) KernelLease {
	t.Helper()
	s := testSpec(t, TCP)
	s.Kernel = &KernelSpec{IngressInterface: "eth0", EgressInterface: "eth1", ConntrackZone: 32001, FlowMark: 0x78ab0001, EgressPorts: PortRange{First: 41000, Last: 41003}}
	k, err := newKernelLease(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestNFTInstallIsInactiveAndGuardsEstablishedTraffic(t *testing.T) {
	k := testKernelLease(t)
	raw, err := buildNFTInstall(k)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Commands []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		t.Fatal("invalid JSON rules")
	}
	activeEmpty := false
	var guards, nat, quotas int
	for _, command := range envelope.Commands {
		if body := command["add"]; body != nil {
			var object map[string]json.RawMessage
			if json.Unmarshal(body, &object) != nil {
				t.Fatal("invalid command")
			}
			if set := object["set"]; set != nil {
				var value map[string]json.RawMessage
				_ = json.Unmarshal(set, &value)
				if string(value["name"]) == `"active"` {
					activeEmpty = len(value["elem"]) == 0 && string(value["flags"]) == `["timeout"]`
				}
			}
			if rule := object["rule"]; rule != nil {
				if bytes.Contains(rule, []byte(`"@active"`)) && bytes.Contains(rule, []byte(`"drop":null`)) {
					guards++
				}
				if bytes.Contains(rule, []byte(`"dnat"`)) || bytes.Contains(rule, []byte(`"snat"`)) {
					nat++
				}
				if bytes.Contains(rule, []byte(`"quota":"bytes"`)) {
					quotas++
				}
			}
		}
	}
	if !activeEmpty || guards < 2 || nat != 2 || quotas != 1 {
		t.Fatal("rules do not require final activation and every-packet gate", activeEmpty, guards, nat, quotas)
	}
	if bytes.Contains(raw, []byte(`"flush":{"ruleset"`)) {
		t.Fatal("global ruleset mutation generated")
	}
	renew, err := buildNFTRenew(k)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(renew, []byte(`"timeout"`)) || bytes.Contains(renew, []byte(`"quota"`)) {
		t.Fatal("renew omitted kernel TTL or reset consumed byte quota")
	}
}

func TestNFTRemovalDropsThenDeletesOnlyExactConntrackAndOwnedTable(t *testing.T) {
	k := testKernelLease(t)
	exists := true
	var calls []string
	d := &nftDriver{nft: "nft", conntrack: "conntrack", hostCheck: func(context.Context, KernelLease) error { return nil }}
	d.run = func(_ context.Context, binary string, args []string, input []byte) commandResult {
		if binary == "nft" && reflect.DeepEqual(args, []string{"--json", "list", "tables"}) {
			objects := []any{}
			if exists {
				objects = append(objects, nftObject{"table": nftObject{"family": k.Family, "name": k.Table, "comment": k.Ownership, "handle": 42}})
			}
			raw, _ := json.Marshal(nftObject{"nftables": objects})
			return commandResult{output: raw}
		}
		if binary == "conntrack" {
			if !reflect.DeepEqual(args, conntrackArguments(k, args[0])) {
				t.Fatal("conntrack filter changed")
			}
			if args[0] == "--delete" {
				calls = append(calls, "conntrack-delete")
			} else {
				calls = append(calls, "conntrack-verify")
			}
			return commandResult{}
		}
		if bytes.Contains(input, []byte(`"flush"`)) {
			calls = append(calls, "drop")
			if !bytes.Contains(input, []byte(`"name":"active"`)) {
				t.Fatal("cleanup flushed unrelated state")
			}
			return commandResult{}
		}
		if bytes.Contains(input, []byte(`"delete"`)) {
			calls = append(calls, "table-delete")
			if !bytes.Contains(input, []byte(`"handle":42`)) {
				t.Fatal("table delete did not pin observed handle")
			}
			exists = false
			return commandResult{}
		}
		t.Fatal("unexpected kernel operation", binary, args)
		return commandResult{}
	}
	if err := d.Remove(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"drop", "conntrack-delete", "conntrack-verify", "table-delete"}) {
		t.Fatal("revocation order changed", calls)
	}
	args := strings.Join(conntrackArguments(k, "--delete"), " ")
	for _, required := range []string{"--zone 32001", "--mark 2024472577", "--orig-dst 127.0.0.1", "--reply-src 127.0.0.1", "--dport 34101", "--reply-port-src 34102"} {
		if !strings.Contains(args, required) {
			t.Fatal("missing exact cleanup selector", required)
		}
	}
	if strings.Contains(args, "--flush") {
		t.Fatal("cleanup flushes unrelated connections")
	}
}

func TestNFTForeignOwnershipAndResidualConntrackNeverDeleteTable(t *testing.T) {
	for _, cause := range []string{"foreign-comment", "residual-flow", "delete-unknown"} {
		t.Run(cause, func(t *testing.T) {
			k := testKernelLease(t)
			deleted := false
			d := &nftDriver{nft: "nft", conntrack: "conntrack"}
			d.run = func(_ context.Context, binary string, args []string, input []byte) commandResult {
				if binary == "nft" && len(input) == 0 {
					comment := k.Ownership
					if cause == "foreign-comment" {
						comment = "unrelated-owner"
					}
					raw, _ := json.Marshal(nftObject{"nftables": []any{nftObject{"table": nftObject{"family": k.Family, "name": k.Table, "handle": 77, "comment": comment}}}})
					return commandResult{output: raw}
				}
				if binary == "conntrack" && args[0] == "--dump" {
					if cause == "residual-flow" {
						return commandResult{output: []byte("still-present")}
					}
					return commandResult{err: errors.New("unable to verify")}
				}
				if bytes.Contains(input, []byte(`"delete"`)) {
					deleted = true
				}
				return commandResult{}
			}
			if err := d.Remove(context.Background(), k); err == nil || deleted {
				t.Fatal("uncertain or unowned cleanup removed table", err, deleted)
			}
		})
	}
}

func TestNFTCannotAcceptUnvalidatedIdentifierOrUnknownOffload(t *testing.T) {
	k := testKernelLease(t)
	k.Spec.Kernel.IngressInterface = "eth0;flush"
	if _, err := buildNFTInstall(k); err == nil {
		t.Fatal("unvalidated interface reached nft construction")
	}
	k = testKernelLease(t)
	d := &nftDriver{nft: "nft", hostCheck: func(context.Context, KernelLease) error { return nil }, run: func(context.Context, string, []string, []byte) commandResult {
		return commandResult{output: []byte(`{"nftables":[{"flowtable":{"family":"inet","name":"other"}}]}`)}
	}}
	if err := d.Check(context.Background(), k); !errors.Is(err, ErrUnsupported) {
		t.Fatal("flowtable bypass was advertised as per-packet lease enforcement", err)
	}
}
