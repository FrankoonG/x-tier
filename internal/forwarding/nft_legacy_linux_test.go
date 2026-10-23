//go:build linux

package forwarding

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Kernel forwarding against the host's real nftables. These tests change
// the host's ruleset, so they run only as root with XTIER_NFT_LIVE=1, on a
// test host.

func liveDriver(t *testing.T) *nftDriver {
	t.Helper()
	if os.Getenv("XTIER_NFT_LIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("set XTIER_NFT_LIVE=1 and run as root on a test host")
	}
	driver, err := NewNFTDriver(NFTOptions{})
	if err != nil {
		t.Fatalf("nftables driver: %v", err)
	}
	return driver.(*nftDriver)
}

func liveTableName(t *testing.T) (string, string) {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(raw[:])
	return "xtier_fwd_" + suffix, "xtier-forward-" + suffix
}

func liveNFT(t *testing.T, script string) {
	t.Helper()
	command := exec.Command("nft", "--file", "-")
	command.Stdin = strings.NewReader(script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, output)
	}
}

func livePresent(d *nftDriver, name string) bool {
	_, exists, _ := d.findTable(context.Background(), "ip", name)
	return exists
}

// The sweep removes a table left as a version 1 lease left it, with its
// comment or (nftables before 1.0.6 dropped it from JSON input) without
// one; a table carrying another owner's comment stays.
func TestLiveLegacySweepRemovesOnlyTheOwnedTables(t *testing.T) {
	d := liveDriver(t)
	commented, commentedOwner := liveTableName(t)
	bare, bareOwner := liveTableName(t)
	foreign, foreignOwner := liveTableName(t)
	set := "\tset active {\n\t\ttype mark\n\t\tflags timeout\n\t\ttimeout 60s\n\t\tsize 1\n\t}\n"
	liveNFT(t, "table ip "+commented+" {\n\tcomment \""+commentedOwner+"\"\n"+set+"}\n"+
		"table ip "+bare+" {\n"+set+"}\n"+
		"table ip "+foreign+" {\n\tcomment \"somebody-else\"\n}\n")
	t.Cleanup(func() {
		for _, name := range []string{commented, bare, foreign} {
			_ = exec.Command("nft", "delete", "table", "ip", name).Run()
		}
	})
	journal := func(tables ...[2]string) []byte {
		var records []any
		for i, table := range tables {
			records = append(records, map[string]any{"kernel": map[string]any{"family": "ip", "table": table[0], "ownership": table[1],
				"spec": map[string]any{"protocol": "tcp", "kernel": map[string]any{"conntrack_zone": 64000 + i, "flow_mark": 0x7a7a0000 + i}}}})
		}
		raw, _ := json.Marshal(map[string]any{"version": 1, "records": records})
		return raw
	}
	owned := journal([2]string{commented, commentedOwner}, [2]string{bare, bareOwner})
	swept, err := SweepLegacyKernel(context.Background(), owned, d)
	if err != nil || len(swept) != 2 {
		t.Fatalf("sweep = %v, %v", swept, err)
	}
	if livePresent(d, commented) || livePresent(d, bare) {
		t.Fatal("an owned table is still installed")
	}
	if _, err := SweepLegacyKernel(context.Background(), owned, d); err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	_, err = SweepLegacyKernel(context.Background(), journal([2]string{foreign, foreignOwner}), d)
	if !errors.Is(err, ErrLegacySweep) || !errors.Is(err, ErrOwnership) || !livePresent(d, foreign) {
		t.Fatalf("foreign table: %v, present %v", err, livePresent(d, foreign))
	}
}

// A kernel lease installs on this host's nftables with its owner comment,
// proves it, and is removed.
func TestLiveKernelLeaseInstallsAndIsRemoved(t *testing.T) {
	d := liveDriver(t)
	spec := testSpec(t, TCP)
	spec.Kernel = &KernelSpec{IngressInterface: "lo", EgressInterface: "lo", ConntrackZone: 64100, FlowMark: 0x7a7b0001, EgressPorts: PortRange{First: 47000, Last: 47003}}
	lease, err := newKernelLease(spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "ip", lease.Table).Run() })
	if err := d.Install(context.Background(), lease); err != nil {
		body, _ := buildNFTBody(lease)
		check := exec.Command("nft", "--json", "--check", "--file", "-")
		check.Stdin = strings.NewReader(string(body))
		output, _ := check.CombinedOutput()
		t.Fatalf("install: %v; nft on the body: %s", err, output)
	}
	if _, exists, err := d.inspect(context.Background(), lease); err != nil || !exists {
		t.Fatalf("installed table: exists %v, %v", exists, err)
	}
	if err := d.Renew(context.Background(), lease); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if err := d.Remove(context.Background(), lease); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if livePresent(d, lease.Table) {
		t.Fatal("the removed lease's table is still installed")
	}
}
