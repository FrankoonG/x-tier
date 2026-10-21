package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/maintenancelease"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestWebAccountCLIIsLocalOfflineAndStdinOnly(t *testing.T) {
	args := []string{"web", "account", "set", "--username", "operator", "--password-stdin"}
	for _, g := range []globals{{daemon: true}, {offline: false}, {offline: true, dryRun: true}, {offline: true, revision: 1}} {
		var stdout, stderr bytes.Buffer
		if code := runWebAccountSet(g, args, strings.NewReader("initial-password-123"), &stdout, &stderr); code == 0 {
			t.Fatal("unsafe CLI boundary accepted")
		}
		if strings.Contains(stdout.String()+stderr.String(), "initial-password-123") {
			t.Fatal("CLI error leaked password")
		}
	}
	var stdout, stderr bytes.Buffer
	unsafeArgs := []string{"web", "account", "set", "--password=secret-in-wrong-flag"}
	if code := runWebAccountSet(globals{offline: true, revision: -1}, unsafeArgs, strings.NewReader(""), &stdout, &stderr); code == 0 {
		t.Fatal("argv password accepted")
	}
	if strings.Contains(stdout.String()+stderr.String(), "secret-in-wrong-flag") {
		t.Fatal("flag parser leaked password")
	}
}

func TestWebAccountCLISetupRecoveryAndLease(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	canonical, err := configstore.CanonicalPath(path)
	if err != nil {
		t.Fatal(err)
	}
	g := globals{configPath: canonical, offline: true, revision: -1, json: true}
	args := []string{"web", "account", "set", "--username", "operator", "--password-stdin"}
	var stdout, stderr bytes.Buffer
	if code := runWebAccountSet(g, args, strings.NewReader("initial-password-123\r\n"), &stdout, &stderr); code != 0 {
		t.Fatalf("setup failed: %s", stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "initial-password-123") {
		t.Fatal("CLI leaked password")
	}
	store, err := statestore.Open(canonical)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	account, err := store.ReadWebAccount()
	if err != nil || !account.AcceptsPassword("initial-password-123") {
		t.Fatal("CLI setup readback failed")
	}
	lease, err := maintenancelease.Acquire(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if code := runWebAccountSet(g, args, strings.NewReader("replacement-password-123"), &stdout, &stderr); code == 0 {
		t.Fatal("CLI changed account while lease held")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if code := runWebAccountSet(g, args, strings.NewReader("replacement-password-123"), &stdout, &stderr); code != 0 {
		t.Fatal("CLI recovery failed")
	}
	account, err = store.ReadWebAccount()
	if err != nil || account.AcceptsPassword("initial-password-123") || !account.AcceptsPassword("replacement-password-123") {
		t.Fatal("CLI recovery readback failed")
	}
}
