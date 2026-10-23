package controlserver

import (
	"bytes"
	"context"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configops/realmfake"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// `realm adopt` reads the token like `realm join`, never from an argument;
// its preview exits non-zero when a check blocks; the tree commands answer
// like the API, and none of them runs inside the daemon.
func TestRealmTreeCLIAdoptsMarksReleasesAndDetaches(t *testing.T) {
	server, runtime, tree, conn := startRealmCLIServer(t)
	j := tree.Node("j1").Realm().ID
	treeP := realmtest.New(t, realmtest.Seed(tree.Seed()+7))
	p := treeP.Realm("P", 2)
	host := realmfake.New(t, treeP, "p1")
	text, _, err := configops.ExportToken(context.Background(), host, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	token := string(text.Bytes())
	runtime.Sponsor(treeP, "p1")

	for _, args := range [][]string{{"adopt", token}, {"adopt", string(j), token}, {"adopt", "--dry-run", string(j), token}} {
		code, stdout, stderr := runRealmCLI(t, conn, token+"\n", args...)
		if code != 1 || !bytes.Contains(stdout, []byte("realm.token_argument_forbidden")) || strings.Contains(string(stdout)+string(stderr), token[5:25]) {
			t.Fatalf("%d-argument adopt=%d %s %s", len(args), code, stdout, stderr)
		}
	}
	if code, stdout, _ := runRealmCLI(t, conn, "", "adopt", string(j)); code != 1 || !bytes.Contains(stdout, []byte("realm.token_unreadable")) {
		t.Fatalf("adopt without a token=%d %s", code, stdout)
	}
	if len(runtime.Calls()) != 0 {
		t.Fatalf("calls=%v", runtime.Calls())
	}

	code, stdout, stderr := runRealmCLI(t, conn, token+"\n", "adopt", "--dry-run", string(j))
	if code != 0 || !bytes.Contains(stdout, []byte(`"dry_run":true`)) || !bytes.Contains(stdout, []byte(`"checks"`)) || strings.Contains(string(stdout), token[5:25]) {
		t.Fatalf("adopt preview=%d %s %s", code, stdout, stderr)
	}
	code, stdout, stderr = runRealmCLI(t, conn, token+"\n", "adopt", string(j))
	if code != 0 || !bytes.Contains(stdout, []byte(`"outcome":"applied"`)) || !slices.Equal(runtime.Calls(), []string{"adopt"}) {
		t.Fatalf("adopt=%d %s %s calls=%v", code, stdout, stderr, runtime.Calls())
	}
	expectNoRealmSecret(t, "adopt CLI", stdout, runtime, host)
	code, stdout, _ = runRealmCLI(t, conn, token+"\n", "adopt", string(j), "--dry-run")
	if code != 1 || !bytes.Contains(stdout, []byte(`"blocked":true`)) {
		t.Fatalf("blocked adopt preview=%d %s", code, stdout)
	}

	// The mark's preview is the API's, byte for byte once decoded.
	preview := conn
	preview.DryRun = true
	mark := true
	status, api := requestDomain(t, server, http.MethodPost, controlapi.DomainRealmLastLayerPath, controlapi.RealmLastLayerRequest{
		DomainMutationRequest: realmMutationRequest("97200000000000000000000000000001", true), Parent: string(j), Children: []string{string(p.ID)}, LastLayer: &mark})
	if status != http.StatusOK {
		t.Fatalf("mark API=%d %s", status, api)
	}
	code, stdout, stderr = runRealmCLI(t, preview, "", "mark-last-layer", string(j), string(p.ID))
	if code != 0 || !reflect.DeepEqual(decodeJSONObject(t, "mark CLI", stdout), decodeJSONObject(t, "mark API", api)) {
		t.Fatalf("mark CLI=%d %s %s\nAPI=%s", code, stdout, stderr, api)
	}
	for _, args := range [][]string{{"mark-last-layer", string(j), string(p.ID)}, {"unmark-last-layer", string(j), string(p.ID)}, {"release", string(j), string(p.ID)}} {
		if code, stdout, stderr := runRealmCLI(t, conn, "", args...); code != 0 || !bytes.Contains(stdout, []byte(`"outcome":"applied"`)) {
			t.Fatalf("%v=%d %s %s", args, code, stdout, stderr)
		}
	}
	if calls := runtime.Calls(); !slices.Equal(calls, []string{"adopt", "last-layer", "last-layer", "release"}) {
		t.Fatalf("calls=%v", calls)
	}
	if code, stdout, _ := runRealmCLI(t, conn, "", "detach", string(j)); code != 1 || !bytes.Contains(stdout, []byte(`"error_code":"realm.no_parent"`)) {
		t.Fatalf("detach a top-level realm=%d %s", code, stdout)
	}
	for _, args := range [][]string{{"release", string(j)}, {"detach"}, {"mark-last-layer", string(j)}} {
		if code, stdout, _ := runRealmCLI(t, conn, "", args...); code != 1 || !bytes.Contains(stdout, []byte("realm.arguments")) {
			t.Fatalf("%v=%d %s", args, code, stdout)
		}
	}

	for _, args := range [][]string{{"realm", "adopt", string(j)}, {"realm", "release", string(j), string(p.ID)}, {"realm", "detach", string(j)},
		{"realm", "mark-last-layer", string(j), string(p.ID)}, {"realm", "unmark-last-layer", string(j), string(p.ID)}} {
		response := server.executeCLICommand(context.Background(), controlapi.Request{Args: args, JSON: true})
		if response.ExitCode == 0 || !strings.Contains(response.Stdout, "realm.local_process_required") {
			t.Fatalf("%v inside the daemon=%d %s", args, response.ExitCode, response.Stdout)
		}
	}
}
