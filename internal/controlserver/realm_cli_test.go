package controlserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configops/realmfake"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// startRealmCLIServer serves j1 of realm J (j1, j2, j3) and lets commands run
// inside it, as SSH remote does through the command endpoint.
func startRealmCLIServer(t *testing.T) (*Server, *realmfake.Runtime, *realmtest.Tree, cli.RealmConnection) {
	t.Helper()
	tree := realmtest.New(t)
	tree.Realm("J", 3)
	runtime := realmfake.New(t, tree, "j1")
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, trafficTestConfig(t)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server, err := Start(ctx, "127.0.0.1:0", path, realmProvider{runtime})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	token, err := controlapi.ReadToken(controlapi.TokenPath(path))
	if err != nil {
		t.Fatal(err)
	}
	return server, runtime, tree, cli.RealmConnection{Control: server.Addr(), Token: token, JSON: true, Revision: -1}
}

func runRealmCLI(t *testing.T, conn cli.RealmConnection, stdin string, args ...string) (int, []byte, []byte) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.RunRealm(context.Background(), conn, args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.Bytes(), stderr.Bytes()
}

func decodeJSONObject(t *testing.T, label string, raw []byte) map[string]any {
	t.Helper()
	value := map[string]any{}
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("%s: %v: %s", label, err, raw)
	}
	delete(value, "api_version")
	return value
}

// The CLI and the panel's API answer every realm read identically, and so
// does the daemon-side command that SSH remote uses.
func TestRealmCLIAnswersLikeTheAPI(t *testing.T) {
	server, runtime, tree, conn := startRealmCLIServer(t)
	j := tree.Node("j1").Realm().ID
	reads := []struct {
		args []string
		path string
		body any
	}{
		{[]string{"list"}, controlapi.DomainRealmsPath, nil},
		{[]string{"show", string(j)}, controlapi.DomainRealmShowPath, controlapi.RealmRequest{APIVersion: 1, Realm: string(j)}},
		{[]string{"members", string(j)}, controlapi.DomainRealmMembersPath, controlapi.RealmRequest{APIVersion: 1, Realm: string(j)}},
		{[]string{"events", string(j)}, controlapi.DomainRealmEventsPath, controlapi.RealmRequest{APIVersion: 1, Realm: string(j)}},
		{[]string{"credentials", string(j), "--inbound", "node-in"}, controlapi.DomainRealmCredentialsPath, controlapi.RealmCredentialsRequest{APIVersion: 1, Realm: string(j), InboundID: "node-in"}},
		{[]string{"tree", string(j)}, controlapi.DomainRealmTreePath, controlapi.RealmTreeRequest{APIVersion: 1, Tree: string(j)}},
	}
	for _, read := range reads {
		label := strings.Join(read.args, " ")
		method := http.MethodPost
		if read.body == nil {
			method = http.MethodGet
		}
		status, api := requestDomain(t, server, method, read.path, read.body)
		if status != http.StatusOK {
			t.Fatalf("%s API=%d %s", label, status, api)
		}
		code, stdout, stderr := runRealmCLI(t, conn, "", read.args...)
		if code != 0 || !reflect.DeepEqual(decodeJSONObject(t, label+" CLI", stdout), decodeJSONObject(t, label+" API", api)) {
			t.Fatalf("%s CLI=%d %s %s\nAPI=%s", label, code, stdout, stderr, api)
		}
		response := server.executeCLICommand(context.Background(), controlapi.Request{Args: append([]string{"realm"}, read.args...), JSON: true})
		if response.ExitCode != 0 || !reflect.DeepEqual(decodeJSONObject(t, label+" daemon", []byte(response.Stdout)), decodeJSONObject(t, label+" API", api)) {
			t.Fatalf("%s daemon=%d %s %s\nAPI=%s", label, response.ExitCode, response.Stdout, response.Stderr, api)
		}
	}

	// A preview and the change itself go through the same route.
	j2 := tree.Node("j2").ID.String()
	preview := conn
	preview.DryRun = true
	code, stdout, _ := runRealmCLI(t, preview, "", "kick", string(j), j2)
	if code != 0 || !bytes.Contains(stdout, []byte(`"to_epoch":2`)) || len(runtime.Calls()) != 0 {
		t.Fatalf("kick preview=%d %s calls=%v", code, stdout, runtime.Calls())
	}
	code, stdout, _ = runRealmCLI(t, conn, "", "kick", string(j), j2)
	if code != 0 || !bytes.Contains(stdout, []byte(`"outcome":"applied"`)) {
		t.Fatalf("kick=%d %s", code, stdout)
	}
	code, stdout, _ = runRealmCLI(t, conn, "", "kick", string(j), j2)
	if code != 1 || !bytes.Contains(stdout, []byte(`"error_code":"realm.member_unknown"`)) {
		t.Fatalf("second kick=%d %s", code, stdout)
	}

	// Inside the daemon only reads run.
	for _, args := range [][]string{{"realm", "token", string(j)}, {"realm", "kick", string(j), j2}, {"realm", "create", "--name", "X"}} {
		response := server.executeCLICommand(context.Background(), controlapi.Request{Args: args, JSON: true})
		if response.ExitCode == 0 || !strings.Contains(response.Stdout, "realm.local_process_required") {
			t.Fatalf("%v inside the daemon=%d %s", args, response.ExitCode, response.Stdout)
		}
	}
}

func TestRealmCLITokenNeverTravelsOnTheCommandLine(t *testing.T) {
	server, runtime, tree, conn := startRealmCLIServer(t)
	_ = server
	j := tree.Node("j1").Realm().ID
	text := conn
	text.JSON = false
	code, stdout, stderr := runRealmCLI(t, text, "", "token", string(j))
	token := bytes.TrimSpace(stdout)
	if code != 0 || !bytes.HasPrefix(token, []byte("XTJ1-")) || len(stderr) != 0 {
		t.Fatalf("token=%d %q %s", code, stdout, stderr)
	}
	if _, err := configops.ParseToken(token); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "realm.token")
	code, stdout, _ = runRealmCLI(t, conn, "", "token", string(j), "--out", out)
	if code != 0 || bytes.Contains(stdout, []byte("XTJ1-")) || !bytes.Contains(stdout, []byte(`"written"`)) {
		t.Fatalf("token --out=%d %s", code, stdout)
	}
	if written, err := os.ReadFile(out); err != nil || !bytes.HasPrefix(written, []byte("XTJ1-")) {
		t.Fatalf("token file=%q %v", written, err)
	}
	code, stdout, _ = runRealmCLI(t, conn, "", "token", string(j), "--out", out)
	if code != 1 || !bytes.Contains(stdout, []byte("realm.out_unwritable")) {
		t.Fatalf("token over an existing file=%d %s", code, stdout)
	}
	dry := conn
	dry.DryRun = true
	if code, _, _ := runRealmCLI(t, dry, "", "token", string(j)); code == 0 {
		t.Fatal("a token export accepted --dry-run")
	}

	// A pasted token argument is refused and never echoed.
	code, stdout, stderr = runRealmCLI(t, conn, "", "join", string(token))
	if code != 1 || !bytes.Contains(stdout, []byte("realm.token_argument_forbidden")) || bytes.Contains(append(stdout, stderr...), token[5:20]) {
		t.Fatalf("join with an argument=%d %s %s", code, stdout, stderr)
	}
	code, stdout, stderr = runRealmCLI(t, conn, "", "join", "--token="+string(token))
	if code != 1 || bytes.Contains(append(stdout, stderr...), token[5:20]) {
		t.Fatalf("join with a flag=%d %s %s", code, stdout, stderr)
	}
	code, stdout, _ = runRealmCLI(t, conn, "", "join")
	if code != 1 || !bytes.Contains(stdout, []byte("realm.token_unreadable")) {
		t.Fatalf("join without a token=%d %s", code, stdout)
	}

	// Its own realm's token: the preview says this node is a member.
	code, stdout, _ = runRealmCLI(t, conn, string(token)+"\n", "join", "--dry-run")
	if code != 1 || !bytes.Contains(stdout, []byte("realm.already_member")) || bytes.Contains(stdout, token[5:20]) {
		t.Fatalf("join own realm=%d %s", code, stdout)
	}
	if calls := runtime.Calls(); len(calls) != 2 || calls[0] != "token" || calls[1] != "token" {
		t.Fatalf("calls=%v", calls)
	}
}

func TestRealmCLIRefusesOfflineUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"--offline", "--json", "--config", path, "realm", "list"}, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "realm.daemon_required") {
		t.Fatalf("offline realm list=%d %s %s", code, stdout.String(), stderr.String())
	}
}

// `realm join` previewed and then applied, as the panel does, needs two
// seed syncs, which the seed's summary rate allows; past it, the CLI says
// realm.sync_busy with a readable wait instead of realm.failed.
func TestRealmCLIJoinPreviewThenApplyAndABusySeed(t *testing.T) {
	_, runtime, _, conn := startRealmCLIServer(t)
	treeP := realmtest.New(t, realmtest.Seed(11))
	p := treeP.Realm("P", 2)
	treeQ := realmtest.New(t, realmtest.Seed(12))
	q := treeQ.Realm("Q", 1)
	tokenOf := func(tree *realmtest.Tree, name string, id realm.RealmID) string {
		t.Helper()
		host := realmfake.New(t, tree, name)
		text, _, err := configops.ExportToken(context.Background(), host, id)
		if err != nil {
			t.Fatal(err)
		}
		return string(text.Bytes())
	}
	tokenP, tokenQ := tokenOf(treeP, "p1", p.ID), tokenOf(treeQ, "q1", q.ID)
	runtime.Sponsor(treeP, "p1")
	runtime.Sponsor(treeQ, "q1")
	runtime.SyncLimit = 2

	dry := conn
	dry.DryRun = true
	if code, stdout, stderr := runRealmCLI(t, dry, tokenP+"\n", "join"); code != 0 || !bytes.Contains(stdout, []byte(`"dry_run":true`)) {
		t.Fatalf("join preview=%d %s %s", code, stdout, stderr)
	}
	if code, stdout, stderr := runRealmCLI(t, conn, tokenP+"\n", "join"); code != 0 || !bytes.Contains(stdout, []byte(`"outcome":"applied"`)) {
		t.Fatalf("join after its preview=%d %s %s", code, stdout, stderr)
	}
	if runtime.Syncs() != 2 {
		t.Fatalf("preview and apply took %d seed syncs, want 2", runtime.Syncs())
	}

	text := conn
	text.JSON = false
	code, stdout, stderr := runRealmCLI(t, text, tokenQ+"\n", "join")
	want := "realm.sync_busy: a realm member is limiting sync requests from this node; nothing changed, retry in 10 seconds"
	if code != 1 || strings.TrimSpace(string(stderr)) != want || strings.Contains(string(stdout)+string(stderr), tokenQ[5:20]) {
		t.Fatalf("join past the seed's rate=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, stdout, _ = runRealmCLI(t, conn, tokenQ+"\n", "join")
	if code != 1 || !bytes.Contains(stdout, []byte(`"error_code":"realm.sync_busy"`)) || !bytes.Contains(stdout, []byte(`"outcome":"not_applied"`)) {
		t.Fatalf("join past the seed's rate (JSON)=%d %s", code, stdout)
	}
}
