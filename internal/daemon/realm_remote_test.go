package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/controlserver"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
)

func remoteTestCaller(t *testing.T) realmsync.ControlCaller {
	t.Helper()
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	return realmsync.ControlCaller{Principal: realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id,
		Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}}
}

func TestRemoteControlRunsOnTheControlServer(t *testing.T) {
	d := &Daemon{}
	recorder := httptest.NewRecorder()
	d.serveRemoteControl(recorder, httptest.NewRequest(http.MethodGet, controlapi.DomainLocalPath, nil), remoteTestCaller(t))
	var failure controlapi.DomainError
	if recorder.Code != http.StatusServiceUnavailable || json.Unmarshal(recorder.Body.Bytes(), &failure) != nil || failure.ErrorCode != "domain.remote_unavailable" {
		t.Fatalf("without a control server: %d %s", recorder.Code, recorder.Body.Bytes())
	}

	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server, err := controlserver.Start(ctx, "127.0.0.1:0", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	d.server = server
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, controlapi.DomainLocalPath, http.StatusOK},
		{http.MethodGet, controlapi.DomainIdentityPath, http.StatusForbidden},
		{http.MethodGet, controlapi.DomainRealmsPath, http.StatusForbidden},
	} {
		recorder := httptest.NewRecorder()
		d.serveRemoteControl(recorder, httptest.NewRequest(tc.method, tc.path, nil), remoteTestCaller(t))
		if recorder.Code != tc.status {
			t.Fatalf("%s %s: %d %s", tc.method, tc.path, recorder.Code, recorder.Body.Bytes())
		}
	}
	if audit := server.RemoteAudit(); len(audit) != 3 {
		t.Fatalf("control server recorded %d remote requests", len(audit))
	}
}
