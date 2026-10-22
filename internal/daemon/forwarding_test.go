package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// Signed forwarding intents lost their authority with the relay circuit:
// every authorization is refused, and an enabled intent is reported instead
// of created, without failing the rest of a configuration apply.
func TestForwardingIntentsAreRefusedAndReported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	d := &Daemon{ctx: ctx, stateStore: store}
	if _, err := d.authorizeForward(ctx, forwarding.Spec{ID: "any"}, forwarding.CreatePhase); !errors.Is(err, forwarding.ErrDenied) || publicerr.Code(err, "") != "forwarding.authorization_unavailable" {
		t.Fatalf("authorizeForward = %v, want forwarding.authorization_unavailable", err)
	}
	cfg := configstore.DefaultConfig()
	cfg.Forwarding = map[string]configstore.ForwardIntent{
		"live":     {Enabled: true, Spec: forwarding.Spec{ID: "live", ExpiresAt: time.Now().Add(time.Hour)}},
		"expired":  {Enabled: true, Spec: forwarding.Spec{ID: "expired", ExpiresAt: time.Now().Add(-time.Hour)}},
		"disabled": {Spec: forwarding.Spec{ID: "disabled", ExpiresAt: time.Now().Add(time.Hour)}},
	}
	if err := d.startForward(ctx, cfg); err != nil {
		t.Fatalf("startForward = %v, want the refusal reported, not returned", err)
	}
	defer func() { _ = d.stopForward(context.Background()) }()
	if got := d.forward.failures; len(got) != 2 || got["live"] != "authorization_unavailable" || got["expired"] != "expired" {
		t.Fatalf("forwarding failures = %v", got)
	}
	status, err := d.ForwardStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if view, ok := status.(map[string]any); !ok || view["detail"] != forwardUnavailableDetail {
		t.Fatalf("forwarding status = %#v, want the unavailable detail", status)
	}
}
