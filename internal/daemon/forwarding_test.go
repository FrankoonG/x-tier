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

// Signed forwarding intents lost their authority with the relay circuit and
// are gone from the configuration: every authorization is refused, and only
// leases already in the journal are recovered and reclaimed.
func TestForwardingAuthorizationIsRefused(t *testing.T) {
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
	if err := d.startForward(ctx, configstore.DefaultConfig()); err != nil {
		t.Fatalf("startForward = %v", err)
	}
	defer func() { _ = d.stopForward(context.Background()) }()
	if got := d.forward.failures; len(got) != 0 {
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
