package rendradapter

import (
	"context"
	"encoding/hex"
	"testing"
)

func TestOwnedRuntimeIdentityAvailableBeforeAnyFlow(t *testing.T) {
	first, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	a, err := first.LocalInstanceID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.LocalInstanceID()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("distinct owned runtimes share identity")
	}
	status := first.Status()
	if status.TotalClient != 0 || status.TotalAccepted != 0 || status.InstanceID != hex.EncodeToString(a[:]) || status.InstanceIDSource != "rendr_runtime" {
		t.Fatal("status did not expose actual pre-flow runtime identity", status)
	}
	a[0] ^= 255
	again, err := first.LocalInstanceID()
	if err != nil || again == a {
		t.Fatal("returned value changed owner identity", err)
	}
	first.BeginClose()
	if _, err = first.LocalInstanceID(); err == nil {
		t.Fatal("retired owner issued new binding identity")
	}
}
