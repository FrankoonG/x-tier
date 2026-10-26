package dataplane

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

// A managed listener with several accounts keeps serving across applies
// that change only other inbounds (15 soak/mixed-2h: the user SOCKS
// listener closed and bound again at every reload). Its built config
// encodes the accounts as a protobuf map, whose bytes vary between builds;
// compared as bytes, the listener counted as changed about every other
// apply.
func TestManagedListenerWithSeveralAccountsSurvivesOtherInboundChanges(t *testing.T) {
	plane, _, cfg := managedPlaneFixture(t)
	for _, name := range []string{"bob", "carol", "dave", "erin", "frank"} {
		cfg.Users[name] = configstore.User{Version: 1, ID: name, Username: name + "-login", Enabled: true, InboundIDs: []string{"users"},
			Credentials: map[string]configstore.UserCredential{"socks": {Enabled: true, Kind: "password", Secret: "synthetic-" + name + "-password"}}}
	}
	cfg.Revision++
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	target := startEchoOrigin(t)
	conn, err := managedDial(t, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertConnEcho(t, conn, []byte("before"))
	users := cfg.Inbounds[0]
	for round := range 12 {
		cfg.Revision++
		if round%2 == 0 {
			cfg.Inbounds = []configstore.InboundConfig{users, {ID: "other", Protocol: "socks", Purpose: "user", Listen: reserveAddress(t), Enabled: true,
				Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"noauth","udp":false}`)}}}
		} else {
			cfg.Inbounds = []configstore.InboundConfig{users}
		}
		if err := plane.Apply(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		assertConnEcho(t, conn, []byte(fmt.Sprintf("after apply %d", round)))
	}
}
