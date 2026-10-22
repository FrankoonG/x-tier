package rendradapter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// bearerLane is one group leaf whose every carrier is injected into server
// as an Xray-authenticated bearer carrier.
func bearerLane(name string, server *Runtime) *CarrierBinding {
	return &CarrierBinding{Name: name, Dial: func(ctx context.Context) (net.Conn, error) {
		left, right := net.Pipe()
		if err := server.InjectCarrier(ctx, testOriginClaim, right); err != nil {
			_ = left.Close()
			_ = right.Close()
			return nil, err
		}
		return left, nil
	}}
}

func TestCarrierGroupsOverBearerLanesPreservePayload(t *testing.T) {
	for _, strategy := range []string{"selector", "race", "bond", "peak"} {
		t.Run(strategy, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			target, origin := newTestRuntime(t), newTestRuntime(t)
			echo := startEcho(t)
			if err := target.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
			}); err != nil {
				t.Fatal(err)
			}
			group := &CarrierBinding{Strategy: strategy, Children: []*CarrierBinding{bearerLane("primary", target), bearerLane("secondary", target)}}
			// A peak group without peak targets compiles to a selector, as
			// in Rendr v1; peak targets fail closed.
			conn, err := origin.DialWithCarrier(ctx, "bearer-group", destinationFromAddr(t, echo.Addr().String()), group)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			data := bytes.Repeat([]byte("group application bytes/"), 4096)
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			done := make(chan error, 1)
			go func() { _, err := conn.Write(data); done <- err }()
			got := make([]byte, len(data))
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, data) {
				t.Fatal("group changed payload", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCarrierGroupRejectsDuplicateNamesCyclesAndReleasesOnce(t *testing.T) {
	closed := 0
	leaf := func(name string) *CarrierBinding {
		return &CarrierBinding{Name: name, Dial: func(context.Context) (net.Conn, error) { t.Fatal("invalid group dialed"); return nil, nil }, Release: func() error { closed++; return nil }}
	}
	group := &CarrierBinding{Strategy: "bond", Children: []*CarrierBinding{leaf("a"), leaf("a")}}
	if _, err := cloneCarrierGroup(group); err == nil {
		t.Fatal("duplicate lane names accepted")
	}
	unnamed := &CarrierBinding{Strategy: "bond", Children: []*CarrierBinding{leaf("a"), leaf("")}}
	if _, err := cloneCarrierGroup(unnamed); err == nil {
		t.Fatal("unnamed lane accepted")
	}
	release := carrierRelease(group)
	release()
	release()
	if closed != 2 {
		t.Fatal("release count", closed)
	}
	cyclic := &CarrierBinding{Strategy: "race"}
	cyclic.Children = []*CarrierBinding{cyclic}
	if _, err := cloneCarrierGroup(cyclic); err == nil {
		t.Fatal("cycle accepted")
	}
	carrierRelease(cyclic)()
}
