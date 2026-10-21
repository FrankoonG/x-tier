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

func TestCarrierGroupsUseRealVerifiedRuntimeAndPreservePayload(t *testing.T) {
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
			first := newSecureAdapterFixture(t, ctx)
			second := replacementSecureAdapterFixture(t, ctx, first)
			expected := terminalRuntimeID(t, target)
			group := &CarrierBinding{Strategy: strategy}
			for index, pair := range []*secureAdapterFixture{first, second} {
				binding, _, _ := terminalBinding(t, ctx, target, pair, expected, expected)
				binding.Name = []string{"primary", "secondary"}[index]
				group.Children = append(group.Children, binding)
			}
			// A peak group without peak targets compiles to a selector, as
			// in Rendr v1; peak targets fail closed (see below).
			conn, err := origin.DialWithCarrier(ctx, "verified-group", destinationFromAddr(t, echo.Addr().String()), group)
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
func TestCarrierGroupRejectsMixedRuntimeCyclesAndReleasesOnce(t *testing.T) {
	var a, b [16]byte
	a[0] = 1
	b[0] = 2
	closed := 0
	leaf := func(name string, id [16]byte) *CarrierBinding {
		return &CarrierBinding{Name: name, ExpectedRuntime: id, Dial: func(context.Context) (net.Conn, error) { t.Fatal("invalid group dialed"); return nil, nil }, Release: func() error { closed++; return nil }}
	}
	group := &CarrierBinding{Strategy: "bond", Children: []*CarrierBinding{leaf("a", a), leaf("b", b)}}
	if _, err := cloneCarrierGroup(group); err == nil {
		t.Fatal("mixed terminal accepted")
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
