package dataplane

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
	xnet "github.com/xtls/xray-core/common/net"
)

func storedRoutePlanes(t *testing.T) (*Plane, *Plane, configstore.Config) {
	t.Helper()
	aSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{81}, 32))
	aRoot, _ := identity.FromSeed(aSeed)
	bSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{82}, 32))
	bRoot, _ := identity.FromSeed(bSeed)
	carrier := reserveAddress(t)
	b := terminalConfig(carrier)
	grant := b.NodeEgressGrants[b.Peers[0].NodeID]
	b.NodeEgressGrants = map[string]configstore.NodeEgressGrant{}
	grant.SourceNodeID = aRoot.NodeID().String()
	if err := configstore.PutNodeEgressGrant(b.NodeEgressGrants, grant); err != nil {
		t.Fatal(err)
	}
	grant.Network = "udp"
	if err := configstore.PutNodeEgressGrant(b.NodeEgressGrants, grant); err != nil {
		t.Fatal(err)
	}
	b.Node.NodeID, b.Node.PublicKey = bRoot.NodeID().String(), bRoot.Public().PublicKey
	b.Peers[0].NodeID = aRoot.NodeID().String()
	a := entryConfig(reserveAddress(t), carrier)
	a.Node.NodeID, a.Node.PublicKey = aRoot.NodeID().String(), aRoot.Public().PublicKey
	a.Peers[0].NodeID = bRoot.NodeID().String()
	in := nativeTestInbound("route-user", "socks", a.NodeInbound[0].Listen, map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"})
	in.ExitPeer = "B"
	a.NodeInbound = []configstore.InboundConfig{in}
	terminal, err := Start(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, terminal) })
	entry, err := Start(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, entry) })
	return entry, terminal, a
}

func bindTestIntent(t *testing.T, cfg configstore.Config, networks []string) configstore.Config {
	t.Helper()
	intent := configstore.RouteIntent{Version: 1, ID: "saved-route", Name: "Saved direct route", Enabled: true, TerminalNodeID: cfg.Peers[0].NodeID, Locator: cfg.Peers[0].GatewayAddr, SourceIP: "127.0.0.1", Networks: networks, Strategy: route.StrategySelector}
	next, err := configstore.PutRouteIntent(cfg, intent)
	if err != nil {
		t.Fatal(err)
	}
	next, err = configstore.BindRouteIntent(next, configstore.EffectiveInboundID(cfg.NodeInbound[0]), intent.ID)
	if err != nil {
		t.Fatal(err)
	}
	next.Revision++
	return next
}

func TestStoredRouteRealSessionsRetainLocatorThenRevoke(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			entry, terminal, cfg := storedRoutePlanes(t)
			cfg = bindTestIntent(t, cfg, []string{"tcp", "udp"})
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := entry.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			request := meshPacketRequest(cfg, "127.0.0.1", 1)
			var exchange func([]byte) error
			var closeSession func() error
			if network == "tcp" {
				target, err := xnet.ParseDestination("tcp:" + startEchoOrigin(t))
				if err != nil {
					t.Fatal(err)
				}
				request.Target = target
				stream, err := entry.Dial(ctx, request)
				if err != nil {
					t.Fatal(err)
				}
				closeSession = stream.Close
				exchange = func(payload []byte) error {
					_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := stream.Write(payload); err != nil {
						return err
					}
					got := make([]byte, len(payload))
					_, err := io.ReadFull(stream, got)
					if err == nil && !bytes.Equal(got, payload) {
						return io.ErrUnexpectedEOF
					}
					return err
				}
			} else {
				origin, _ := meshPacketOrigin(t)
				remote := origin.LocalAddr().(*net.UDPAddr)
				request = meshPacketRequest(cfg, remote.IP.String(), remote.Port)
				packet, err := entry.DialPacket(ctx, request)
				if err != nil {
					t.Fatal(err)
				}
				closeSession = packet.Close
				exchange = func(payload []byte) error {
					_ = packet.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := packet.WriteTo(payload, nil); err != nil {
						return err
					}
					got := make([]byte, len(payload)+1)
					n, _, err := packet.ReadFrom(got)
					if err == nil && !bytes.Equal(got[:n], payload) {
						return io.ErrUnexpectedEOF
					}
					return err
				}
			}
			defer closeSession()
			if err := exchange([]byte("original-persisted-path")); err != nil {
				t.Fatal(err)
			}
			first := entry.DirectRouteStatus("saved-route")
			if len(first.PublishedBindings) != 1 || first.ActiveSessions != 1 || first.PublishedBindings[0].Assurance != "xray_bearer" {
				t.Fatal("missing exact applied route", first)
			}
			changed := cfg.RouteIntents["saved-route"]
			changed.Locator = reserveAddress(t)
			var err error
			cfg, err = configstore.PutRouteIntent(cfg, changed)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Revision++
			if err = entry.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			second := entry.DirectRouteStatus("saved-route")
			if second.PublishedBindings[0].DescriptorDigest == first.PublishedBindings[0].DescriptorDigest || second.OutboundGeneration == first.OutboundGeneration || second.ActiveSessions != 1 {
				t.Fatal("new descriptor lost pinned old session", second)
			}
			terminal.carrierMu.Lock()
			old := map[*closeObservedConn]bool{}
			for c := range terminal.activeCarriers {
				old[c] = true
			}
			terminal.carrierMu.Unlock()
			if len(old) == 0 {
				t.Fatal("no physical carrier")
			}
			terminal.revokeRuntimeCarriers(terminal.currentRendr())
			deadline := time.Now().Add(5 * time.Second)
			for {
				terminal.carrierMu.Lock()
				recovered := false
				for c := range terminal.activeCarriers {
					if !old[c] {
						recovered = true
					}
				}
				terminal.carrierMu.Unlock()
				if recovered {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("old route failed immutable carrier recovery")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err = exchange([]byte("recovered-old-locator")); err != nil {
				t.Fatal(err)
			}
			fresh, cancelFresh := context.WithTimeout(ctx, 250*time.Millisecond)
			if network == "tcp" {
				c, err := entry.Dial(fresh, request)
				if err == nil {
					_ = c.Close()
					t.Fatal("new session ignored updated locator")
				}
			} else {
				c, err := entry.DialPacket(fresh, request)
				if err == nil {
					_ = c.Close()
					t.Fatal("new packet session ignored updated locator")
				}
			}
			cancelFresh()
			cfg, err = configstore.SetRouteIntentEnabled(cfg, "saved-route", false)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Revision++
			if err = entry.Apply(ctx, cfg); err != nil {
				t.Fatal("disable failed to join route sessions", err)
			}
			if err = exchange([]byte("must-not-leave-disabled-route")); err == nil {
				t.Fatal("disabled route retained application flow")
			}
			if status := entry.DirectRouteStatus("saved-route"); len(status.PublishedBindings) != 0 || status.ActiveSessions != 0 {
				t.Fatal("disabled route still published", status)
			}
		})
	}
}

func TestStoredRouteRejectsPacketOutsideConfiguredNetwork(t *testing.T) {
	entry, terminal, cfg := storedRoutePlanes(t)
	cfg = bindTestIntent(t, cfg, []string{"tcp"})
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	before := terminal.Status().Rendr.TotalAccepted
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if conn, err := entry.DialPacket(ctx, meshPacketRequest(cfg, "127.0.0.1", 1234)); err == nil {
		_ = conn.Close()
		t.Fatal("tcp-only route admitted UDP")
	}
	if terminal.Status().Rendr.TotalAccepted != before {
		t.Fatal("unsupported network reached terminal")
	}
}

func TestStoredRouteWireGuardPreservesActualListenerIdentity(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			entry, _, cfg := storedRoutePlanes(t)
			origin := startEchoOrigin(t)
			if network == "udp" {
				socket, _ := meshPacketOrigin(t)
				origin = socket.LocalAddr().String()
			}
			fixture := meshProtocolConfig(t, "wireguard", "route-wg", reserveAddress(t), origin, nil)
			fixture.inbound.ExitPeer = "B"
			cfg.NodeInbound = []configstore.InboundConfig{fixture.inbound}
			cfg = bindTestIntent(t, cfg, []string{"tcp", "udp"})
			if err := entry.Apply(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			if err := meshProtocolExchange(t, fixture, network, origin, false, 3*time.Second, []byte("wireguard through stored route")); err != nil {
				t.Fatal("real native WireGuard request lost managed listener binding", err)
			}
		})
	}
}
