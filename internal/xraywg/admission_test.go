package xraywg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	upstream "github.com/xtls/xray-core/proxy/wireguard"
)

type admissionCloser struct{ closed atomic.Int32 }

func (c *admissionCloser) Close() error { c.closed.Add(1); return nil }

func TestInstalledInventoryContainsOnlyDetachedPublicPeerMaterial(t *testing.T) {
	key := append([]byte{9}, make([]byte, 31)...)
	cfg := testDeviceConfig(t)
	cfg.Peers = []*upstream.PeerConfig{{PublicKey: hex.EncodeToString(key), PreSharedKey: hex.EncodeToString(append([]byte{8}, make([]byte, 31)...)), AllowedIps: []string{"10.99.0.10/32"}}}
	peers, err := installedPeers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].PublicKey != base64.StdEncoding.EncodeToString(key) {
		t.Fatal("installed public key changed")
	}
	peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.99.0.99/32")
	if cfg.Peers[0].AllowedIps[0] != "10.99.0.10/32" {
		t.Fatal("observer inventory mutates installed configuration")
	}
}

func TestDeviceObserverClosesWithExactDeviceGeneration(t *testing.T) {
	closer := new(admissionCloser)
	var observed context.Context
	calls := 0
	type proofKey struct{}
	proof := new(int)
	ctx := WithDeviceObserver(context.WithValue(context.Background(), proofKey{}, proof), func(bound context.Context, tag string, peers []AuthenticatedPeer) (FlowAuthorizer, io.Closer, error) {
		calls++
		observed = bound
		if bound.Value(proofKey{}) != proof {
			return nil, nil, errors.New("owning runtime proof lost")
		}
		if tag != "managed-entry" || len(peers) != 0 {
			return nil, nil, errors.New("wrong device")
		}
		return func(context.Context, netip.Addr) (string, error) { return "alice", nil }, closer, nil
	})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "managed-entry"})
	instance, err := core.NewWithContext(ctx, &core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})}})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	envelope, err := Wrap(testDeviceConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	object, err := core.CreateObject(instance, envelope)
	if err != nil {
		t.Fatal(err)
	}
	server := object.(*Server)
	if calls != 1 || server.authorize == nil || observed == nil || observed.Err() != nil {
		t.Fatal("observer not bound before admission")
	}
	_ = server.Close()
	_ = server.Close()
	if closer.closed.Load() != 1 || observed.Err() == nil {
		t.Fatal("device generation did not close admission exactly once")
	}
}

func TestDeviceObserverCannotFailOpenOnMissingOwner(t *testing.T) {
	ctx := WithDeviceObserver(context.Background(), func(context.Context, string, []AuthenticatedPeer) (FlowAuthorizer, io.Closer, error) {
		return func(context.Context, netip.Addr) (string, error) { return "alice", nil }, nil, nil
	})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "managed-entry"})
	instance, err := core.NewWithContext(ctx, &core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})}})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	envelope, err := Wrap(testDeviceConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	object, err := core.CreateObject(instance, envelope)
	if err == nil {
		_ = object.(*Server).Close()
		t.Fatal("authorizer without generation owner accepted")
	}
}
