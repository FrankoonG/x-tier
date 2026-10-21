//go:build linux

package vpn

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/strongswan/govici/vici"
)

func ikeFixture(t *testing.T) (*linuxService, *linuxUser, *vici.Message) {
	t.Helper()
	s := &linuxService{config: configstore.VPNService{Protocol: "ikev2", Listen: "10.99.0.1", LocalID: "vpn.example.test", Auth: "eap-mschapv2"}}
	u := &linuxUser{user: configstore.User{ID: "alice", Username: "alice"}, address: netip.MustParsePrefix("10.99.1.10/32"), ifid: 0x1001}
	m, err := viciMessage(map[string]any{"uniqueid": "42", "version": "2", "state": "ESTABLISHED", "local-host": "10.99.0.1", "local-id": "vpn.example.test", "remote-id": "alice", "remote-eap-id": "alice", "remote-vips": []string{"10.99.1.10"}, "child-sas": map[string]any{"data-1": map[string]any{"state": "INSTALLED", "mode": "TUNNEL", "protocol": "ESP", "reqid": "4097", "if-id-in": "00001001", "if-id-out": "00001001", "remote-ts": []string{"10.99.1.10/32"}}}})
	if err != nil {
		t.Fatal(err)
	}
	return s, u, m
}
func TestIKEAttributionRequiresAuthenticatedPrincipalAndExactKernelBinding(t *testing.T) {
	for _, variant := range []string{"valid", "wrong-eap", "wrong-peer", "not-established", "wrong-vip", "wrong-ifid", "wrong-reqid", "wrong-selector", "transport-mode", "wrong-local"} {
		t.Run(variant, func(t *testing.T) {
			s, u, m := ikeFixture(t)
			children := m.Get("child-sas").(*vici.Message)
			child := children.Get("data-1").(*vici.Message)
			switch variant {
			case "wrong-eap":
				_ = m.Set("remote-eap-id", "bob")
			case "wrong-peer":
				_ = m.Set("remote-id", "bob")
			case "not-established":
				_ = m.Set("state", "CONNECTING")
			case "wrong-vip":
				_ = m.Set("remote-vips", []string{"10.99.1.11"})
			case "wrong-ifid":
				_ = child.Set("if-id-in", "00001002")
			case "wrong-reqid":
				_ = child.Set("reqid", "4098")
			case "wrong-selector":
				_ = child.Set("remote-ts", []string{"10.99.1.0/24"})
			case "transport-mode":
				_ = child.Set("mode", "TRANSPORT")
			case "wrong-local":
				_ = m.Set("local-host", "10.99.0.2")
			}
			_, ok := s.verifyIKE(u, m)
			if ok != (variant == "valid") {
				t.Fatal("incorrect tunnel authority result")
			}
		})
	}
}
func TestPPPHooksDoNotAdoptUnknownInterfaceOrUnownedProcess(t *testing.T) {
	if descendsFrom(1, nil, true) {
		t.Fatal("adopted foreign daemon")
	}
	s := &linuxService{ctx: context.Background(), table: "owned"}
	for _, req := range []hookRequest{{Event: "ip-up", Args: []string{"lo"}}, {Event: "ip-up", Args: []string{"lo", "", "", "10.99.0.1", "10.99.0.2", "foreign"}}} {
		if s.handleHook(req, 1, 1) == nil {
			t.Fatal("unowned hook accepted")
		}
	}
}
func TestRawPacketPolicyRejectsTruncationAndUnmeteredProtocols(t *testing.T) {
	p := make([]byte, 28)
	p[0] = 0x45
	p[9] = 17
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	copy(p[12:16], []byte{10, 99, 1, 10})
	copy(p[16:20], []byte{10, 99, 0, 20})
	if source, _, ok := ipv4Packet(p); !ok || source.String() != "10.99.1.10" {
		t.Fatal("valid UDP IP packet rejected")
	}
	p[9] = 1
	if _, _, ok := ipv4Packet(p); ok {
		t.Fatal("unmetered ICMP admitted")
	}
	p[9] = 17
	if _, _, ok := ipv4Packet(p[:27]); ok {
		t.Fatal("truncated packet admitted")
	}
	if _, _, ok := ipv4Packet(append(p, 0)); ok {
		t.Fatal("overlong packet admitted")
	}
}
func TestPPPSecretEscapingAndPoolReservedAddresses(t *testing.T) {
	if got := pppQuote("one\"two\\three"); got != "\"one\\\"two\\\\three\"" {
		t.Fatal("PPP quote escaping changed", got)
	}
	pool, err := parsePool("10.99.1.1/24")
	if err != nil || pool != "10.99.1.2-10.99.1.254" {
		t.Fatal(pool, err)
	}
	if strings.Contains(shellQuote("a'b"), "'a'b'") {
		t.Fatal("unsafe shell quoting")
	}
	for _, event := range []string{"net-init", "ip-up"} {
		script := pppHookScript("/usr/bin/xtierctl", event)
		if !strings.Contains(script, "kill -KILL \"${PPPD_PID:-$PPID}\"") || !strings.Contains(script, "; then\n exit 0\nfi\nkill") {
			t.Fatal("failed PPP admission can return to IPCP")
		}
	}
}
