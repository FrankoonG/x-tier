package connectivity

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func hexBytes(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func fixtureProfile(protocol MappingProtocol) Profile {
	ip := netip.MustParseAddr("10.99.0.10")
	return Profile{Enabled: true, TrustedNetwork: true, Protocol: protocol, Transport: UDP, Gateway: netip.MustParseAddrPort("10.99.0.1:5351"), Source: Selection{InterfaceIndex: 7, Address: ip, Generation: strings.Repeat("a", 64)}, Internal: netip.AddrPortFrom(ip, 443), ExternalPort: 8443, LifetimeSeconds: 60, InboundID: "node-entry"}
}

func TestSTUNKnownIPv4XORMappedVector(t *testing.T) {
	// RFC 5769's transaction/address values, with only the XOR-MAPPED-ADDRESS
	// attribute retained. No credential/integrity claim is made by this usage.
	raw := hexBytes(t, "0101000c2112a442b7e7a701bc34d686fa87dfae002000080001a147e112a643")
	var tx TransactionID
	copy(tx[:], raw[8:20])
	mapped, err := ParseBindingResponse(raw, tx, false)
	if err != nil || mapped != netip.MustParseAddrPort("192.0.2.1:32853") {
		t.Fatal(mapped, err)
	}
	for name, mutate := range map[string]func([]byte){
		"cookie":         func(b []byte) { b[4] ^= 1 },
		"transaction":    func(b []byte) { b[8] ^= 1 },
		"length":         func(b []byte) { b[3]++ },
		"method":         func(b []byte) { b[1] = 2 },
		"family":         func(b []byte) { b[25] = 2 },
		"attribute-size": func(b []byte) { b[23] = 20 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Clone(raw)
			mutate(bad)
			if _, err := ParseBindingResponse(bad, tx, false); err == nil {
				t.Fatal("malformed or unrelated response accepted")
			}
		})
	}
	if _, err := ParseBindingResponse(raw, tx, true); !errors.Is(err, ErrUnsupported) {
		t.Fatal("family mismatch accepted", err)
	}
}

func TestSTUNIPv6MappedAddressAndTrailingBounds(t *testing.T) {
	// A literal non-XOR IPv6 MAPPED-ADDRESS fixture also tests 128-bit decoding.
	raw := hexBytes(t, "010100182112a4420102030405060708090a0b0c00010014000214e920010db8000000000000000000000042")
	var tx TransactionID
	copy(tx[:], raw[8:20])
	mapped, err := ParseBindingResponse(raw, tx, true)
	if err != nil || mapped != netip.MustParseAddrPort("[2001:db8::42]:5353") {
		t.Fatal(mapped, err)
	}
	if _, err := ParseBindingResponse(append(raw, 0), tx, true); err == nil {
		t.Fatal("uncommitted trailing byte accepted")
	}
	if _, err := ParseBindingResponse(raw[:len(raw)-1], tx, true); err == nil {
		t.Fatal("truncated IPv6 address accepted")
	}
}

func TestSTUNKnownIPv6XORMappedVector(t *testing.T) {
	// RFC 5769 section 2.3 address/transaction values, without authenticated
	// ICE-only attributes. https://www.rfc-editor.org/rfc/rfc5769.html
	raw := hexBytes(t, "010100182112a442b7e7a701bc34d686fa87dfae002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9")
	var tx TransactionID
	copy(tx[:], raw[8:20])
	mapped, err := ParseBindingResponse(raw, tx, true)
	if err != nil || mapped != netip.MustParseAddrPort("[2001:db8:1234:5678:11:2233:4455:6677]:32853") {
		t.Fatal(mapped, err)
	}
}

func TestNATPMPWireFixturesAndTargetedDelete(t *testing.T) {
	request := mappingRequest{Profile: fixtureProfile(NATPMP), Lifetime: 60}
	want := hexBytes(t, "0001000001bb20fb0000003c")
	if raw := encodeNATPMPMap(request); !bytes.Equal(raw, want) {
		t.Fatalf("wrong RFC6886 request: %x", raw)
	}
	response, err := parseNATPMPMap(hexBytes(t, "008100000000002a01bb20fb0000003c"), request, netip.MustParseAddr("203.0.113.6"))
	if err != nil || response.External != netip.MustParseAddrPort("203.0.113.6:8443") || response.Epoch != 42 || response.Lifetime != 60 {
		t.Fatal(response, err)
	}
	request.External = response.External
	request.Lifetime = 0
	if raw := encodeNATPMPMap(request); !bytes.Equal(raw, hexBytes(t, "0001000001bb000000000000")) {
		t.Fatal("delete did not retain exact internal port or zero external/lifetime")
	}
	if _, err := parseNATPMPMap(hexBytes(t, "008100000000002a01bb000000000000"), request, response.External.Addr()); err != nil {
		t.Fatal(err)
	}
	if _, err := parseNATPMPMap(hexBytes(t, "008100000000002a01bb20fb0000003c"), request, response.External.Addr()); err == nil {
		t.Fatal("stale positive lease acknowledged a delete")
	}
}

func pcpResponse(request mappingRequest, lifetime, epoch uint32) []byte {
	raw := make([]byte, 60)
	raw[0], raw[1] = 2, 0x81
	binary.BigEndian.PutUint32(raw[4:8], lifetime)
	binary.BigEndian.PutUint32(raw[8:12], epoch)
	copy(raw[24:36], request.Nonce[:])
	raw[36] = 17
	binary.BigEndian.PutUint16(raw[40:42], 443)
	binary.BigEndian.PutUint16(raw[42:44], 8443)
	address := netip.MustParseAddr("203.0.113.6").As16()
	copy(raw[44:60], address[:])
	return raw
}

func TestPCPWireLayoutAndNonceProtocolPortMatching(t *testing.T) {
	request := mappingRequest{Profile: fixtureProfile(PCP), Lifetime: 60, Nonce: [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}}
	want := hexBytes(t, "020100000000003c00000000000000000000ffff0a63000a0102030405060708090a0b0c1100000001bb20fb00000000000000000000ffff00000000")
	if raw := encodePCPMap(request); !bytes.Equal(raw, want) {
		t.Fatalf("wrong RFC6887 request: %x", raw)
	}
	raw := pcpResponse(request, 60, 42)
	response, err := parsePCPMap(raw, request)
	if err != nil || response.External != netip.MustParseAddrPort("203.0.113.6:8443") {
		t.Fatal(response, err)
	}
	for _, offset := range []int{24, 36, 40} {
		bad := bytes.Clone(raw)
		bad[offset] ^= 1
		if _, err := parsePCPMap(bad, request); !errors.Is(err, ErrMismatch) {
			t.Fatal("unrelated mapping accepted", offset, err)
		}
	}
	bad := append(bytes.Clone(raw), 1, 0, 0, 0)
	if _, err := parsePCPMap(bad, request); !errors.Is(err, ErrUnsupported) {
		t.Fatal("unknown mandatory option accepted", err)
	}
	request.Lifetime = 0
	request.External = response.External
	deleteRequest := encodePCPMap(request)
	if binary.BigEndian.Uint32(deleteRequest[4:8]) != 0 || binary.BigEndian.Uint16(deleteRequest[40:42]) != 443 || !bytes.Equal(deleteRequest[24:36], request.Nonce[:]) {
		t.Fatal("delete changed exact endpoint or ownership nonce")
	}
}

func TestGatewayEpochRestartAndDrift(t *testing.T) {
	for _, protocol := range []MappingProtocol{PCP, NATPMP} {
		if epochRestarted(protocol, 1000, 1009, 10*time.Second) {
			t.Fatal("allowed clock drift rejected", protocol)
		}
		if !epochRestarted(protocol, 1000, 5, 10*time.Second) {
			t.Fatal("gateway reboot not detected", protocol)
		}
	}
	if !epochRestarted(PCP, 1000, 998, 0) {
		t.Fatal("PCP epoch moved backward more than one second")
	}
}

type packetFixture struct {
	body []byte
	from netip.AddrPort
}
type memoryPacketConn struct {
	local     netip.AddrPort
	responses []packetFixture
	writes    [][]byte
	onWrite   func([]byte) error
	closed    bool
}

func (c *memoryPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if len(c.responses) == 0 {
		return 0, nil, fixtureTimeout{}
	}
	next := c.responses[0]
	c.responses = c.responses[1:]
	return copy(b, next.body), net.UDPAddrFromAddrPort(next.from), nil
}
func (c *memoryPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.writes = append(c.writes, bytes.Clone(b))
	if c.onWrite != nil {
		if err := c.onWrite(b); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}
func (c *memoryPacketConn) Close() error                   { c.closed = true; return nil }
func (c *memoryPacketConn) LocalAddr() net.Addr            { return net.UDPAddrFromAddrPort(c.local) }
func (*memoryPacketConn) SetDeadline(time.Time) error      { return nil }
func (*memoryPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (*memoryPacketConn) SetWriteDeadline(time.Time) error { return nil }

type fixtureTimeout struct{}

func (fixtureTimeout) Error() string   { return "synthetic deadline" }
func (fixtureTimeout) Timeout() bool   { return true }
func (fixtureTimeout) Temporary() bool { return true }

func TestDatagramReplySourceAndPacketBudget(t *testing.T) {
	remote := netip.MustParseAddrPort("10.99.0.1:5351")
	conn := &memoryPacketConn{local: netip.MustParseAddrPort("10.99.0.10:40000"), responses: []packetFixture{{[]byte{1}, netip.MustParseAddrPort("10.99.0.2:5351")}, {[]byte{2}, remote}}}
	called := 0
	_, err := transact(context.Background(), conn, remote, []byte{1}, time.Second, func(raw []byte) (bool, error) { called++; return true, nil })
	if err != nil || called != 1 || conn.closed {
		t.Fatal("wrong source accepted or borrowed socket closed", called, err)
	}
	for range 17 {
		conn.responses = append(conn.responses, packetFixture{[]byte{1}, netip.MustParseAddrPort("10.99.0.2:5351")})
	}
	_, err = transact(context.Background(), conn, remote, []byte{1}, time.Second, func([]byte) (bool, error) { t.Fatal("foreign packet reached parser"); return true, nil })
	if !errors.Is(err, ErrBudget) {
		t.Fatal("response budget was not bounded", err)
	}
}

func TestDefaultInventoryExcludesVirtualAndNonUnderlaySources(t *testing.T) {
	for _, name := range []string{"docker0", "veth0123", "vEthernet (WSL)", "Hyper-V adapter", "xtier-tun", "tun0", "tailscale0", "br-abcd"} {
		if excludedReason(net.Interface{Name: name, Flags: net.FlagUp}, netip.MustParseAddr("10.99.0.10")) == "" {
			t.Fatal("virtual interface published by default", name)
		}
	}
	if excludedReason(net.Interface{Name: "Ethernet", Flags: net.FlagUp}, netip.MustParseAddr("10.99.0.10")) != "" {
		t.Fatal("physical private LAN source excluded")
	}
	for _, address := range []string{"127.0.0.1", "169.254.1.2", "fe80::1", "ff02::1"} {
		if excludedReason(net.Interface{Name: "Ethernet", Flags: net.FlagUp}, netip.MustParseAddr(address)) == "" {
			t.Fatal("nonpublishable address accepted", address)
		}
	}
}
