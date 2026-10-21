package circuit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
)

const MaxWire = 16 << 10
const ClockSkew = time.Second

var ErrManifest = errors.New("circuit: invalid or unauthorized immutable manifest")
var ErrReplay = errors.New("circuit: replay or unavailable durable admission")

type Manifest struct {
	Version    uint32                `json:"version"`
	BookID     string                `json:"book_id"`
	Origin     identity.NodeID       `json:"origin_node_id"`
	Path       configstore.RoutePath `json:"path"`
	Endpoint   string                `json:"endpoint_kind"`
	Service    string                `json:"terminal_service"`
	Checkpoint addressbook.Digest    `json:"book_checkpoint_digest"`
	Descriptor string                `json:"route_intent_digest"`
	RequestID  string                `json:"request_id"`
	Nonce      string                `json:"nonce"`
	IssuedAt   uint64                `json:"issued_at"`
	Deadline   uint64                `json:"deadline"`
}
type Envelope struct {
	Mode     string   `json:"mode"`
	Index    int      `json:"hop_index"`
	Manifest Manifest `json:"manifest"`
	Signed   []byte   `json:"signed_manifest"`
}

func (m Manifest) Bytes() ([]byte, error) {
	if m.Version != 1 || m.Service != "rendr" || (m.Endpoint != "stream" && m.Endpoint != "packet") || len(m.Path.Hops) < 1 || len(m.Path.Hops) > configstore.MaxRouteHops || m.Deadline <= m.IssuedAt || m.Deadline-m.IssuedAt > 60 {
		return nil, ErrManifest
	}
	for _, field := range []struct {
		v string
		n int
	}{{m.BookID, 32}, {string(m.Checkpoint), 32}, {m.Descriptor, 32}, {m.RequestID, 16}, {m.Nonce, 32}, {m.Path.ExpectedRuntime, 16}} {
		raw, err := hex.DecodeString(field.v)
		if err != nil || len(raw) != field.n || hex.EncodeToString(raw) != field.v || bytes.Equal(raw, make([]byte, field.n)) {
			return nil, ErrManifest
		}
	}
	if _, err := identity.ParseNodeID(m.Origin.String()); err != nil {
		return nil, ErrManifest
	}
	seen := map[string]bool{m.Origin.String(): true}
	for _, hop := range m.Path.Hops {
		if _, err := identity.ParseNodeID(hop.NodeID); err != nil || seen[hop.NodeID] || !configstore.ValidInboundID(hop.InboundID) {
			return nil, ErrManifest
		}
		seen[hop.NodeID] = true
		addr, err := netip.ParseAddrPort(hop.Locator)
		if err != nil || addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() || addr.Addr().Is4In6() || addr.Addr().Zone() != "" || addr.String() != hop.Locator {
			return nil, ErrManifest
		}
		if hop.SourceIP != "" {
			source, err := netip.ParseAddr(hop.SourceIP)
			if err != nil || source.IsUnspecified() || source.IsMulticast() || source.Is4In6() || source.Zone() != "" || source.Is4() != addr.Addr().Is4() {
				return nil, ErrManifest
			}
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return addressbook.CanonicalPayload(raw)
}
func (e Envelope) Verify(a *bookstore.NodeSessionAuthority, local, immediate identity.NodeID, inbound string, now time.Time) (Manifest, string, error) {
	m := e.Manifest
	if e.Mode != "relay-v1" || e.Index < 0 || e.Index >= len(m.Path.Hops) || m.Path.Hops[e.Index].NodeID != local.String() || m.Path.Hops[e.Index].InboundID != inbound || m.IssuedAt > uint64(now.Add(ClockSkew).Unix()) || m.Deadline <= uint64(now.Unix()) {
		return Manifest{}, "", ErrManifest
	}
	previous := m.Origin
	if e.Index > 0 {
		previous = identity.NodeID(m.Path.Hops[e.Index-1].NodeID)
	}
	if previous != immediate {
		return Manifest{}, "", ErrManifest
	}
	raw, err := m.Bytes()
	if err != nil {
		return Manifest{}, "", err
	}
	verified, err := a.VerifyRouteManifest(e.Signed, m.Origin, m.Checkpoint, now)
	if err != nil || !bytes.Equal(verified.Payload(), raw) || verified.BookID() != m.BookID || verified.Origin() != m.Origin || verified.ExpiresAt().Unix() != int64(m.Deadline) {
		return Manifest{}, "", ErrManifest
	}
	sum := sha256.Sum256(append([]byte("xtier/circuit-manifest/v1\x00"), e.Signed...))
	return m, hex.EncodeToString(sum[:]), nil
}
