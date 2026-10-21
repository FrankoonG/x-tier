package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// This plane supplies observations only. None of these review cases start a
// listener, gateway fixture, daemon background worker, or runtime integration.
type connectivityReviewPlane struct {
	status           dataplane.Status
	generation       string
	beforeGeneration func()
}

func (p *connectivityReviewPlane) Close() error                                    { return nil }
func (p *connectivityReviewPlane) Apply(context.Context, configstore.Config) error { return nil }
func (p *connectivityReviewPlane) Status() dataplane.Status                        { return p.status }
func (p *connectivityReviewPlane) NodeInboundGeneration(context.Context, string) (string, error) {
	if p.beforeGeneration != nil {
		p.beforeGeneration()
	}
	return p.generation, nil
}

func connectivityReviewFixture(t *testing.T) (*Daemon, configstore.Config, connectivity.Profile, *connectivityReviewPlane) {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	p := connectivity.Profile{Enabled: true, TrustedNetwork: true, Protocol: connectivity.PCP, Transport: connectivity.TCP, Gateway: netip.MustParseAddrPort("10.99.0.1:5351"), Source: connectivity.Selection{InterfaceIndex: 7, Address: netip.MustParseAddr("10.99.0.10"), Generation: strings.Repeat("a", 64)}, Internal: netip.MustParseAddrPort("10.99.0.10:443"), ExternalPort: 443, LifetimeSeconds: 60, InboundID: "mapping-node"}
	cfg := configstore.DefaultConfig()
	cfg.Revision = 7
	cfg.NodeInbound = []configstore.InboundConfig{{ID: p.InboundID, Protocol: "vless", Purpose: "node", Listen: "0.0.0.0:443", Enabled: true, CertificateID: "mapping-fixture"}}
	cfg.Connectivity = map[string]connectivity.Profile{"wan": p}
	// Only config syntax is needed for this boundary test. Runtime certificate
	// validation belongs to the actual plane, represented here by its observation.
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateConfigExclusive(raw); err != nil {
		t.Fatal(err)
	}
	// A current-schema config is only loadable with its companion peer
	// credential ledger (fail-closed since the ledger recovery work), which
	// SaveStore would publish but whose full validation this fixture skips.
	if err := store.CreateExclusive(statestore.PeerCredentialQuarantineLedger, []byte(`{"version":1,"quarantines":[]}`)); err != nil {
		t.Fatal(err)
	}
	cfg, err = configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := configstore.ContentDigest(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plane := &connectivityReviewPlane{status: dataplane.Status{State: "running", AppliedRevision: cfg.Revision, AttemptedRevision: cfg.Revision, AppliedDigest: digest, AttemptedDigest: digest, ObservationFresh: true, ObservedAt: time.Now().UTC()}, generation: "instance-one/inbound-one"}
	plane.status.Rendr.State = "running"
	d := &Daemon{stateStore: store, plane: plane, bootID: "boot-one", ctx: context.Background()}
	return d, cfg, p, plane
}

func writeConnectivityReviewConfig(t *testing.T, d *Daemon, cfg configstore.Config) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.stateStore.ReplaceConfig(raw); err != nil {
		t.Fatal(err)
	}
}

func TestMappingReviewRejectsSameRevisionDifferentAppliedContent(t *testing.T) {
	d, cfg, profile, plane := connectivityReviewFixture(t)
	if _, err := d.mappingGeneration(context.Background(), profile); err != nil {
		t.Fatal("valid current fixture rejected", err)
	}
	cfg.Node.DisplayName = "changed without runtime publication"
	writeConnectivityReviewConfig(t, d, cfg)
	if plane.status.AppliedRevision != cfg.Revision {
		t.Fatal("fixture changed revision")
	}
	if generation, err := d.mappingGeneration(context.Background(), profile); !errors.Is(err, connectivity.ErrStale) || generation != "" {
		t.Fatal("same revision with different unapplied content authorized a gateway mapping", generation, err)
	}
}

func TestMappingReviewRejectsRetiredProfileEvenWithCurrentInbound(t *testing.T) {
	for _, change := range []string{"removed", "disabled", "untrusted"} {
		t.Run(change, func(t *testing.T) {
			d, cfg, profile, plane := connectivityReviewFixture(t)
			generation, err := d.mappingGeneration(context.Background(), profile)
			if err != nil {
				t.Fatal(err)
			}
			next := profile
			switch change {
			case "removed":
				delete(cfg.Connectivity, "wan")
			case "disabled":
				next.Enabled = false
				cfg.Connectivity["wan"] = next
			case "untrusted":
				next.TrustedNetwork = false
				cfg.Connectivity["wan"] = next
			}
			cfg.Revision++
			writeConnectivityReviewConfig(t, d, cfg)
			digest, err := configstore.ContentDigest(cfg)
			if err != nil {
				t.Fatal(err)
			}
			plane.status.AppliedRevision = cfg.Revision
			plane.status.AppliedDigest = digest
			if err := d.validateMappingEndpoint(context.Background(), profile, generation); err == nil {
				t.Fatal("retired profile retained create/renew permission because its inbound remained current")
			}
		})
	}
}

func TestMappingReviewRechecksGenerationObservationAfterConfigChange(t *testing.T) {
	d, cfg, profile, plane := connectivityReviewFixture(t)
	plane.beforeGeneration = func() {
		delete(cfg.Connectivity, "wan")
		cfg.Revision++
		writeConnectivityReviewConfig(t, d, cfg)
		digest, err := configstore.ContentDigest(cfg)
		if err != nil {
			t.Fatal(err)
		}
		plane.status.AppliedRevision = cfg.Revision
		plane.status.AppliedDigest = digest
		plane.beforeGeneration = nil
	}
	if generation, err := d.mappingGeneration(context.Background(), profile); err == nil || generation != "" {
		t.Fatal("profile revoked during actual runtime observation was accepted", generation, err)
	}
}
