package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/connectivitystate"
)

func TestMappingTupleGuardRequiresExactProtectedOwner(t *testing.T) {
	_, cfg, profile, _ := connectivityReviewFixture(t)
	lease := connectivity.Lease{Profile: profile}
	if err := validateMappingTuples(cfg, []connectivity.Lease{lease}); err != nil {
		t.Fatal("same protected owner was blocked", err)
	}
	for name, change := range map[string]func(*configstore.InboundConfig){
		"different-owner":    func(in *configstore.InboundConfig) { in.ID = "replacement" },
		"user":               func(in *configstore.InboundConfig) { in.Purpose = "user" },
		"no-tls":             func(in *configstore.InboundConfig) { in.CertificateID = "" },
		"different-protocol": func(in *configstore.InboundConfig) { in.Protocol = "http" },
		"ipv6-wildcard":      func(in *configstore.InboundConfig) { in.ID = "replacement"; in.Listen = "[::]:443" },
		"ephemeral-wildcard": func(in *configstore.InboundConfig) { in.ID = "replacement"; in.Listen = "0.0.0.0:0" },
		"hostname":           func(in *configstore.InboundConfig) { in.ID = "replacement"; in.Listen = "localhost:443" },
	} {
		t.Run(name, func(t *testing.T) {
			next := cfg
			next.NodeInbound = append([]configstore.InboundConfig(nil), cfg.NodeInbound...)
			change(&next.NodeInbound[0])
			if !errors.Is(validateMappingTuples(next, []connectivity.Lease{lease}), ErrMappingTupleReserved) {
				t.Fatal("unresolved mapping allowed unproven listener reuse")
			}
		})
	}
	for _, listen := range []string{"10.99.0.11:443", "0.0.0.0:4443", "[2001:db8::1]:443"} {
		next := cfg
		next.NodeInbound = []configstore.InboundConfig{{ID: "other-owner", Protocol: "http", Purpose: "user", Enabled: true, Listen: listen}}
		if err := validateMappingTuples(next, []connectivity.Lease{lease}); err != nil {
			t.Fatal("nonoverlapping listener blocked", listen, err)
		}
	}
	removed := cfg
	removed.NodeInbound = nil
	if err := validateMappingTuples(removed, []connectivity.Lease{lease}); err != nil {
		t.Fatal("safe listener removal blocked", err)
	}
	removed.NodeInbound = []configstore.InboundConfig{{ID: "future-user", Protocol: "http", Purpose: "user", Enabled: true, Listen: profile.Internal.String()}}
	if !errors.Is(validateMappingTuples(removed, []connectivity.Lease{lease}), ErrMappingTupleReserved) {
		t.Fatal("removed listener freed unresolved tuple for future reuse")
	}
}

// This fixture mirrors the private journal's field order only to construct a
// persisted crash record without sending gateway traffic. Public readback never
// returns the nonce or ownership marker below.
func mappingTransitionJournal(t *testing.T, profile connectivity.Profile, known bool, expires time.Time) []byte {
	t.Helper()
	created := expires.Add(-time.Minute)
	lease := connectivity.Lease{Handle: connectivity.Handle{ID: "lease-one", OwnerGeneration: strings.Repeat("b", 32), Fence: 1}, Profile: profile, InboundGeneration: "retired-handler", State: connectivity.LeaseUncertain, External: netip.MustParseAddrPort("203.0.113.6:443"), CreatedAt: created, UpdatedAt: created.Add(time.Second), ExpiresAt: expires.Add(-time.Second), GatewayExpiresAt: expires, RenewAfter: created.Add(30 * time.Second)}
	type record struct {
		Lease           connectivity.Lease `json:"lease"`
		Nonce           [12]byte           `json:"nonce"`
		Ownership       string             `json:"ownership"`
		Epoch           uint32             `json:"epoch"`
		EpochObservedAt time.Time          `json:"epoch_observed_at"`
		LastControl     netip.AddrPort     `json:"last_control"`
		LifetimeKnown   bool               `json:"lifetime_known"`
	}
	raw, err := json.Marshal(struct {
		Version uint32   `json:"version"`
		Records []record `json:"records"`
	}{1, []record{{Lease: lease, Nonce: [12]byte{1}, Ownership: strings.Repeat("c", 32), Epoch: 100, EpochObservedAt: created.Add(time.Second), LastControl: netip.AddrPortFrom(profile.Source.Address, 40000), LifetimeKnown: known}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := connectivity.ValidateJournal(raw); err != nil {
		t.Fatal("invalid review journal fixture", err)
	}
	return raw
}

func TestMappingStartupAndAdminListenersHonorPersistedUnknownTuple(t *testing.T) {
	d, cfg, profile, _ := connectivityReviewFixture(t)
	store := connectivitystate.Store{State: d.stateStore}
	raw := mappingTransitionJournal(t, profile, false, time.Now().UTC().Add(-time.Minute))
	if err := store.Save(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMappingStartup(context.Background(), d.stateStore, cfg); err != nil {
		t.Fatal("protected original owner rejected", err)
	}
	cfg.NodeInbound = nil
	if err := ValidateMappingStartup(context.Background(), d.stateStore, cfg); err != nil {
		t.Fatal("listener removal rejected", err)
	}
	cfg.NodeInbound = []configstore.InboundConfig{{ID: "replacement-user", Protocol: "http", Purpose: "user", Enabled: true, Listen: "[::]:443"}}
	if !errors.Is(ValidateMappingStartup(context.Background(), d.stateStore, cfg), ErrMappingTupleReserved) {
		t.Fatal("expired-looking uncertain journal let startup reuse mapped port")
	}
	if !errors.Is(ValidateMappingListeners(context.Background(), d.stateStore, "0.0.0.0:443"), ErrMappingTupleReserved) {
		t.Fatal("Web/control wildcard reused unresolved mapping")
	}
	if err := ValidateMappingListeners(context.Background(), d.stateStore, "127.0.0.1:443"); err != nil {
		t.Fatal("nonoverlapping loopback control blocked", err)
	}
	if err := store.Save(context.Background(), mappingTransitionJournal(t, profile, true, time.Now().UTC().Add(-time.Minute))); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMappingStartup(context.Background(), d.stateStore, cfg); err != nil {
		t.Fatal("acknowledged expired gateway tuple remained reserved", err)
	}
}

func TestMappingApplyGuardUsesJournalWhenNoRuntimeOwnerAvailable(t *testing.T) {
	d, cfg, profile, _ := connectivityReviewFixture(t)
	if err := (connectivitystate.Store{State: d.stateStore}).Save(context.Background(), mappingTransitionJournal(t, profile, false, time.Now().UTC().Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	cfg.NodeInbound[0].CertificateID = ""
	d.applyPersistMu.Lock()
	err := d.prepareMappingApply(context.Background(), cfg)
	d.applyPersistMu.Unlock()
	if !errors.Is(err, ErrMappingTupleReserved) {
		t.Fatal("reload without active owner reused an unresolved tuple", err)
	}
}
