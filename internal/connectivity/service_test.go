package connectivity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type memoryLedger struct {
	raw  []byte
	fail bool
}

func (s *memoryLedger) Load(context.Context) ([]byte, error) { return bytes.Clone(s.raw), nil }
func (s *memoryLedger) Save(_ context.Context, raw []byte) error {
	if s.fail {
		return ErrStore
	}
	s.raw = bytes.Clone(raw)
	return nil
}
func fixtureService(t *testing.T, store *memoryLedger) *Service {
	t.Helper()
	service, err := NewService(context.Background(), Options{Store: store, ValidateSource: func(context.Context, Selection) error { return nil }, ValidateEndpoint: func(context.Context, Profile, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return service
}
func autoPCPSocket(t *testing.T, store *memoryLedger, port uint16) *memoryPacketConn {
	t.Helper()
	conn := &memoryPacketConn{local: netip.AddrPortFrom(netip.MustParseAddr("10.99.0.10"), port)}
	conn.onWrite = func(raw []byte) error {
		var persisted journal
		if json.Unmarshal(store.raw, &persisted) != nil || len(persisted.Records) != 1 || persisted.Records[0].Lease.State != LeasePreparing {
			t.Fatal("gateway mutation sent before durable preparation")
		}
		record := persisted.Records[0]
		request := mappingRequest{Profile: record.Lease.Profile, Nonce: record.Nonce, Lifetime: uint32(raw[7])}
		conn.responses = append(conn.responses, packetFixture{pcpResponse(request, request.Lifetime, 1000), record.Lease.Profile.Gateway})
		return nil
	}
	return conn
}

func TestLeaseOwnerJournalsThenFencesRenewAndTargetedDelete(t *testing.T) {
	store := &memoryLedger{}
	service := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	lease, err := service.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket)
	if err != nil || lease.State != LeaseActive || lease.PeerVerified {
		t.Fatal(lease, err)
	}
	old := lease.Handle
	lease, err = service.Renew(context.Background(), old, socket)
	if err != nil || lease.Handle.Fence <= old.Fence {
		t.Fatal(lease, err)
	}
	writes := len(socket.writes)
	if _, err := service.Remove(context.Background(), old, socket); !errors.Is(err, ErrStale) || len(socket.writes) != writes {
		t.Fatal("old fence emitted deletion", err)
	}
	removed, err := service.Remove(context.Background(), lease.Handle, socket)
	if err != nil || removed.State != LeaseRemoved || socket.closed {
		t.Fatal(removed, err)
	}
	status, err := service.Status(context.Background())
	if err != nil || len(status) != 0 {
		t.Fatal(status, err)
	}
}

func TestLeaseRestartKeepsRecoveryAndRejectsOldOwner(t *testing.T) {
	store := &memoryLedger{}
	first := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	lease, err := first.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket)
	if err != nil {
		t.Fatal(err)
	}
	restarted := fixtureService(t, store)
	status, err := restarted.Status(context.Background())
	if err != nil || len(status) != 1 || status[0].State != LeaseRecovering || status[0].Handle.OwnerGeneration == lease.Handle.OwnerGeneration {
		t.Fatal(status, err)
	}
	writes := len(socket.writes)
	if _, err := restarted.Remove(context.Background(), lease.Handle, socket); !errors.Is(err, ErrStale) || len(socket.writes) != writes {
		t.Fatal("old owner removed a recovered mapping", err)
	}
	if _, err := restarted.Renew(context.Background(), status[0].Handle, socket); !errors.Is(err, ErrUncertain) || len(socket.writes) != writes {
		t.Fatal("restart revived a prior candidate", err)
	}
	if _, err := restarted.Recover(context.Background(), status[0].Handle, socket); err != nil {
		t.Fatal(err)
	}
}

func TestLeaseStoreFailureAndTimeoutCannotClaimSuccess(t *testing.T) {
	store := &memoryLedger{}
	service := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	store.fail = true
	if _, err := service.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket); !errors.Is(err, ErrStore) || len(socket.writes) != 0 {
		t.Fatal("failed journal still emitted a gateway operation", err)
	}
	store = &memoryLedger{}
	service = fixtureService(t, store)
	socket = &memoryPacketConn{local: netip.MustParseAddrPort("10.99.0.10:40000")}
	lease, err := service.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket)
	if !errors.Is(err, ErrUncertain) || lease.State != LeaseUncertain || lease.PeerVerified || len(socket.writes) > 4 {
		t.Fatal("timeout was treated as success or unbounded", lease, err)
	}
	status, err := service.Status(context.Background())
	if err != nil || len(status) != 1 || status[0].State != LeaseUncertain {
		t.Fatal("uncertain mutation was forgotten", status, err)
	}
}

func TestPublicLeaseOmitsOwnershipMaterial(t *testing.T) {
	store := &memoryLedger{}
	service := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	lease, err := service.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(lease)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "nonce") || strings.Contains(string(raw), "ownership") {
		t.Fatal("public status leaked mapping ownership material")
	}
	record := service.records[lease.Handle.ID]
	record.Lease.ExpiresAt = time.Now().Add(-time.Second)
	record.Lease.GatewayExpiresAt = time.Now().Add(-time.Second)
	service.records[lease.Handle.ID] = record
	if err := service.Expire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Renew(context.Background(), lease.Handle, socket); !errors.Is(err, ErrStale) {
		t.Fatal("expired lease was refreshed", err)
	}
}

func TestRecoveredPCPCleanupDoesNotReactivateRetiredInbound(t *testing.T) {
	store := &memoryLedger{}
	first := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	if _, err := first.Add(context.Background(), "lease-one", fixtureProfile(PCP), "retired-inbound-generation", socket); err != nil {
		t.Fatal(err)
	}
	activeChecks := 0
	restarted, err := NewService(context.Background(), Options{Store: store, ValidateSource: func(context.Context, Selection) error { return nil }, ValidateEndpoint: func(context.Context, Profile, string) error { activeChecks++; return ErrStale }})
	if err != nil {
		t.Fatal(err)
	}
	leases, err := restarted.Status(context.Background())
	if err != nil || len(leases) != 1 {
		t.Fatal(leases, err)
	}
	if _, err := restarted.Renew(context.Background(), leases[0].Handle, socket); err == nil {
		t.Fatal("retired generation regained active mapping permission")
	}
	before := activeChecks
	removed, err := restarted.Recover(context.Background(), leases[0].Handle, socket)
	if err != nil || removed.State != LeaseRemoved || activeChecks != before {
		t.Fatal("exact PCP cleanup depended on reactivating retired inbound", removed, err)
	}
}

func TestRecoveredNATPMPNeedsSeparateExclusiveEndpointProof(t *testing.T) {
	store := &memoryLedger{}
	first := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	lease, err := first.Add(context.Background(), "lease-one", fixtureProfile(PCP), "retired-inbound-generation", socket)
	if err != nil {
		t.Fatal(err)
	}
	var recorded journal
	if json.Unmarshal(store.raw, &recorded) != nil {
		t.Fatal("fixture journal")
	}
	recorded.Records[0].Lease.Profile.Protocol = NATPMP
	store.raw, err = json.Marshal(recorded)
	if err != nil {
		t.Fatal(err)
	}
	restarted := fixtureService(t, store)
	leases, err := restarted.Status(context.Background())
	if err != nil || len(leases) != 1 {
		t.Fatal(err)
	}
	writes := len(socket.writes)
	if _, err := restarted.Recover(context.Background(), leases[0].Handle, socket); !errors.Is(err, ErrUnsupported) || len(socket.writes) != writes {
		t.Fatal("nonce-less recovered mapping was deleted without fresh exclusive endpoint proof", err)
	}
	record := restarted.records[lease.Handle.ID]
	record.Lease.GatewayExpiresAt = time.Now().Add(-time.Second)
	restarted.records[lease.Handle.ID] = record
	if err := restarted.Expire(context.Background()); err != nil {
		t.Fatal(err)
	}
	leases, err = restarted.Status(context.Background())
	if err != nil || len(leases) != 0 {
		t.Fatal("known gateway expiry did not release unrecoverable NAT-PMP journal", leases, err)
	}
}

func TestPreparedRenewNeverExpiresAtPreviousAcknowledgedDeadline(t *testing.T) {
	store := &memoryLedger{}
	service := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	lease, err := service.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket)
	if err != nil {
		t.Fatal(err)
	}
	record := service.records[lease.Handle.ID]
	record.Lease.GatewayExpiresAt = time.Now().Add(-time.Second)
	if err := service.prepare(context.Background(), &record, socket, true); err != nil {
		t.Fatal(err)
	}
	if record.LifetimeKnown {
		t.Fatal("pending renewal retained a definite prior lifetime")
	}
	restarted := fixtureService(t, store)
	if err := restarted.Expire(context.Background()); err != nil {
		t.Fatal(err)
	}
	leases, err := restarted.Status(context.Background())
	if err != nil || len(leases) != 1 || leases[0].State != LeaseRecovering {
		t.Fatal("uncertain renewal was forgotten at the old expiry", leases, err)
	}
}

func TestValidateJournalIsPureAndRejectsCorruptOwnership(t *testing.T) {
	store := &memoryLedger{}
	service := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	if _, err := service.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket); err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(store.raw)
	if err := ValidateJournal(store.raw); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(store.raw, original) {
		t.Fatal("backup validation rewrote owner generation")
	}
	for name, mutate := range map[string]func(*journal){
		"owner":                func(j *journal) { j.Records[0].Ownership = "public-description" },
		"missing-pcp-nonce":    func(j *journal) { j.Records[0].Nonce = [12]byte{} },
		"duplicate-id":         func(j *journal) { j.Records = append(j.Records, j.Records[0]) },
		"published":            func(j *journal) { j.Records[0].Lease.PeerVerified = true },
		"unbounded-expiry":     func(j *journal) { j.Records[0].Lease.GatewayExpiresAt = time.Time{} },
		"wrong-control-source": func(j *journal) { j.Records[0].LastControl = netip.MustParseAddrPort("10.99.0.11:40000") },
	} {
		t.Run(name, func(t *testing.T) {
			var j journal
			if json.Unmarshal(original, &j) != nil {
				t.Fatal("fixture")
			}
			mutate(&j)
			raw, err := json.Marshal(j)
			if err != nil {
				t.Fatal(err)
			}
			if !errors.Is(ValidateJournal(raw), ErrStore) {
				t.Fatal("corrupt private journal accepted")
			}
		})
	}
	duplicate := bytes.Replace(original, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	if !errors.Is(ValidateJournal(duplicate), ErrStore) {
		t.Fatal("duplicate private journal field accepted")
	}
}

func TestInvalidationWithdrawsPermissionButKeepsExactCleanup(t *testing.T) {
	store := &memoryLedger{}
	service := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	lease, err := service.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket)
	if err != nil {
		t.Fatal(err)
	}
	writes := len(socket.writes)
	invalidated, err := service.Invalidate(context.Background(), lease.Handle)
	if err != nil || invalidated.State != LeaseUncertain || invalidated.Handle.Fence <= lease.Handle.Fence || len(socket.writes) != writes {
		t.Fatal("local invalidation did not fence/withdraw without traffic", invalidated, err)
	}
	if !service.records[lease.Handle.ID].LifetimeKnown {
		t.Fatal("pure invalidation lost confirmed lifetime evidence")
	}
	if _, err := service.Renew(context.Background(), invalidated.Handle, socket); !errors.Is(err, ErrUncertain) {
		t.Fatal("invalidated mapping became active again", err)
	}
	service.options.ValidateEndpoint = func(context.Context, Profile, string) error { return ErrStale }
	if _, err := service.Remove(context.Background(), invalidated.Handle, socket); err != nil {
		t.Fatal("cleanup depended on revoked create permission", err)
	}
}

func TestLostDeleteAcknowledgmentPreservesKnownLeaseUpperBound(t *testing.T) {
	store := &memoryLedger{}
	service := fixtureService(t, store)
	socket := autoPCPSocket(t, store, 40000)
	lease, err := service.Add(context.Background(), "lease-one", fixtureProfile(PCP), "inbound-generation", socket)
	if err != nil {
		t.Fatal(err)
	}
	socket.onWrite = nil
	failed, err := service.Remove(context.Background(), lease.Handle, socket)
	if !errors.Is(err, ErrUncertain) || failed.State != LeaseUncertain {
		t.Fatal(failed, err)
	}
	record := service.records[lease.Handle.ID]
	if !record.LifetimeKnown || !record.Lease.GatewayExpiresAt.Equal(lease.GatewayExpiresAt) {
		t.Fatal("delete timeout lost an upper bound it could not extend")
	}
	if err := ValidateJournal(store.raw); err != nil {
		t.Fatal(err)
	}
	views, err := RecoveryLeases(store.raw, lease.GatewayExpiresAt.Add(time.Second))
	if err != nil || len(views) != 0 {
		t.Fatal("known expired delete uncertainty kept tuple reserved forever", views, err)
	}
}
