package connectivity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"time"
)

type LeaseState string

const (
	LeasePreparing  LeaseState = "preparing"
	LeaseActive     LeaseState = "active"
	LeaseUncertain  LeaseState = "uncertain"
	LeaseRecovering LeaseState = "recovery_required"
	LeaseExpired    LeaseState = "expired"
	LeaseRemoved    LeaseState = "removed"
)

type Handle struct {
	ID              string `json:"id"`
	OwnerGeneration string `json:"owner_generation"`
	Fence           uint64 `json:"fence"`
}
type Lease struct {
	Handle            Handle         `json:"handle"`
	Profile           Profile        `json:"profile"`
	InboundGeneration string         `json:"inbound_generation"`
	State             LeaseState     `json:"state"`
	External          netip.AddrPort `json:"external"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
	ExpiresAt         time.Time      `json:"expires_at"`
	GatewayExpiresAt  time.Time      `json:"gateway_expires_at"`
	RenewAfter        time.Time      `json:"renew_after"`
	PeerVerified      bool           `json:"peer_verified"`
	LastError         string         `json:"last_error,omitempty"`
}
type leaseRecord struct {
	Lease           Lease          `json:"lease"`
	Nonce           [12]byte       `json:"nonce"`
	Ownership       string         `json:"ownership"`
	Epoch           uint32         `json:"epoch"`
	EpochObservedAt time.Time      `json:"epoch_observed_at"`
	LastControl     netip.AddrPort `json:"last_control"`
	LifetimeKnown   bool           `json:"lifetime_known"`
}
type journal struct {
	Version uint32        `json:"version"`
	Records []leaseRecord `json:"records"`
}

type Service struct {
	options     Options
	owner       string
	gate        chan struct{}
	records     map[string]leaseRecord
	closed      bool
	storeFailed bool
}

func NewService(ctx context.Context, options Options) (*Service, error) {
	if ctx == nil || options.Store == nil || options.ValidateEndpoint == nil {
		return nil, ErrInvalid
	}
	if options.ValidateSource == nil {
		options.ValidateSource = ValidateSelection
	}
	owner, err := randomID()
	if err != nil {
		return nil, err
	}
	s := &Service{options: options, owner: owner, gate: make(chan struct{}, 1), records: map[string]leaseRecord{}}
	raw, err := options.Store.Load(ctx)
	if err != nil {
		return nil, ErrStore
	}
	prior, err := decodeJournal(raw)
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		for _, record := range prior.Records {
			l := record.Lease
			record.Lease.Handle.OwnerGeneration = owner
			record.Lease.Handle.Fence++
			record.Lease.State = LeaseRecovering
			record.Lease.PeerVerified = false
			record.Lease.LastError = "owner_restarted"
			s.records[l.Handle.ID] = record
		}
	}
	if err := s.persist(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// ValidateJournal is pure structural/ownership validation for private backup
// and restore. It sends no traffic, changes no owner generation and writes no
// recovery state. Empty input represents an unenrolled store.
func ValidateJournal(data []byte) error { _, err := decodeJournal(data); return err }

func decodeJournal(raw []byte) (journal, error) {
	if len(raw) == 0 {
		return journal{Version: 1, Records: []leaseRecord{}}, nil
	}
	if len(raw) > 512<<10 {
		return journal{}, ErrStore
	}
	var document journal
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || decoder.Decode(new(any)) != io.EOF || document.Version != 1 || document.Records == nil || len(document.Records) > MaxLeases {
		return journal{}, ErrStore
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, raw) {
		return journal{}, ErrStore
	}
	seen := map[string]bool{}
	for index, record := range document.Records {
		l := record.Lease
		if !validID(l.Handle.ID) || ValidateProfile(l.Profile) != nil || !l.Profile.Enabled || !l.Profile.TrustedNetwork || l.Handle.Fence == 0 || l.Handle.Fence == ^uint64(0) || l.InboundGeneration == "" || len(l.InboundGeneration) > 256 || !validHex(l.Handle.OwnerGeneration, 16) || !validHex(record.Ownership, 16) || seen[l.Handle.ID] || l.CreatedAt.IsZero() || l.UpdatedAt.IsZero() || l.UpdatedAt.Before(l.CreatedAt) || l.PeerVerified {
			return journal{}, ErrStore
		}
		switch l.State {
		case LeasePreparing, LeaseActive, LeaseUncertain, LeaseRecovering:
		default:
			return journal{}, ErrStore
		}
		if l.External.IsValid() && (!validEndpoint(l.External) || l.External.Addr().Is4() != l.Profile.Internal.Addr().Is4()) {
			return journal{}, ErrStore
		}
		if record.LastControl.IsValid() && (!validEndpoint(record.LastControl) || record.LastControl.Addr() != l.Profile.Source.Address) {
			return journal{}, ErrStore
		}
		// PCP itself permits zero nonces. This writer deliberately never emits
		// one, so zero in our private journal indicates missing ownership state.
		if l.Profile.Protocol == PCP && record.Nonce == ([12]byte{}) {
			return journal{}, ErrStore
		}
		if record.LifetimeKnown && (l.GatewayExpiresAt.IsZero() || !l.GatewayExpiresAt.After(l.CreatedAt) || !validEndpoint(l.External)) {
			return journal{}, ErrStore
		}
		if l.State == LeaseActive && (l.ExpiresAt.IsZero() || l.RenewAfter.IsZero() || l.GatewayExpiresAt.IsZero() || l.ExpiresAt.After(l.GatewayExpiresAt) || l.RenewAfter.After(l.ExpiresAt) || !validEndpoint(l.External)) {
			return journal{}, ErrStore
		}
		for _, other := range document.Records[:index] {
			if sameMapping(l.Profile, other.Lease.Profile) {
				return journal{}, ErrStore
			}
		}
		seen[l.Handle.ID] = true
	}
	return document, nil
}

func randomID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (s *Service) lock(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	select {
	case s.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Service) unlock() { <-s.gate }
func (s *Service) persist(ctx context.Context) error {
	records := make([]leaseRecord, 0, len(s.records))
	for _, record := range s.records {
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Lease.Handle.ID < records[j].Lease.Handle.ID })
	raw, err := json.Marshal(journal{Version: 1, Records: records})
	if err != nil {
		return ErrStore
	}
	if err := s.options.Store.Save(ctx, raw); err != nil {
		s.storeFailed = true
		return ErrStore
	}
	return nil
}
func (s *Service) preflight(ctx context.Context, p Profile, inboundGeneration string) error {
	if s.closed {
		return ErrClosed
	}
	if s.storeFailed {
		return ErrStore
	}
	if err := ValidateProfile(p); err != nil {
		return err
	}
	if !p.Enabled || !p.TrustedNetwork || inboundGeneration == "" || len(inboundGeneration) > 256 {
		return ErrInvalid
	}
	if err := s.options.ValidateSource(ctx, p.Source); err != nil {
		return err
	}
	return s.options.ValidateEndpoint(ctx, p, inboundGeneration)
}

func (s *Service) cleanupPreflight(ctx context.Context, record leaseRecord) error {
	if s.storeFailed {
		return ErrStore
	}
	if ctx == nil || ctx.Err() != nil {
		return ErrInvalid
	}
	if s.options.ValidateCleanup != nil {
		return s.options.ValidateCleanup(ctx, record.Lease)
	}
	if err := s.options.ValidateSource(ctx, record.Lease.Profile.Source); err != nil {
		return err
	}
	if record.Lease.Profile.Protocol == NATPMP {
		if record.Lease.State == LeaseRecovering {
			return &UnsupportedError{Capability: "nat_pmp_recovery_requires_exclusive_endpoint"}
		}
		return s.options.ValidateEndpoint(ctx, record.Lease.Profile, record.Lease.InboundGeneration)
	}
	return nil
}
func sameMapping(a, b Profile) bool {
	return a.Gateway.Addr() == b.Gateway.Addr() && a.Internal == b.Internal && a.Transport == b.Transport
}

// Add journals ownership before any gateway mutation. The caller retains both
// the mapped inbound and the dedicated control socket. A returned uncertain
// lease must be explicitly removed/recovered, never silently recreated.
func (s *Service) Add(ctx context.Context, id string, p Profile, inboundGeneration string, control net.PacketConn) (Lease, error) {
	if err := s.lock(ctx); err != nil {
		return Lease{}, err
	}
	defer s.unlock()
	if !validID(id) {
		return Lease{}, ErrInvalid
	}
	if err := s.preflight(ctx, p, inboundGeneration); err != nil {
		return Lease{}, err
	}
	if len(s.records) >= MaxLeases {
		return Lease{}, ErrBudget
	}
	if _, ok := s.records[id]; ok {
		return Lease{}, ErrConflict
	}
	for _, record := range s.records {
		if sameMapping(p, record.Lease.Profile) {
			return Lease{}, ErrConflict
		}
	}
	ownership, err := randomID()
	if err != nil {
		return Lease{}, err
	}
	now := time.Now().UTC()
	record := leaseRecord{Lease: Lease{Handle: Handle{ID: id, OwnerGeneration: s.owner, Fence: 1}, Profile: p, InboundGeneration: inboundGeneration, State: LeasePreparing, CreatedAt: now, UpdatedAt: now}, Ownership: ownership}
	if _, err := rand.Read(record.Nonce[:]); err != nil {
		return Lease{}, err
	}
	if record.Nonce == ([12]byte{}) {
		return Lease{}, ErrInvalid
	}
	if err := validateControl(control, p); err != nil {
		return Lease{}, err
	}
	s.records[id] = record
	if err := s.persist(ctx); err != nil {
		return record.Lease, err
	}
	return s.apply(ctx, record, control, p.LifetimeSeconds, false)
}

func validateControl(control net.PacketConn, p Profile) error {
	if p.Protocol == UPnP {
		return nil
	}
	if control == nil {
		return ErrInvalid
	}
	local, err := endpoint(control.LocalAddr())
	if err != nil || local.Addr() != p.Internal.Addr() {
		return ErrInvalid
	}
	return nil
}

func (s *Service) current(handle Handle) (leaseRecord, error) {
	if handle.OwnerGeneration != s.owner {
		return leaseRecord{}, ErrStale
	}
	record, ok := s.records[handle.ID]
	if !ok || record.Lease.Handle != handle {
		return leaseRecord{}, ErrStale
	}
	return record, nil
}

func (s *Service) Renew(ctx context.Context, handle Handle, control net.PacketConn) (Lease, error) {
	if err := s.lock(ctx); err != nil {
		return Lease{}, err
	}
	defer s.unlock()
	record, err := s.current(handle)
	if err != nil {
		return Lease{}, err
	}
	if err := s.preflight(ctx, record.Lease.Profile, record.Lease.InboundGeneration); err != nil {
		if record.Lease.State == LeaseActive && !s.closed && !s.storeFailed {
			lease, invalidErr := s.invalidateLocked(ctx, record)
			return lease, errors.Join(err, invalidErr)
		}
		return record.Lease, err
	}
	if record.Lease.State != LeaseActive {
		return record.Lease, ErrUncertain
	}
	if !time.Now().Before(record.Lease.ExpiresAt) {
		return record.Lease, ErrExpired
	}
	if err := s.prepare(ctx, &record, control, true); err != nil {
		return record.Lease, err
	}
	return s.apply(ctx, record, control, record.Lease.Profile.LifetimeSeconds, true)
}

// Invalidate withdraws a lease after owner/config/source authorization changes.
// It does not send to the gateway or erase the journal needed for exact cleanup.
func (s *Service) Invalidate(ctx context.Context, handle Handle) (Lease, error) {
	if err := s.lock(ctx); err != nil {
		return Lease{}, err
	}
	defer s.unlock()
	if s.closed {
		return Lease{}, ErrClosed
	}
	if s.storeFailed {
		return Lease{}, ErrStore
	}
	record, err := s.current(handle)
	if err != nil {
		return Lease{}, err
	}
	return s.invalidateLocked(ctx, record)
}

func (s *Service) invalidateLocked(ctx context.Context, record leaseRecord) (Lease, error) {
	if record.Lease.Handle.Fence == ^uint64(0) {
		return record.Lease, ErrStale
	}
	record.Lease.Handle.Fence++
	record.Lease.State = LeaseUncertain
	record.Lease.LastError = "local_authorization_unavailable"
	record.Lease.PeerVerified = false
	record.Lease.UpdatedAt = time.Now().UTC()
	s.records[record.Lease.Handle.ID] = record
	return record.Lease, s.persistFinal()
}

func (s *Service) prepare(ctx context.Context, record *leaseRecord, control net.PacketConn, mayExtend bool) error {
	if err := validateControl(control, record.Lease.Profile); err != nil {
		return err
	}
	// NAT-PMP cannot correlate responses by a nonce. Require a fresh control
	// endpoint for each operation, plus serialized ownership and opcode/port
	// matching, instead of accepting queued acknowledgments from a prior call.
	if record.Lease.Profile.Protocol == NATPMP {
		local, _ := endpoint(control.LocalAddr())
		if local == record.LastControl {
			return &UnsupportedError{Capability: "nat_pmp_requires_fresh_control_socket"}
		}
	}
	if record.Lease.Handle.Fence == ^uint64(0) {
		return ErrStale
	}
	record.Lease.Handle.Fence++
	if mayExtend {
		record.LifetimeKnown = false
	}
	record.Lease.State = LeasePreparing
	record.Lease.PeerVerified = false
	record.Lease.UpdatedAt = time.Now().UTC()
	s.records[record.Lease.Handle.ID] = *record
	return s.persist(ctx)
}

func (s *Service) Remove(ctx context.Context, handle Handle, control net.PacketConn) (Lease, error) {
	if err := s.lock(ctx); err != nil {
		return Lease{}, err
	}
	defer s.unlock()
	record, err := s.current(handle)
	if err != nil {
		return Lease{}, err
	}
	if s.closed {
		return record.Lease, ErrClosed
	}
	if err := s.cleanupPreflight(ctx, record); err != nil {
		return record.Lease, err
	}
	if err := s.prepare(ctx, &record, control, false); err != nil {
		return record.Lease, err
	}
	return s.apply(ctx, record, control, 0, false)
}

// Recover cleans a persisted mapping; it never restores an old candidate or
// extends its lease. The owner must still prove ownership of the local inbound.
func (s *Service) Recover(ctx context.Context, handle Handle, control net.PacketConn) (Lease, error) {
	return s.Remove(ctx, handle, control)
}

func (s *Service) apply(ctx context.Context, record leaseRecord, control net.PacketConn, lifetime uint32, renew bool) (Lease, error) {
	started := time.Now().UTC()
	operation, cancel := context.WithTimeout(ctx, MaxOperationTime)
	defer cancel()
	request := mappingRequest{Profile: record.Lease.Profile, Nonce: record.Nonce, External: record.Lease.External, Lifetime: lifetime}
	var response mappingResponse
	var sent bool
	var err error
	if record.Lease.Profile.Protocol == UPnP {
		response, sent, err = performUPnP(operation, request, record.Ownership, renew)
	} else {
		response, sent, err = performMap(operation, control, request)
	}
	if control != nil {
		record.LastControl, _ = endpoint(control.LocalAddr())
	}
	now := time.Now().UTC()
	record.Lease.UpdatedAt = now
	if err == nil && lifetime > 0 {
		if renew && (record.Lease.External != response.External || record.Lease.Profile.Protocol != UPnP && epochRestarted(record.Lease.Profile.Protocol, record.Epoch, response.Epoch, now.Sub(record.EpochObservedAt))) {
			err = ErrStale
		}
		if record.Lease.Profile.Protocol != UPnP {
			for id, other := range s.records {
				if id == record.Lease.Handle.ID || other.Lease.Profile.Gateway != record.Lease.Profile.Gateway || other.Lease.Profile.Source.Address != record.Lease.Profile.Source.Address || other.Lease.Profile.Source.InterfaceIndex != record.Lease.Profile.Source.InterfaceIndex || other.Lease.Profile.Protocol != record.Lease.Profile.Protocol || other.EpochObservedAt.IsZero() {
					continue
				}
				if epochRestarted(record.Lease.Profile.Protocol, other.Epoch, response.Epoch, now.Sub(other.EpochObservedAt)) {
					other.Lease.State = LeaseUncertain
					other.Lease.PeerVerified = false
					other.Lease.LastError = "gateway_epoch_changed"
					if other.Lease.Handle.Fence < ^uint64(0) {
						other.Lease.Handle.Fence++
					}
					s.records[id] = other
				}
			}
		}
		record.Lease.External = response.External
		record.Epoch = response.Epoch
		record.EpochObservedAt = now
		record.Lease.GatewayExpiresAt = now.Add(time.Duration(response.Lifetime) * time.Second)
		record.LifetimeKnown = true
		record.Lease.ExpiresAt = started.Add(time.Duration(min(lifetime, response.Lifetime)) * time.Second)
		record.Lease.RenewAfter = started.Add(time.Duration(min(lifetime, response.Lifetime)) * time.Second / 2)
		if response.Lifetime > MaxLeaseSeconds {
			err = &UnsupportedError{Capability: "gateway_finite_short_lease"}
		}
		if err == nil {
			err = s.options.ValidateSource(operation, record.Lease.Profile.Source)
		}
		if err == nil {
			err = s.options.ValidateEndpoint(operation, record.Lease.Profile, record.Lease.InboundGeneration)
		}
	}
	if err != nil {
		record.Lease.State = LeaseUncertain
		record.Lease.LastError = "operation_failed"
		if sent {
			record.Lease.LastError = "gateway_outcome_uncertain"
		}
		s.records[record.Lease.Handle.ID] = record
		persistErr := s.persistFinal()
		if sent {
			return record.Lease, errors.Join(ErrUncertain, err, persistErr)
		}
		return record.Lease, errors.Join(err, persistErr)
	}
	if lifetime == 0 {
		record.Lease.State = LeaseRemoved
		record.Lease.ExpiresAt = now
		record.Lease.GatewayExpiresAt = now
		delete(s.records, record.Lease.Handle.ID)
	} else {
		record.Lease.State = LeaseActive
		record.Lease.LastError = ""
		s.records[record.Lease.Handle.ID] = record
	}
	if err := s.persistFinal(); err != nil {
		record.Lease.State = LeaseUncertain
		record.Lease.LastError = "journal_outcome_uncertain"
		s.records[record.Lease.Handle.ID] = record
		return record.Lease, errors.Join(ErrUncertain, err)
	}
	return record.Lease, nil
}

func (s *Service) persistFinal() error {
	ctx, cancel := context.WithTimeout(context.Background(), MaxOperationTime)
	defer cancel()
	return s.persist(ctx)
}

func (s *Service) Status(ctx context.Context) ([]Lease, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	defer s.unlock()
	leases := make([]Lease, 0, len(s.records))
	now := time.Now()
	for _, record := range s.records {
		lease := record.Lease
		if s.storeFailed || s.closed {
			lease.State = LeaseUncertain
			lease.LastError = "owner_unavailable"
		}
		if lease.State == LeaseActive && !now.Before(lease.ExpiresAt) {
			lease.State = LeaseExpired
			lease.PeerVerified = false
		}
		leases = append(leases, lease)
	}
	sort.Slice(leases, func(i, j int) bool { return leases[i].Handle.ID < leases[j].Handle.ID })
	return leases, nil
}

// Expire retires only acknowledged finite leases whose gateway lifetime has
// elapsed. Recovery preserves this evidence. Preparing a renewal loses the
// known-lifetime flag before send; a targeted delete cannot extend the old lease.
func (s *Service) Expire(ctx context.Context) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	if s.storeFailed {
		return ErrStore
	}
	changed := false
	now := time.Now()
	for id, record := range s.records {
		if record.LifetimeKnown && !record.Lease.GatewayExpiresAt.IsZero() && !now.Before(record.Lease.GatewayExpiresAt) {
			delete(s.records, id)
			changed = true
		}
	}
	if changed {
		return s.persist(ctx)
	}
	return nil
}

// Close stops new operations after trying each owned mapping once. The caller
// creates/closes each dedicated control socket. Failed cleanup stays journaled
// for the next owner; a socket close is not reported as gateway deletion.
func (s *Service) Close(ctx context.Context, control func(context.Context, Profile) (net.PacketConn, error)) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.storeFailed {
		return ErrStore
	}
	var result error
	ids := make([]string, 0, len(s.records))
	for id := range s.records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		record := s.records[id]
		lease := record.Lease
		if s.storeFailed {
			result = errors.Join(result, ErrStore)
			break
		}
		if err := s.cleanupPreflight(ctx, record); err != nil {
			result = errors.Join(result, err)
			continue
		}
		var conn net.PacketConn
		var err error
		if lease.Profile.Protocol != UPnP {
			if control == nil {
				result = errors.Join(result, ErrInvalid)
				continue
			}
			conn, err = control(ctx, lease.Profile)
			if err != nil {
				result = errors.Join(result, err)
				continue
			}
		}
		if err = s.prepare(ctx, &record, conn, false); err == nil {
			_, err = s.apply(ctx, record, conn, 0, false)
		}
		if conn != nil {
			_ = conn.Close()
		}
		result = errors.Join(result, err)
	}
	for id, record := range s.records {
		record.Lease.State = LeaseUncertain
		record.Lease.LastError = "owner_closed"
		record.Lease.PeerVerified = false
		s.records[id] = record
	}
	if !s.storeFailed && len(s.records) > 0 {
		result = errors.Join(result, s.persistFinal())
	}
	return result
}
