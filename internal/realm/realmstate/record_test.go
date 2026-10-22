package realmstate

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

func sampleRecord(t *testing.T) (RotationRecord, *cluster, realm.RealmID) {
	t.Helper()
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	record, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("c").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	return record, c, id
}

func TestRecordWireFormRoundTrips(t *testing.T) {
	record, _, _ := sampleRecord(t)
	encoded, err := EncodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRecord(encoded)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := EncodeRecord(decoded)
	if !bytes.Equal(encoded, again) {
		t.Fatal("round trip changed the encoding")
	}
	first, _ := record.Digest()
	second, _ := decoded.Digest()
	if first != second {
		t.Fatal("round trip changed the digest")
	}
	for name, raw := range map[string][]byte{
		"trailing space": append(slices.Clone(encoded), ' '),
		"leading space":  append([]byte(" "), encoded...),
		"unknown field":  bytes.Replace(encoded, []byte(`{"header":`), []byte(`{"x":1,"header":`), 1),
		"two values":     append(slices.Clone(encoded), encoded...),
		"empty":          nil,
		"oversized":      bytes.Repeat([]byte(" "), MaxRecordBytes+1),
	} {
		if _, err := DecodeRecord(raw); !errors.Is(err, ErrInvalidRecord) {
			t.Errorf("%s: DecodeRecord = %v", name, err)
		}
	}
}

func TestRecordValidation(t *testing.T) {
	base, c, _ := sampleRecord(t)
	request, err := SignLeaveRequest(c.node("b").identity, base.Header.Realm, base.Header.FromEpoch)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(change func(*RotationRecord)) RotationRecord {
		next := base
		next.Header.Removed = slices.Clone(base.Header.Removed)
		next.Header.RosterNext = slices.Clone(base.Header.RosterNext)
		next.Sealed = slices.Clone(base.Sealed)
		change(&next)
		return next
	}
	other := testMemberID(42)
	leave := mutate(func(r *RotationRecord) {
		r.Header.Cause, r.Header.LeaveRequest, r.Header.Removed = CauseLeave, &request, []identity.NodeID{request.Node.NodeID}
		r.Header.RosterNext = slices.DeleteFunc(r.Header.RosterNext, func(n identity.NodeID) bool { return n == request.Node.NodeID })
		r.Sealed = slices.DeleteFunc(r.Sealed, func(s SealedCopy) bool { return s.Recipient == request.Node.NodeID })
	})
	if err := leave.Validate(); err != nil {
		t.Fatalf("leave record: %v", err)
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base: %v", err)
	}
	for name, record := range map[string]RotationRecord{
		"version":       mutate(func(r *RotationRecord) { r.Header.Version = 2 }),
		"realm":         mutate(func(r *RotationRecord) { r.Header.Realm = "realm-x" }),
		"zero from":     mutate(func(r *RotationRecord) { r.Header.FromEpoch, r.Header.ToEpoch = 0, 1 }),
		"skipped epoch": mutate(func(r *RotationRecord) { r.Header.ToEpoch = r.Header.FromEpoch + 2 }),
		"prev":          mutate(func(r *RotationRecord) { r.Header.Prev = "ABC" }),
		"cause":         mutate(func(r *RotationRecord) { r.Header.Cause = "promote" }),
		"initiator":     mutate(func(r *RotationRecord) { r.Header.Initiator.NodeID = other }),
		"nil removed":   mutate(func(r *RotationRecord) { r.Header.Removed = nil }),
		"unsorted removed": mutate(func(r *RotationRecord) {
			r.Header.Removed = []identity.NodeID{other, testMemberID(1)}
			slices.Sort(r.Header.Removed)
			slices.Reverse(r.Header.Removed)
		}),
		"self removal":     mutate(func(r *RotationRecord) { r.Header.Removed = []identity.NodeID{r.Header.Initiator.NodeID} }),
		"kick nobody":      mutate(func(r *RotationRecord) { r.Header.Removed = []identity.NodeID{} }),
		"kick with cut":    mutate(func(r *RotationRecord) { r.Header.Cut = []realm.RealmID{freshRealm()} }),
		"cut own realm":    mutate(func(r *RotationRecord) { r.Header.Cause, r.Header.Cut = CauseDetach, []realm.RealmID{r.Header.Realm} }),
		"detach no cut":    mutate(func(r *RotationRecord) { r.Header.Cause, r.Header.Removed = CauseDetach, []identity.NodeID{} }),
		"leave no request": mutate(func(r *RotationRecord) { r.Header.Cause = CauseLeave }),
		"request on kick":  mutate(func(r *RotationRecord) { r.Header.LeaveRequest = &request }),
		"leave wrong node": func() RotationRecord {
			r := leave
			r.Header.Removed = base.Header.Removed
			return r
		}(),
		"forged request": func() RotationRecord {
			r := leave
			forged := request
			forged.Epoch++
			r.Header.LeaveRequest = &forged
			return r
		}(),
		"roster keeps removed": mutate(func(r *RotationRecord) {
			r.Header.RosterNext = append(r.Header.RosterNext, r.Header.Removed...)
			slices.Sort(r.Header.RosterNext)
		}),
		"fingerprint": mutate(func(r *RotationRecord) { r.Header.Fingerprint = "TOOSHORT" }),
		"no copies":   mutate(func(r *RotationRecord) { r.Sealed = []SealedCopy{} }),
		"copy to removed": mutate(func(r *RotationRecord) {
			r.Sealed = append(r.Sealed, SealedCopy{Recipient: r.Header.Removed[0], As: r.Header.Realm, Sealed: []byte("x")})
			sortCopies(r)
		}),
		"duplicate copy":    mutate(func(r *RotationRecord) { r.Sealed = append(r.Sealed, r.Sealed[0]); sortCopies(r) }),
		"unsorted copies":   mutate(func(r *RotationRecord) { slices.Reverse(r.Sealed) }),
		"empty copy":        mutate(func(r *RotationRecord) { r.Sealed[0].Sealed = nil }),
		"short mac":         mutate(func(r *RotationRecord) { r.MAC = r.MAC[:8] }),
		"missing signature": mutate(func(r *RotationRecord) { r.Signature = nil }),
	} {
		if err := record.Validate(); !errors.Is(err, ErrInvalidRecord) {
			t.Errorf("%s: Validate = %v", name, err)
		}
	}
}

func sortCopies(r *RotationRecord) {
	slices.SortFunc(r.Sealed, func(a, b SealedCopy) int {
		switch {
		case a.Recipient < b.Recipient:
			return -1
		case a.Recipient > b.Recipient:
			return 1
		}
		return 0
	})
}

func freshRealm() realm.RealmID {
	id, err := realm.NewRealmID()
	if err != nil {
		panic(err)
	}
	return id
}
