package realmstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// ErrInvalidRecord reports a rotation record or leave request that is not
// well formed. It never says more than which field failed.
var ErrInvalidRecord = errors.New("realmstate: invalid rotation record")

const (
	recordVersion = 1

	// MaxRecordBytes bounds one encoded rotation record. The worst case of
	// 11 §10.3 (4096 recipients at about 120 bytes each) is about 0.5 MiB.
	MaxRecordBytes = 1 << 20
	// MaxSealedCopies bounds the recipients of one record: every member of
	// every realm of a tree (12 §6.2).
	MaxSealedCopies = realm.MaxRealmMembers * realm.MaxTreeRealms

	maxSealedBytes    = 512
	fingerprintLength = 16
	macLength         = sha256.Size
	signatureLength   = 64

	rotationPurpose identity.SignaturePurpose = "xtier/v3/realm-rotation"
	leavePurpose    identity.SignaturePurpose = "xtier/v3/realm-leave-request"

	headerDigestLabel = "xtier/v3/rotation-header\x00"
	recordDigestLabel = "xtier/v3/rotation-record\x00"
	macLabel          = "xtier/v3/rotation-mac\x00"
	signatureLabel    = "xtier/v3/rotation-signature\x00"
)

// Cause says why a realm rotated (11 §10.1, §10.5).
type Cause string

const (
	CauseKick      Cause = "kick"
	CauseLeave     Cause = "leave"
	CauseReset     Cause = "reset"
	CauseCascade   Cause = "cascade"
	CauseRelease   Cause = "release"
	CauseDetach    Cause = "detach"
	CauseDissolve  Cause = "dissolve"
	CauseLastLayer Cause = "last_layer"
	// CauseResolve settles concurrent rotations no single record covers.
	CauseResolve Cause = "resolve"
)

func (c Cause) valid() bool {
	switch c {
	case CauseKick, CauseLeave, CauseReset, CauseCascade, CauseRelease, CauseDetach, CauseDissolve, CauseLastLayer, CauseResolve:
		return true
	}
	return false
}

// RotationHeader is everything in a rotation record except the sealed copies
// (11 §10.3). It carries no secret: the key itself only appears sealed.
type RotationHeader struct {
	Version   int           `json:"v"`
	Realm     realm.RealmID `json:"realm_id"`
	FromEpoch realm.Epoch   `json:"from_epoch"`
	ToEpoch   realm.Epoch   `json:"to_epoch"`
	// Prev is the digest of the record this one follows, empty when the
	// writer does not hold it (the first rotation, or a node that joined
	// at a later epoch). Two records of one level with different
	// predecessors come from diverging histories.
	Prev  string `json:"prev"`
	Cause Cause  `json:"cause"`
	// Initiator is the public identity of the writer; NodeID is checked
	// against the key, so the record verifies without a directory lookup.
	Initiator identity.PublicIdentity `json:"initiator"`
	// Removed lists the nodes that no longer hold the key, sorted.
	Removed []identity.NodeID `json:"removed"`
	// Cut lists the ancestor realms that stop recognising this realm.
	Cut []realm.RealmID `json:"cut"`
	// LeaveRequest is the leaver's signed request when Cause is leave.
	LeaveRequest *LeaveRequest `json:"leave_request,omitempty"`
	// RosterNext is the writer's view of the next roster, for display only;
	// the effective roster comes from the convergence rule (11 §10.5).
	RosterNext []identity.NodeID `json:"roster_next"`
	// Fingerprint is the new key's public fingerprint (11 §3.4).
	Fingerprint string `json:"fingerprint"`
}

// SealedCopy is the new key sealed to one recipient, who receives it as a
// member of realm As (the rotated realm, or an ancestor recognising it).
type SealedCopy struct {
	Recipient identity.NodeID `json:"recipient"`
	As        realm.RealmID   `json:"as"`
	Sealed    []byte          `json:"ct"`
}

// RotationRecord moves a realm from FromEpoch to ToEpoch. It is MACed with
// the directory key of the old epoch (only holders of K(R,e) write and verify
// it) and signed by the initiator's identity key over header, copies and MAC.
// It is public: every sealed copy opens only for its recipient.
type RotationRecord struct {
	Header    RotationHeader `json:"header"`
	Sealed    []SealedCopy   `json:"sealed"`
	MAC       []byte         `json:"mac"`
	Signature []byte         `json:"signature"`
}

// LeaveRequest is a member's signed request that another member rotate it out
// (11 §10.2). Without the signature any key holder could remove X "because X
// left", since an inbound cannot tell who connected.
type LeaveRequest struct {
	Realm     realm.RealmID           `json:"realm_id"`
	Epoch     realm.Epoch             `json:"epoch"`
	Node      identity.PublicIdentity `json:"node"`
	Signature []byte                  `json:"signature"`
}

type leaveRequestBody struct {
	Realm realm.RealmID           `json:"realm_id"`
	Epoch realm.Epoch             `json:"epoch"`
	Node  identity.PublicIdentity `json:"node"`
}

func (r LeaveRequest) message() ([]byte, error) {
	return json.Marshal(leaveRequestBody{Realm: r.Realm, Epoch: r.Epoch, Node: r.Node})
}

// SignLeaveRequest signs a request to leave id at epoch.
func SignLeaveRequest(node *identity.Identity, id realm.RealmID, epoch realm.Epoch) (LeaveRequest, error) {
	request := LeaveRequest{Realm: id, Epoch: epoch, Node: node.Public()}
	message, err := request.message()
	if err != nil {
		return LeaveRequest{}, err
	}
	if request.Signature, err = node.Sign(leavePurpose, message); err != nil {
		return LeaveRequest{}, err
	}
	return request, nil
}

// Verify checks the request's form and signature.
func (r LeaveRequest) Verify() error {
	if !r.Realm.Valid() || r.Epoch < realm.FirstEpoch || r.Node.Validate() != nil || len(r.Signature) != signatureLength {
		return fmt.Errorf("%w: leave request", ErrInvalidRecord)
	}
	message, err := r.message()
	if err != nil || !r.Node.Verify(leavePurpose, message, r.Signature) {
		return fmt.Errorf("%w: leave request signature", ErrInvalidRecord)
	}
	return nil
}

type recordBody struct {
	Header RotationHeader `json:"header"`
	Sealed []SealedCopy   `json:"sealed"`
}

func (r RotationRecord) body() ([]byte, error) {
	return json.Marshal(recordBody{Header: r.Header, Sealed: r.Sealed})
}

// HeaderDigest is the SHA-256 digest of the canonical header, which binds
// every sealed copy to this record (HPKE info, 11 §10.3).
func (h RotationHeader) HeaderDigest() ([32]byte, error) {
	encoded, err := json.Marshal(h)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte(headerDigestLabel), encoded...)), nil
}

// Digest is the record digest of 11 §10.5: it covers header and sealed
// copies, names the record in Prev, and breaks ties between candidates.
func (r RotationRecord) Digest() (string, error) {
	body, err := r.body()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(recordDigestLabel), body...))
	return hex.EncodeToString(sum[:]), nil
}

func (r RotationRecord) macInput() ([]byte, error) {
	body, err := r.body()
	if err != nil {
		return nil, err
	}
	return append([]byte(macLabel), body...), nil
}

func (r RotationRecord) signedMessage() ([]byte, error) {
	body, err := r.body()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	message := append([]byte(signatureLabel), sum[:]...)
	return append(message, r.MAC...), nil
}

func (r RotationRecord) verifySignature() bool {
	message, err := r.signedMessage()
	return err == nil && r.Header.Initiator.Verify(rotationPurpose, message, r.Signature)
}

// copyFor returns the copy sealed to node, if any.
func (r RotationRecord) copyFor(node identity.NodeID) (SealedCopy, bool) {
	position, found := slices.BinarySearchFunc(r.Sealed, node, func(c SealedCopy, n identity.NodeID) int {
		return strings.Compare(string(c.Recipient), string(n))
	})
	if !found {
		return SealedCopy{}, false
	}
	return r.Sealed[position], true
}

// EncodeRecord returns the canonical wire form of a well-formed record.
func EncodeRecord(r RotationRecord) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(r)
	if err != nil || len(encoded) > MaxRecordBytes {
		return nil, fmt.Errorf("%w: size", ErrInvalidRecord)
	}
	return encoded, nil
}

// DecodeRecord parses the canonical wire form: unknown fields, non-canonical
// encodings and malformed records are rejected.
func DecodeRecord(raw []byte) (RotationRecord, error) {
	if len(raw) == 0 || len(raw) > MaxRecordBytes {
		return RotationRecord{}, fmt.Errorf("%w: size", ErrInvalidRecord)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record RotationRecord
	if err := decoder.Decode(&record); err != nil || decoder.Decode(new(any)) != io.EOF {
		return RotationRecord{}, fmt.Errorf("%w: encoding", ErrInvalidRecord)
	}
	if canonical, err := json.Marshal(record); err != nil || !bytes.Equal(canonical, raw) {
		return RotationRecord{}, fmt.Errorf("%w: not canonical", ErrInvalidRecord)
	}
	if err := record.Validate(); err != nil {
		return RotationRecord{}, err
	}
	return record, nil
}

var fingerprintEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func validFingerprint(value string) bool {
	if len(value) != fingerprintLength || value != strings.ToLower(value) {
		return false
	}
	_, err := fingerprintEncoding.DecodeString(strings.ToUpper(value))
	return err == nil
}

func validDigest(value string) bool {
	if len(value) != 2*sha256.Size {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func sortedNodes(nodes []identity.NodeID) bool {
	for index, node := range nodes {
		if _, err := identity.ParseNodeID(string(node)); err != nil {
			return false
		}
		if index > 0 && nodes[index-1] >= node {
			return false
		}
	}
	return true
}

func sortedRealms(realms []realm.RealmID) bool {
	for index, id := range realms {
		if !id.Valid() || (index > 0 && realms[index-1] >= id) {
			return false
		}
	}
	return true
}

// Validate checks the record's form and the leave request's signature. It
// does not check the MAC, the initiator's standing or the record signature,
// which need the realm's keys and roster (Store.ApplyRotation).
func (r RotationRecord) Validate() error {
	h := r.Header
	field := func(name string) error { return fmt.Errorf("%w: %s", ErrInvalidRecord, name) }
	if h.Version != recordVersion {
		return field("version")
	}
	if !h.Realm.Valid() {
		return field("realm_id")
	}
	if h.FromEpoch < realm.FirstEpoch || h.ToEpoch != h.FromEpoch+1 {
		return field("epochs")
	}
	if h.Prev != "" && !validDigest(h.Prev) {
		return field("prev")
	}
	if !h.Cause.valid() {
		return field("cause")
	}
	if h.Initiator.Validate() != nil {
		return field("initiator")
	}
	if h.Removed == nil || h.Cut == nil || h.RosterNext == nil || r.Sealed == nil {
		return field("lists")
	}
	if !sortedNodes(h.Removed) || len(h.Removed) > MaxSealedCopies || slices.Contains(h.Removed, h.Initiator.NodeID) {
		return field("removed")
	}
	if !sortedRealms(h.Cut) || len(h.Cut) > realm.MaxTreeRealms || slices.Contains(h.Cut, h.Realm) {
		return field("cut")
	}
	switch h.Cause {
	case CauseKick:
		if len(h.Removed) == 0 || len(h.Cut) != 0 {
			return field("kick")
		}
	case CauseLeave:
		if h.LeaveRequest == nil || len(h.Cut) != 0 || len(h.Removed) != 1 || h.Removed[0] != h.LeaveRequest.Node.NodeID {
			return field("leave")
		}
		if h.LeaveRequest.Realm != h.Realm || h.LeaveRequest.Epoch != h.FromEpoch {
			return field("leave_request")
		}
		if err := h.LeaveRequest.Verify(); err != nil {
			return err
		}
	case CauseReset:
		if len(h.Cut) != 0 {
			return field("reset")
		}
	case CauseRelease, CauseDetach, CauseDissolve, CauseLastLayer:
		if len(h.Cut) == 0 {
			return field("cut cause")
		}
	}
	if h.Cause != CauseLeave && h.LeaveRequest != nil {
		return field("leave_request")
	}
	if !sortedNodes(h.RosterNext) || len(h.RosterNext) > realm.MaxRealmMembers {
		return field("roster_next")
	}
	for _, node := range h.RosterNext {
		if _, removed := slices.BinarySearch(h.Removed, node); removed {
			return field("roster_next")
		}
	}
	if !validFingerprint(h.Fingerprint) {
		return field("fingerprint")
	}
	if len(r.Sealed) == 0 || len(r.Sealed) > MaxSealedCopies {
		return field("sealed")
	}
	for index, copy := range r.Sealed {
		if _, err := identity.ParseNodeID(string(copy.Recipient)); err != nil || !copy.As.Valid() ||
			len(copy.Sealed) == 0 || len(copy.Sealed) > maxSealedBytes ||
			(index > 0 && r.Sealed[index-1].Recipient >= copy.Recipient) {
			return field("sealed")
		}
		if _, removed := slices.BinarySearch(h.Removed, copy.Recipient); removed {
			return field("sealed to a removed node")
		}
	}
	if len(r.MAC) != macLength || len(r.Signature) != signatureLength {
		return field("authenticators")
	}
	return nil
}
