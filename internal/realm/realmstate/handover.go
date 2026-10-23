package realmstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// A key hand-over record (11 §11.2, §12) gives the current keys of one or
// more realms to key holders that do not have them yet: the members of the
// adopting realm and of the ancestors recognising the adopted one, a new
// member of an ancestor realm, or the realms above a last layer that was
// lifted. Each key is sealed to each recipient with HPKE, bound to the
// record's header, exactly as a rotation seals a new key (11 §10.3).
//
// The recipients do not hold the keys yet, so the record carries no MAC: it
// is signed by its writer, and a recipient takes a key only when the writer
// is a member of a realm holding it, the recipient's own realm holds it too
// (the single evaluator decides both, 10 §4.2), its copy opens, and the key
// matches the fingerprint in the header. Every key names its parent, so a
// recipient that has not seen the realm yet (the realms below a last layer
// that was just lifted) learns where it hangs; a parent it cannot place
// fails the record.
const (
	handoverVersion = 1

	handoverPurpose identity.SignaturePurpose = "xtier/v3/realm-key-handover"
	treePurpose     identity.SignaturePurpose = "xtier/v3/realm-tree-request"

	handoverHeaderLabel = "xtier/v3/handover-header\x00"
	handoverDigestLabel = "xtier/v3/handover-record\x00"
	handoverSignLabel   = "xtier/v3/handover-signature\x00"
)

// HandoverKey describes one handed-over key without the key itself.
type HandoverKey struct {
	Realm realm.RealmID `json:"realm_id"`
	Epoch realm.Epoch   `json:"epoch"`
	// Parent is the realm's parent; every handed-over realm has one, since
	// keys are only handed up to ancestors.
	Parent realm.RealmID `json:"parent"`
	// LastLayer is the parent's last-layer mark on the realm as the writer
	// sees it. A recipient that already knows the link uses its own value.
	LastLayer bool `json:"last_layer"`
	// Fingerprint is the key's public fingerprint (11 §3.4).
	Fingerprint string `json:"fingerprint"`
}

// HandoverHeader is everything in a hand-over record except the copies.
type HandoverHeader struct {
	Version   int                     `json:"v"`
	Initiator identity.PublicIdentity `json:"initiator"`
	// Keys lists the handed-over realms, parents before children.
	Keys []HandoverKey `json:"keys"`
}

// HandoverCopy is one realm key sealed to one recipient, who takes it as a
// member of realm As.
type HandoverCopy struct {
	Recipient identity.NodeID `json:"recipient"`
	Realm     realm.RealmID   `json:"realm_id"`
	As        realm.RealmID   `json:"as"`
	Sealed    []byte          `json:"ct"`
}

// HandoverRecord hands keys to recipients. It is public: every copy opens
// for its recipient only.
type HandoverRecord struct {
	Header    HandoverHeader `json:"header"`
	Sealed    []HandoverCopy `json:"sealed"`
	Signature []byte         `json:"signature"`
}

type handoverBody struct {
	Header HandoverHeader `json:"header"`
	Sealed []HandoverCopy `json:"sealed"`
}

func (r HandoverRecord) body() ([]byte, error) {
	return json.Marshal(handoverBody{Header: r.Header, Sealed: r.Sealed})
}

// HeaderDigest binds every sealed copy to the header (HPKE info). The label
// differs from a rotation header's, so a copy never opens as the other.
func (h HandoverHeader) HeaderDigest() ([32]byte, error) {
	encoded, err := json.Marshal(h)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte(handoverHeaderLabel), encoded...)), nil
}

// Digest names the record for de-duplication.
func (r HandoverRecord) Digest() (string, error) {
	body, err := r.body()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(handoverDigestLabel), body...))
	return hex.EncodeToString(sum[:]), nil
}

func (r HandoverRecord) signedMessage() ([]byte, error) {
	body, err := r.body()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	return append([]byte(handoverSignLabel), sum[:]...), nil
}

func (r HandoverRecord) verifySignature() bool {
	message, err := r.signedMessage()
	return err == nil && r.Header.Initiator.Verify(handoverPurpose, message, r.Signature)
}

// key returns the header entry of id.
func (h HandoverHeader) key(id realm.RealmID) (HandoverKey, bool) {
	for _, key := range h.Keys {
		if key.Realm == id {
			return key, true
		}
	}
	return HandoverKey{}, false
}

// copiesFor returns the copies sealed to node, in record order.
func (r HandoverRecord) copiesFor(node identity.NodeID) []HandoverCopy {
	var out []HandoverCopy
	for _, c := range r.Sealed {
		if c.Recipient == node {
			out = append(out, c)
		}
	}
	return out
}

// Validate checks the record's form: known version, a valid initiator, at
// most one entry per realm with parents listed before their children, and
// copies sorted by recipient then realm, each for a listed realm. It does
// not check the signature or anybody's standing (Store.ApplyHandover).
func (r HandoverRecord) Validate() error {
	h := r.Header
	field := func(name string) error { return fmt.Errorf("%w: handover %s", ErrInvalidRecord, name) }
	if h.Version != handoverVersion {
		return field("version")
	}
	if h.Initiator.Validate() != nil {
		return field("initiator")
	}
	if len(h.Keys) == 0 || len(h.Keys) > realm.MaxTreeRealms {
		return field("keys")
	}
	seen := map[realm.RealmID]bool{}
	for _, key := range h.Keys {
		if !key.Realm.Valid() || seen[key.Realm] || key.Epoch < realm.FirstEpoch || !validFingerprint(key.Fingerprint) {
			return field("keys")
		}
		// A parent may be outside the record (a realm the recipient knows)
		// or listed earlier; listed later would put a child first.
		if !key.Parent.Valid() || key.Parent == key.Realm {
			return field("parent")
		}
		seen[key.Realm] = true
	}
	for index, key := range h.Keys {
		if position := slices.IndexFunc(h.Keys, func(k HandoverKey) bool { return k.Realm == key.Parent }); position > index {
			return field("order")
		}
	}
	if len(r.Sealed) == 0 || len(r.Sealed) > MaxSealedCopies {
		return field("sealed")
	}
	for index, c := range r.Sealed {
		if _, err := identity.ParseNodeID(string(c.Recipient)); err != nil || !c.As.Valid() || !seen[c.Realm] || c.As == c.Realm ||
			len(c.Sealed) == 0 || len(c.Sealed) > maxSealedBytes {
			return field("sealed")
		}
		if index > 0 {
			previous := r.Sealed[index-1]
			if order := strings.Compare(string(previous.Recipient), string(c.Recipient)); order > 0 || order == 0 && previous.Realm >= c.Realm {
				return field("sealed order")
			}
		}
	}
	if len(r.Signature) != signatureLength {
		return field("signature")
	}
	return nil
}

// EncodeHandover returns the canonical wire form of a well-formed record.
func EncodeHandover(r HandoverRecord) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(r)
	if err != nil || len(encoded) > MaxRecordBytes {
		return nil, fmt.Errorf("%w: handover size", ErrInvalidRecord)
	}
	return encoded, nil
}

// DecodeHandover parses the canonical wire form; anything else is refused.
func DecodeHandover(raw []byte) (HandoverRecord, error) {
	if len(raw) == 0 || len(raw) > MaxRecordBytes {
		return HandoverRecord{}, fmt.Errorf("%w: handover size", ErrInvalidRecord)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record HandoverRecord
	if err := decoder.Decode(&record); err != nil || decoder.Decode(new(any)) != io.EOF {
		return HandoverRecord{}, fmt.Errorf("%w: handover encoding", ErrInvalidRecord)
	}
	if canonical, err := json.Marshal(record); err != nil || !bytes.Equal(canonical, raw) {
		return HandoverRecord{}, fmt.Errorf("%w: handover not canonical", ErrInvalidRecord)
	}
	if err := record.Validate(); err != nil {
		return HandoverRecord{}, err
	}
	return record, nil
}

// TreeRequestKind names what a tree request asks for.
type TreeRequestKind string

const (
	// TreeRelease: a member of Parent releases Realm (11 §11.3). Delivered
	// to a member of Realm, which rotates Realm with cause release, cutting
	// Parent and the ancestors above it.
	TreeRelease TreeRequestKind = "release"
	// TreeDissolve: the last member of Parent left it (10 §2.4). Delivered
	// to a member of each child Realm, which rotates it with cause dissolve
	// and becomes top-level; and to a member of the dissolved realm's parent,
	// which then drops the dissolved realm (Realm is then the dissolved one
	// and Parent its parent).
	TreeDissolve TreeRequestKind = "dissolve"
)

// TreeRequest is a signed request that crosses a parent link: the writer of
// the next key is always a member of the realm whose key changes, never the
// requester (11 §10.2, §11.3). The signature lets the receiver check who
// asked against its own view; the channel alone would only say "a holder of
// the realm's key".
type TreeRequest struct {
	Kind      TreeRequestKind         `json:"kind"`
	Realm     realm.RealmID           `json:"realm_id"`
	Epoch     realm.Epoch             `json:"epoch"`
	Parent    realm.RealmID           `json:"parent"`
	Node      identity.PublicIdentity `json:"node"`
	Signature []byte                  `json:"signature"`
}

type treeRequestBody struct {
	Kind   TreeRequestKind         `json:"kind"`
	Realm  realm.RealmID           `json:"realm_id"`
	Epoch  realm.Epoch             `json:"epoch"`
	Parent realm.RealmID           `json:"parent"`
	Node   identity.PublicIdentity `json:"node"`
}

func (r TreeRequest) message() ([]byte, error) {
	return json.Marshal(treeRequestBody{Kind: r.Kind, Realm: r.Realm, Epoch: r.Epoch, Parent: r.Parent, Node: r.Node})
}

// SignTreeRequest signs a tree request with node's identity.
func SignTreeRequest(node *identity.Identity, kind TreeRequestKind, id realm.RealmID, epoch realm.Epoch, parent realm.RealmID) (TreeRequest, error) {
	request := TreeRequest{Kind: kind, Realm: id, Epoch: epoch, Parent: parent, Node: node.Public()}
	if err := request.validForm(); err != nil {
		return TreeRequest{}, err
	}
	message, err := request.message()
	if err != nil {
		return TreeRequest{}, err
	}
	if request.Signature, err = node.Sign(treePurpose, message); err != nil {
		return TreeRequest{}, err
	}
	return request, nil
}

func (r TreeRequest) validForm() error {
	switch r.Kind {
	case TreeRelease, TreeDissolve:
	default:
		return fmt.Errorf("%w: tree request kind", ErrInvalidRecord)
	}
	if !r.Realm.Valid() || !r.Parent.Valid() || r.Realm == r.Parent || r.Epoch < realm.FirstEpoch || r.Node.Validate() != nil {
		return fmt.Errorf("%w: tree request", ErrInvalidRecord)
	}
	return nil
}

// Verify checks the request's form and signature.
func (r TreeRequest) Verify() error {
	if err := r.validForm(); err != nil {
		return err
	}
	if len(r.Signature) != signatureLength {
		return fmt.Errorf("%w: tree request signature", ErrInvalidRecord)
	}
	message, err := r.message()
	if err != nil || !r.Node.Verify(treePurpose, message, r.Signature) {
		return fmt.Errorf("%w: tree request signature", ErrInvalidRecord)
	}
	return nil
}
