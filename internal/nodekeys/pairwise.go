package nodekeys

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// PairwiseSalt is the literal model-A label frozen in plan 02.
const PairwiseSalt = "x-tier/node-carrier-auth/v1"
const LeafSize = 32

type PairwiseBinding struct {
	BookID          string          `json:"book_id"`
	Protocol        string          `json:"protocol"`
	SourceKeyID     string          `json:"source_exchange_key_id"`
	SourceEpoch     uint64          `json:"source_keyset_epoch"`
	SourceNodeID    identity.NodeID `json:"source_node_id"`
	TargetAuthEpoch uint64          `json:"target_auth_epoch"`
	TargetKeyID     string          `json:"target_exchange_key_id"`
	TargetInboundID string          `json:"target_inbound_id"`
	TargetEpoch     uint64          `json:"target_keyset_epoch"`
	TargetNodeID    identity.NodeID `json:"target_node_id"`
}

type Leaf struct {
	value       [LeafSize]byte
	initialized bool
}

func (Leaf) String() string                 { return "[REDACTED PairwiseLeaf]" }
func (Leaf) GoString() string               { return "nodekeys.Leaf{[REDACTED]}" }
func (Leaf) MarshalJSON() ([]byte, error)   { return nil, ErrMaterial }
func (Leaf) MarshalText() ([]byte, error)   { return nil, ErrMaterial }
func (Leaf) MarshalBinary() ([]byte, error) { return nil, ErrMaterial }
func (*Leaf) UnmarshalJSON([]byte) error    { return ErrMaterial }

// Bytes is the explicit secret boundary used by a protocol credential encoder.
func (leaf Leaf) Bytes() []byte {
	if !leaf.initialized {
		return nil
	}
	return append([]byte(nil), leaf.value[:]...)
}

var inboundToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var protocolToken = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// DerivePairwise derives the same directional source->target leaf at either
// endpoint. Verified keys must come from the caller's current accepted state;
// this function never infers membership or an inbound admission grant.
func DerivePairwise(material *KeyMaterial, source, target VerifiedKeySet, binding PairwiseBinding, now time.Time) (Leaf, error) {
	if err := source.validAt(now); err != nil {
		return Leaf{}, err
	}
	if err := target.validAt(now); err != nil {
		return Leaf{}, err
	}
	a, b := source.Public(), target.Public()
	sourceKey, _ := source.Key(PurposeKeyAgreement)
	targetKey, _ := target.Key(PurposeKeyAgreement)
	if material == nil || a.NodeID == b.NodeID || binding.BookID != a.BookID || binding.BookID != b.BookID || binding.SourceNodeID != a.NodeID || binding.TargetNodeID != b.NodeID || binding.SourceEpoch != a.Epoch || binding.TargetEpoch != b.Epoch || binding.SourceKeyID != sourceKey.KeyID || binding.TargetKeyID != targetKey.KeyID || !inboundToken.MatchString(binding.TargetInboundID) || !protocolToken.MatchString(binding.Protocol) || binding.TargetAuthEpoch == 0 || binding.TargetAuthEpoch > maxCanonicalInteger {
		return Leaf{}, ErrBinding
	}
	var local, peer VerifiedKeySet
	switch material.nodeID {
	case a.NodeID:
		local, peer = source, target
	case b.NodeID:
		local, peer = target, source
	default:
		return Leaf{}, ErrBinding
	}
	if err := material.matches(local); err != nil {
		return Leaf{}, err
	}
	public, err := peer.PublicKeyBytes(PurposeKeyAgreement)
	if err != nil {
		return Leaf{}, ErrBinding
	}
	return deriveLeaf(material.exchangePrivate[:], public, binding)
}

func deriveLeaf(private, public []byte, binding PairwiseBinding) (Leaf, error) {
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return Leaf{}, ErrSharedSecret
	}
	peer, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return Leaf{}, ErrSharedSecret
	}
	shared, err := key.ECDH(peer)
	if err != nil || allZero(shared) {
		clear(shared)
		return Leaf{}, ErrSharedSecret
	}
	defer clear(shared)
	info, _ := json.Marshal(binding)
	derived, err := hkdf.Key(sha256.New, shared, []byte(PairwiseSalt), string(info), LeafSize)
	if err != nil {
		return Leaf{}, ErrSharedSecret
	}
	defer clear(derived)
	leaf := Leaf{initialized: true}
	copy(leaf.value[:], derived)
	return leaf, nil
}
