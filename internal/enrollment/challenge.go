package enrollment

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/cloudflare/circl/hpke"
)

const MaxLiveChallengeContextBytes = 8192
const liveChallengeInfo = "xtier/bootstrap-live-challenge/v1"

// LiveChallenge contains public HPKE output only. Encapsulated is 32 bytes;
// Ciphertext is the 48-byte AES-GCM ciphertext of one independent 32-byte R.
// The bootstrap profile owns their canonical wire encoding and TLS transcript.
type LiveChallenge struct {
	Encapsulated []byte
	Ciphertext   []byte
}

func liveChallengeContext(join VerifiedJoin, canonicalContext []byte) ([]byte, error) {
	if !join.verified || len(canonicalContext) == 0 || len(canonicalContext) > MaxLiveChallengeContextBytes {
		return nil, fail(WrongBinding)
	}
	canon, err := addressbook.CanonicalPayload(canonicalContext)
	if err != nil || !bytes.Equal(canon, canonicalContext) {
		return nil, fail(Invalid)
	}
	// The profile codec validates all other C fields against its live TLS
	// connection/current authority. This primitive independently limits its
	// purpose and checks every join/recipient field before using the key.
	var binding struct {
		Version  uint32             `json:"version"`
		Protocol string             `json:"protocol"`
		ALPN     string             `json:"alpn"`
		Service  string             `json:"service"`
		Mode     *uint8             `json:"hpke_mode"`
		KEM      uint16             `json:"hpke_kem"`
		KDF      uint16             `json:"hpke_kdf"`
		AEAD     uint16             `json:"hpke_aead"`
		Book     addressbook.BookID `json:"book_id"`
		Node     identity.NodeID    `json:"applicant_node_id"`
		Request  string             `json:"request_id"`
		Join     addressbook.Digest `json:"join_digest"`
		Public   string             `json:"enrollment_public_key"`
		Nonce    string             `json:"join_nonce"`
		Group    string             `json:"group"`
	}
	if json.Unmarshal(canon, &binding) != nil || binding.Mode == nil || binding.Version != 1 || binding.Protocol != "xtier-bootstrap" || binding.ALPN != "xtier-bootstrap/1" || binding.Service != BootstrapService || (Suite{Mode: *binding.Mode, KEM: binding.KEM, KDF: binding.KDF, AEAD: binding.AEAD}) != fixedSuite || binding.Book != join.body.BookID || binding.Node != join.body.Identity.NodeID || binding.Request != join.body.RequestID || binding.Join != join.digest || binding.Public != join.body.EnrollmentKey || binding.Nonce != join.body.Nonce || binding.Group != join.body.Group {
		return nil, fail(WrongBinding)
	}
	info := make([]byte, 0, len(liveChallengeInfo)+1+4+len(canonicalContext))
	info = append(info, liveChallengeInfo...)
	info = append(info, 0)
	info = binary.BigEndian.AppendUint32(info, uint32(len(canonicalContext)))
	info = append(info, canon...)
	return info, nil
}

// SealLiveChallenge is only the fixed bootstrap application's recipient
// challenge primitive. Its caller generates fresh random R and validates C's
// complete live-channel meaning. This function proves no possession or grant.
func SealLiveChallenge(join VerifiedJoin, canonicalContext []byte, challenge *Secret) (LiveChallenge, error) {
	info, err := liveChallengeContext(join, canonicalContext)
	if err != nil {
		return LiveChallenge{}, err
	}
	plaintext, err := challenge.CopyForBootstrap()
	if err != nil {
		return LiveChallenge{}, err
	}
	defer clear(plaintext)
	if len(plaintext) != 32 {
		return LiveChallenge{}, fail(Invalid)
	}
	publicRaw, err := raw64(join.body.EnrollmentKey, 32)
	if err != nil {
		return LiveChallenge{}, fail(WrongRecipient)
	}
	public, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(publicRaw)
	if err != nil {
		return LiveChallenge{}, fail(WrongRecipient)
	}
	sender, err := hpkeSuite().NewSender(public, info)
	if err != nil {
		return LiveChallenge{}, fail(Invalid)
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return LiveChallenge{}, fail(Invalid)
	}
	ciphertext, err := sealer.Seal(plaintext, nil)
	if err != nil || len(enc) != 32 || len(ciphertext) != 48 {
		return LiveChallenge{}, fail(Invalid)
	}
	return LiveChallenge{Encapsulated: enc, Ciphertext: ciphertext}, nil
}

// OpenLiveChallenge opens only the fixed-purpose one-message challenge using
// an opaque locally owned enrollment key. The caller must first validate C
// against its actual authenticated TLS channel and current authority. Neither
// successful decryption nor a VerifiedJoin substitutes for live dual-key PoP,
// receipt Claim or protected invite consumption. No private key bytes escape.
func OpenLiveChallenge(join VerifiedJoin, private *PrivateKey, canonicalContext []byte, sealed LiveChallenge) (*Secret, error) {
	if private == nil || private.privateState == nil || len(sealed.Encapsulated) != 32 || len(sealed.Ciphertext) != 48 {
		return nil, fail(WrongRecipient)
	}
	info, err := liveChallengeContext(join, canonicalContext)
	if err != nil {
		return nil, err
	}
	private.mu.Lock()
	defer private.mu.Unlock()
	if !private.live || private.book != join.body.BookID || private.node != join.body.Identity.NodeID || private.request != join.body.RequestID || private.public != join.body.EnrollmentKey {
		return nil, fail(WrongRecipient)
	}
	key, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(private.seed[:])
	if err != nil {
		return nil, fail(WrongRecipient)
	}
	receiver, err := hpkeSuite().NewReceiver(key, info)
	if err != nil {
		return nil, fail(DecryptionFailed)
	}
	opener, err := receiver.Setup(sealed.Encapsulated)
	if err != nil {
		return nil, fail(DecryptionFailed)
	}
	plaintext, err := opener.Open(sealed.Ciphertext, nil)
	if err != nil || len(plaintext) != 32 {
		clear(plaintext)
		return nil, fail(DecryptionFailed)
	}
	return &Secret{secretState: &secretState{value: plaintext}}, nil
}
