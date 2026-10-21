package bootstrapauth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
)

type decisionWire struct {
	Authority        identity.NodeID    `json:"authority_node_id"`
	Revision         uint64             `json:"revision"`
	CapabilityDigest addressbook.Digest `json:"capability_digest"`
	ValidUntil       uint64             `json:"valid_until"`
}
type securityView struct {
	Trust      addressbook.Digest `json:"trust_binding_digest"`
	Policy     addressbook.Digest `json:"policy_digest"`
	Checkpoint addressbook.Digest `json:"checkpoint_digest"`
	Sequence   uint64             `json:"checkpoint_sequence"`
	KeyDigest  string             `json:"server_keyset_digest"`
	KeyEpoch   uint64             `json:"server_keyset_epoch"`
	Admit      decisionWire       `json:"admit_decision"`
	Helper     decisionWire       `json:"helper_decision"`
}
type startWire struct {
	Join    string          `json:"join_wire"`
	Invite  string          `json:"invite_wire"`
	Nonce   string          `json:"client_nonce"`
	Helper  identity.NodeID `json:"helper_node_id"`
	Inbound string          `json:"inbound_id"`
	Service string          `json:"service"`
	View    securityView    `json:"client_view"`
}
type challengeContext struct {
	Version       uint32             `json:"version"`
	Protocol      string             `json:"protocol"`
	ALPN          string             `json:"alpn"`
	ApplicantRole string             `json:"applicant_role"`
	ServerRole    string             `json:"server_role"`
	Mode          uint8              `json:"hpke_mode"`
	KEM           uint16             `json:"hpke_kem"`
	KDF           uint16             `json:"hpke_kdf"`
	AEAD          uint16             `json:"hpke_aead"`
	Book          addressbook.BookID `json:"book_id"`
	Applicant     identity.NodeID    `json:"applicant_node_id"`
	Sponsor       identity.NodeID    `json:"sponsor_node_id"`
	Helper        identity.NodeID    `json:"helper_node_id"`
	Inbound       string             `json:"inbound_id"`
	Service       string             `json:"service"`
	Group         string             `json:"group"`
	Join          addressbook.Digest `json:"join_digest"`
	Invite        addressbook.Digest `json:"invite_digest"`
	RequestID     string             `json:"request_id"`
	InviteID      string             `json:"invite_id"`
	JoinNonce     string             `json:"join_nonce"`
	InviteNonce   string             `json:"invite_nonce"`
	EnrollmentKey string             `json:"enrollment_public_key"`
	ClientNonce   string             `json:"client_nonce"`
	ServerNonce   string             `json:"server_nonce"`
	Instance      string             `json:"instance_id"`
	ClientView    securityView       `json:"client_view"`
	ServerView    securityView       `json:"server_view"`
	TLSVersion    uint16             `json:"tls_version"`
	Cipher        uint16             `json:"tls_cipher_suite"`
	Certificate   string             `json:"server_certificate_sha256"`
	SessionKeyID  string             `json:"server_node_session_key_id"`
	Exporter      string             `json:"channel_binding"`
	Deadline      uint64             `json:"deadline"`
	Start         string             `json:"start_commitment"`
	Recipe        GrantRecipe        `json:"grant_recipe"`
}
type challengeWire struct {
	Context    challengeContext `json:"context"`
	Enc        string           `json:"enc"`
	Ciphertext string           `json:"ciphertext"`
}
type applicantProof struct {
	Instance  string `json:"instance_id"`
	Response  string `json:"challenge_response"`
	Signature string `json:"signature"`
}
type signInput struct {
	Version    uint32 `json:"version"`
	Role       string `json:"role"`
	Instance   string `json:"instance_id"`
	Transcript string `json:"transcript_hash"`
	Challenge  string `json:"challenge_commitment"`
}
type resultBase struct {
	Instance         string             `json:"instance_id"`
	Outcome          string             `json:"outcome"`
	Reason           string             `json:"reason_code"`
	Invite           addressbook.Digest `json:"invite_digest"`
	Membership       string             `json:"membership_wire"`
	MembershipDigest addressbook.Digest `json:"membership_digest"`
	Checkpoint       string             `json:"checkpoint_wire"`
	CheckpointDigest addressbook.Digest `json:"checkpoint_digest"`
	Transcript       string             `json:"auth_transcript_hash"`
}
type resultWire struct {
	resultBase
	Commitment string `json:"result_commitment"`
}

func canon(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, ErrProtocol
	}
	switch value.(type) {
	case resultBase, *resultBase, resultWire, *resultWire:
		// Result has only fixed string fields. Its larger artifact container
		// must not raise addressbook's 64 KiB general canonical payload limit.
		// Encoding a string map provides the identical sorted-key/Go-string
		// grammar, with no new number, nesting or schema alternatives.
		if len(raw) > admissionResultLimit {
			return nil, ErrProtocol
		}
		var fields map[string]string
		if json.Unmarshal(raw, &fields) != nil {
			return nil, ErrProtocol
		}
		return json.Marshal(fields)
	}
	raw, err = addressbook.CanonicalPayload(raw)
	if err != nil {
		return nil, ErrProtocol
	}
	return raw, nil
}
func clone[T any](value T) T {
	raw, _ := json.Marshal(value)
	var out T
	_ = json.Unmarshal(raw, &out)
	return out
}
func strict(raw []byte, dst any) error {
	if _, result := dst.(*resultWire); result {
		if len(raw) == 0 || len(raw) > admissionResultLimit {
			return ErrProtocol
		}
	} else {
		canonical, err := addressbook.CanonicalPayload(raw)
		if err != nil || !bytes.Equal(raw, canonical) {
			return ErrProtocol
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(dst) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrProtocol
	}
	round, err := canon(dst)
	if err != nil || !bytes.Equal(round, raw) {
		return ErrProtocol
	}
	return nil
}
func digest(label string, chunks ...[]byte) [32]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte(label))
	_, _ = hash.Write([]byte{0})
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], uint32(len(chunks)))
	_, _ = hash.Write(word[:])
	for _, chunk := range chunks {
		binary.BigEndian.PutUint32(word[:], uint32(len(chunk)))
		_, _ = hash.Write(word[:])
		_, _ = hash.Write(chunk)
	}
	var sum [32]byte
	copy(sum[:], hash.Sum(nil))
	return sum
}
func hexHash(h [32]byte) string { return hex.EncodeToString(h[:]) }
func b64(p []byte) string       { return base64.RawURLEncoding.EncodeToString(p) }
func unb64(value string, size int) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != size || b64(raw) != value {
		return nil, ErrProtocol
	}
	return raw, nil
}
func artifact(value string, max int) ([]byte, error) {
	if len(value) > base64.RawURLEncoding.EncodedLen(max) {
		return nil, ErrProtocol
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) == 0 || len(raw) > max || b64(raw) != value {
		return nil, ErrProtocol
	}
	return raw, nil
}
func nonce(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", ErrProtocol
	}
	return b64(raw), nil
}
func isNonce(value string, size int) bool {
	raw, err := unb64(value, size)
	if err != nil {
		return false
	}
	var aggregate byte
	for _, v := range raw {
		aggregate |= v
	}
	return aggregate != 0
}
func isDigest(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func frameLimit(kind byte) int {
	switch kind {
	case 1:
		return 65536
	case 4:
		return admissionResultLimit
	case 2:
		return 16384
	case 3:
		return 2048
	}
	return 0
}
func encodeFrame(kind byte, body any) ([]byte, error) {
	raw, err := canon(body)
	if err != nil || frameLimit(kind) == 0 || len(raw) > frameLimit(kind) {
		return nil, ErrProtocol
	}
	frame := make([]byte, 12+len(raw))
	binary.BigEndian.PutUint32(frame[:4], uint32(8+len(raw)))
	copy(frame[4:8], "XTBS")
	frame[8] = 1
	frame[9] = kind
	binary.BigEndian.PutUint16(frame[10:12], uint16(kind))
	copy(frame[12:], raw)
	return frame, nil
}
func writeFrame(w io.Writer, frame []byte) error {
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}
func readFrame(r io.Reader, kind byte, dst any) ([]byte, error) {
	var header [12]byte
	if _, err := io.ReadFull(r, header[:4]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:4])
	if length <= 8 || length > uint32(frameLimit(kind)+8) || frameLimit(kind) == 0 {
		return nil, ErrProtocol
	}
	if _, err := io.ReadFull(r, header[4:]); err != nil {
		return nil, err
	}
	if string(header[4:8]) != "XTBS" || header[8] != 1 || header[9] != kind || binary.BigEndian.Uint16(header[10:]) != uint16(kind) {
		return nil, ErrProtocol
	}
	frame := make([]byte, 4+int(length))
	copy(frame, header[:])
	if _, err := io.ReadFull(r, frame[12:]); err != nil {
		clear(frame)
		return nil, err
	}
	if err := strict(frame[12:], dst); err != nil {
		clear(frame)
		return nil, err
	}
	return frame, nil
}
