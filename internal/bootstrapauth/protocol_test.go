package bootstrapauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/cloudflare/circl/hpke"
)

// scriptedApplicant uses actual TLS to exercise the production server. It can
// intentionally send a proof that the production client refuses to construct.
type scriptedApplicant struct {
	tls              *tls.Conn
	start, challenge []byte
	wire             challengeWire
}

func openApplicant(t *testing.T, raw net.Conn, cfg ClientConfig) scriptedApplicant {
	return openApplicantTLS(t, raw, cfg, nil)
}
func openApplicantTLS(t *testing.T, raw net.Conn, cfg ClientConfig, tlsConfig *tls.Config) scriptedApplicant {
	t.Helper()
	_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error { return verifyServerTLS(s, cfg.ServerKeySet, time.Now()) }}
	}
	conn := tls.Client(raw, tlsConfig)
	if err := conn.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	view, _, err := snapshot(context.Background(), cfg.AuthProvider, cfg.Join, cfg.Invite, Initial, time.Now(), cfg.Limits.AuthorizationBudget, cfg.BookID, cfg.ServerNodeID, cfg.ServerKeySet, cfg.Ingress)
	if err != nil {
		t.Fatal(err)
	}
	n, err := nonce(32)
	if err != nil {
		t.Fatal(err)
	}
	f1, err := encodeFrame(1, startWire{b64(cfg.Join.Bytes()), b64(cfg.Invite.Bytes()), n, cfg.Ingress.Helper, cfg.Ingress.InboundID, cfg.Ingress.Service, view})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, f1); err != nil {
		t.Fatal(err)
	}
	var challenge challengeWire
	f2, err := readFrame(conn, 2, &challenge)
	if err != nil {
		t.Fatal(err)
	}
	return scriptedApplicant{conn, f1, f2, challenge}
}
func (a scriptedApplicant) proof(t *testing.T, cfg ClientConfig) applicantProof {
	t.Helper()
	enc, _ := unb64(a.wire.Enc, 32)
	ciphertext, _ := unb64(a.wire.Ciphertext, 48)
	t2 := digest("xtier/bootstrap/transcript/v1", []byte{1}, a.start, []byte{2}, a.challenge)
	p, err := cfg.Authenticator.prove(context.Background(), cfg.Join, a.wire.Context, enrollment.LiveChallenge{Encapsulated: enc, Ciphertext: ciphertext}, t2)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func startAccept(t *testing.T, owner *ServerOwner, cfg ClientConfig, noDeadline bool) (net.Conn, <-chan endpointResult) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan endpointResult, 1)
	var raw net.Conn = b
	if noDeadline {
		raw = noDeadlineConn{b}
	}
	go func() {
		out, err := owner.Accept(context.Background(), raw, cfg.Ingress)
		done <- endpointResult{out, err}
	}()
	t.Cleanup(func() { _ = a.Close() })
	return a, done
}
func takeServer(t *testing.T, done <-chan endpointResult) endpointResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("server worker did not join")
		return endpointResult{}
	}
}

func TestApplicantProofCannotCrossTLSInstancesOrSignaturePurposes(t *testing.T) {
	for _, variant := range []string{"exact-replay", "rewrite-instance", "old-transcript-new-challenge", "wrong-purpose"} {
		t.Run(variant, func(t *testing.T) {
			f, server, client, _ := sessionConfigs(t)
			owner, err := NewServerOwner(server)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close(context.Background())
			raw, done := startAccept(t, owner, client, false)
			first := openApplicant(t, raw, client)
			old := first.proof(t, client)
			oldT := digest("xtier/bootstrap/transcript/v1", []byte{1}, first.start, []byte{2}, first.challenge)
			_ = raw.Close()
			if takeServer(t, done).err == nil {
				t.Fatal("missing proof accepted")
			}
			raw2, done2 := startAccept(t, owner, client, false)
			second := openApplicant(t, raw2, client)
			proof := old
			if first.wire.Context.Exporter == second.wire.Context.Exporter || first.wire.Context.Instance == second.wire.Context.Instance || first.wire.Ciphertext == second.wire.Ciphertext {
				t.Fatal("TLS instance did not refresh its challenges")
			}
			switch variant {
			case "rewrite-instance":
				proof.Instance = second.wire.Context.Instance
			case "old-transcript-new-challenge", "wrong-purpose":
				proof = second.proof(t, client)
				response, _ := unb64(proof.Response, 32)
				hr := digest("xtier/bootstrap/recipient-challenge/v1", response)
				purpose := proofPurpose
				transcript := oldT
				if variant == "wrong-purpose" {
					purpose = identity.SignaturePurpose("bootstrap-channel-proof/v2")
					transcript = digest("xtier/bootstrap/transcript/v1", []byte{1}, second.start, []byte{2}, second.challenge)
				}
				input, _ := canon(signInput{1, "applicant", proof.Instance, hexHash(transcript), hexHash(hr)})
				sig, err := f.root.Sign(purpose, input)
				if err != nil {
					t.Fatal(err)
				}
				proof.Signature = b64(sig)
			}
			frame, _ := encodeFrame(3, proof)
			if err := writeFrame(second.tls, frame); err != nil {
				t.Fatal(err)
			}
			sr := takeServer(t, done2)
			if sr.err == nil || f.issuer.calls.Load() != 0 || owner.InUse() != 0 {
				t.Fatal("spliced/cross-purpose proof consumed", variant, sr.err)
			}
		})
	}
}

// scriptedChallengeServer authenticates with the real configured node-session
// key but may send malicious application fields. Tests prove that TLS pinning
// alone does not cause RunClient to sign/decrypt an unchecked challenge.
var errScriptNoProof = errors.New("scripted server: client refused challenge")

func scriptedChallengeServer(raw net.Conn, server ServerConfig, client ClientConfig, mutate func(*challengeWire), resultMutation func(*resultWire, [32]byte)) (bool, error) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	cert, err := makeCertificate(server.Material, server.ServerKeySet, time.Now())
	if err != nil {
		return false, err
	}
	conn := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
	if err := conn.HandshakeContext(context.Background()); err != nil {
		return false, err
	}
	var start startWire
	f1, err := readFrame(conn, 1, &start)
	if err != nil {
		return false, err
	}
	view, end, err := snapshot(context.Background(), server.AuthProvider, client.Join, client.Invite, Initial, time.Now(), server.Limits.AuthorizationBudget, server.BookID, server.ServerNodeID, server.ServerKeySet, client.Ingress)
	if err != nil {
		return false, err
	}
	recipe, err := server.Recipes.PrepareRecipe(context.Background(), client.Join, client.Invite, time.Now())
	if err != nil {
		return false, err
	}
	state := conn.ConnectionState()
	exporter, err := state.ExportKeyingMaterial("EXPORTER-Channel-Binding", []byte{}, 32)
	if err != nil {
		return false, err
	}
	sn, _ := nonce(32)
	instance, _ := nonce(16)
	deadline := minTime(time.Now().Add(2*time.Second), end).Truncate(time.Second)
	c := makeContext(client.Join, client.Invite, client.Ingress, view, start.View, start.Nonce, sn, instance, state, cert.Certificate[0], exporter, deadline, recipe, f1, server.ServerKeySet)
	challenge := challengeWire{Context: c}
	if mutate != nil {
		mutate(&challenge)
	}
	// Seal the MODIFIED context with only B's public key. This deliberately
	// bypasses the friendly helper's schema guard: every sender can perform base
	// HPKE, so an AEAD failure must not be what makes C-field tests pass.
	contextRaw, err := canon(challenge.Context)
	if err != nil {
		return false, err
	}
	info := append([]byte("xtier/bootstrap-live-challenge/v1\x00"), binary.BigEndian.AppendUint32(nil, uint32(len(contextRaw)))...)
	info = append(info, contextRaw...)
	publicRaw, err := unb64(client.Join.Body().EnrollmentKey, 32)
	if err != nil {
		return false, err
	}
	public, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(publicRaw)
	if err != nil {
		return false, err
	}
	suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
	sender, err := suite.NewSender(public, info)
	if err != nil {
		return false, err
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return false, err
	}
	ciphertext, err := sealer.Seal(bytes.Repeat([]byte{0x65}, 32), nil)
	if err != nil {
		return false, err
	}
	if challenge.Enc == "" {
		challenge.Enc = b64(enc)
	}
	if challenge.Ciphertext == "" {
		challenge.Ciphertext = b64(ciphertext)
	}
	f2, err := encodeFrame(2, challenge)
	if err != nil {
		return false, err
	}
	if err := writeFrame(conn, f2); err != nil {
		return false, err
	}
	var proof applicantProof
	f3, err := readFrame(conn, 3, &proof)
	if err != nil {
		return false, errScriptNoProof
	}
	if resultMutation == nil {
		return true, nil
	}
	t2 := digest("xtier/bootstrap/transcript/v1", []byte{1}, f1, []byte{2}, f2)
	t3 := digest("xtier/bootstrap/authenticated-transcript/v1", t2[:], []byte{1}, f3)
	base := resultBase{Instance: c.Instance, Outcome: "rejected", Reason: "storage-failed", Invite: client.Invite.Digest(), Transcript: hexHash(t3)}
	baseBytes, _ := canon(base)
	result := resultWire{base, hexHash(digest("xtier/bootstrap/result/v1", t3[:], []byte{2}, baseBytes))}
	resultMutation(&result, t3)
	f4, err := encodeFrame(4, result)
	if err != nil {
		return true, err
	}
	return true, writeFrame(conn, f4)
}
func runScriptedServer(t *testing.T, server ServerConfig, client ClientConfig, mutate func(*challengeWire), resultMutation func(*resultWire, [32]byte)) (endpointResult, bool) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan struct {
		proof bool
		err   error
	}, 1)
	go func() {
		proof, err := scriptedChallengeServer(b, server, client, mutate, resultMutation)
		done <- struct {
			proof bool
			err   error
		}{proof, err}
	}()
	out, err := RunClient(context.Background(), a, client)
	select {
	case result := <-done:
		if result.err != nil && !errors.Is(result.err, errScriptNoProof) {
			t.Fatalf("script failed before refusal/result: %v", result.err)
		}
		return endpointResult{out, err}, result.proof
	case <-time.After(5 * time.Second):
		t.Fatal("scripted server leaked")
		return endpointResult{}, false
	}
}

func TestClientChecksAllContextBeforeApplicantProof(t *testing.T) {
	cases := map[string]func(*challengeWire){
		"exporter":      func(w *challengeWire) { w.Context.Exporter = b64(bytes.Repeat([]byte{9}, 32)) },
		"helper":        func(w *challengeWire) { w.Context.Helper = identity.NodeID(strings.Repeat("a", 64)) },
		"inbound":       func(w *challengeWire) { w.Context.Inbound = "admin-entry" },
		"service":       func(w *challengeWire) { w.Context.Service = "address-sync" },
		"group":         func(w *challengeWire) { w.Context.Group = "other" },
		"role":          func(w *challengeWire) { w.Context.ApplicantRole = "sponsor" },
		"suite":         func(w *challengeWire) { w.Context.AEAD = 2 },
		"start":         func(w *challengeWire) { w.Context.Start = strings.Repeat("0", 64) },
		"certificate":   func(w *challengeWire) { w.Context.Certificate = strings.Repeat("0", 64) },
		"key-role":      func(w *challengeWire) { w.Context.SessionKeyID = "record-signing" },
		"policy":        func(w *challengeWire) { w.Context.ClientView.Sequence++ },
		"recipe-parent": func(w *challengeWire) { w.Context.Recipe.Payload.Parent.ID = "other-parent" },
		"recipe-grant-id": func(w *challengeWire) {
			w.Context.Recipe.Payload.ID = "other-grant"
			w.Context.Recipe.Payload.ResourceID = "other-grant"
		},
		"recipe-not-before": func(w *challengeWire) { w.Context.Recipe.Payload.NotBefore-- },
		"expired":           func(w *challengeWire) { w.Context.Deadline = uint64(time.Now().Add(-time.Second).Unix()) },
		"future":            func(w *challengeWire) { w.Context.Deadline = uint64(time.Now().Add(time.Hour).Unix()) },
		"overflow":          func(w *challengeWire) { w.Context.Deadline = 253402300799 },
		"enc":               func(w *challengeWire) { w.Enc = b64(bytes.Repeat([]byte{1}, 32)) },
		"ciphertext":        func(w *challengeWire) { w.Ciphertext = b64(bytes.Repeat([]byte{1}, 48)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			_, server, client, _ := sessionConfigs(t)
			cr, proof := runScriptedServer(t, server, client, mutate, nil)
			if cr.err == nil || proof {
				t.Fatal("client signed a modified context", cr.err)
			}
		})
	}
}

func TestResultCommitmentHasNoSelfReferenceAndNoUnverifiedArtifact(t *testing.T) {
	for _, variant := range []string{"valid-rejection", "wrong-self-hash", "changed-result", "changed-transcript", "unknown-with-artifact", "unverified-checkpoint"} {
		t.Run(variant, func(t *testing.T) {
			f, server, client, _ := sessionConfigs(t)
			cr, proof := runScriptedServer(t, server, client, nil, func(r *resultWire, t3 [32]byte) {
				switch variant {
				case "wrong-self-hash":
					raw, _ := canon(r)
					r.Commitment = hexHash(digest("xtier/bootstrap/result/v1", t3[:], []byte{2}, raw))
					return
				case "changed-result":
					r.Reason = "none"
					return
				case "changed-transcript":
					r.Transcript = strings.Repeat("0", 64)
				case "unknown-with-artifact":
					r.Outcome = "commit-unknown"
					r.Reason = "commit-unknown"
					r.Membership = b64(f.issuer.record.Bytes())
					r.MembershipDigest = f.issuer.record.Digest()
				case "unverified-checkpoint":
					r.Outcome = "membership-prepared"
					r.Reason = "none"
					r.Membership = b64(f.issuer.record.Bytes())
					r.MembershipDigest = f.issuer.record.Digest()
					r.Checkpoint = "e30"
					r.CheckpointDigest = r.MembershipDigest
				}
				raw, _ := canon(r.resultBase)
				r.Commitment = hexHash(digest("xtier/bootstrap/result/v1", t3[:], []byte{2}, raw))
			})
			if !proof {
				t.Fatal("test never reached Result")
			}
			if variant == "valid-rejection" {
				if cr.err != nil || cr.out.State != "rejected" {
					t.Fatal(cr.err)
				}
			} else if cr.err == nil || cr.out.State != "commit-unknown" || cr.out.Reason != "commit-unknown" || cr.out.InviteDigest != client.Invite.Digest() || !isNonce(cr.out.InstanceID, 16) || len(cr.out.Membership) != 0 || cr.out.MembershipDigest != "" {
				t.Fatal("modified result was accepted or lost submission uncertainty", variant, cr.out.State, cr.err)
			}
		})
	}
}

func TestFrameGrammarRejectsMalformedAndAmbiguousInputs(t *testing.T) {
	proof := applicantProof{"instance", "response", "signature"}
	valid, err := encodeFrame(3, proof)
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"magic", "version", "type", "sequence", "little-endian", "oversize", "short", "unknown-field", "duplicate", "missing", "noncanonical", "fractional", "overflow"} {
		t.Run(variant, func(t *testing.T) {
			frame := bytes.Clone(valid)
			switch variant {
			case "magic":
				frame[4] = 'Z'
			case "version":
				frame[8] = 2
			case "type":
				frame[9] = 1
			case "sequence":
				frame[11] = 2
			case "little-endian":
				binary.LittleEndian.PutUint32(frame[:4], uint32(len(frame)-4))
			case "oversize":
				binary.BigEndian.PutUint32(frame[:4], 2057)
			case "short":
				frame = frame[:11]
			default:
				body := string(frame[12:])
				switch variant {
				case "unknown-field":
					body = strings.Replace(body, "{", "{\"extra\":1,", 1)
				case "duplicate":
					body = strings.Replace(body, "{", "{\"instance_id\":\"x\",", 1)
				case "missing":
					body = `{"challenge_response":"response","signature":"signature"}`
				case "noncanonical":
					body = " " + body
				case "fractional":
					body = `{"challenge_response":"response","instance_id":1.5,"signature":"signature"}`
				case "overflow":
					body = `{"challenge_response":"response","instance_id":9007199254740992,"signature":"signature"}`
				}
				frame = append(frame[:12], []byte(body)...)
				binary.BigEndian.PutUint32(frame[:4], uint32(len(frame)-4))
			}
			var parsed applicantProof
			if _, err := readFrame(bytes.NewReader(frame), 3, &parsed); err == nil {
				t.Fatal("accepted", variant)
			}
		})
	}
	var parsed applicantProof
	if raw, err := readFrame(bytes.NewReader(valid), 3, &parsed); err != nil || !bytes.Equal(valid, raw) || parsed != proof {
		t.Fatal("canonical frame rejected", err)
	}
	// Whole second messages cannot be parsed as the expected next type.
	if _, err := readFrame(bytes.NewReader(valid), 4, &resultWire{}); !errors.Is(err, ErrProtocol) {
		t.Fatal("repeated proof accepted as result")
	}
	if err := strict([]byte(`{"deadline":1.5}`), &struct {
		Deadline uint64 `json:"deadline"`
	}{}); err == nil {
		t.Fatal("fractional deadline accepted")
	}
	if err := strict([]byte(`{"deadline":18446744073709551616}`), &struct {
		Deadline uint64 `json:"deadline"`
	}{}); err == nil {
		t.Fatal("overflow deadline accepted")
	}
	if err := writeFrame(shortWriter{}, valid); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("zero writer spun")
	}
	if _, err := json.Marshal(ConsumeCall{}); err == nil {
		t.Fatal("receipt serialized")
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }
