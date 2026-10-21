package bootstrapauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/enrollment"
)

// RunClient owns raw on every return path and returns no reusable connection.
// ctx/Revocation live for the complete TLS/application exchange, not only Dial.
// Once proof submission starts, an error without a verified final result also
// returns commit-unknown: the sponsor may have committed before the reply was
// lost. The caller must reconcile that invite instead of retrying consumption.
func RunClient(parent context.Context, raw net.Conn, cfg ClientConfig) (resultOutcome Outcome, resultErr error) {
	if raw == nil {
		return Outcome{}, ErrConfig
	}
	if parent == nil || cfg.Clock == nil || cfg.Revocation == nil || cfg.Authority == nil || cfg.AuthProvider == nil || cfg.Authenticator == nil || !validLimits(cfg.Limits) || !keysetFor(cfg.BookID, cfg.ServerNodeID, cfg.ServerKeySet) || cfg.Ingress.Helper != cfg.ServerNodeID || cfg.Ingress.Service != enrollment.BootstrapService {
		_ = raw.Close()
		return Outcome{}, ErrConfig
	}
	ctx, cancel := context.WithTimeout(parent, cfg.Limits.SessionBudget)
	defer cancel()
	var once sync.Once
	closeRaw := func() { once.Do(func() { _ = raw.Close() }) }
	defer closeRaw()
	stop := watch(ctx, cfg.Revocation, func() { cancel(); closeRaw() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return Outcome{}, ErrTransport
	}
	join, err := enrollment.VerifyJoin(cfg.Join.Bytes(), cfg.BookID, cfg.Join.Body().Identity.NodeID, cfg.Clock(), cfg.EnrollmentLimits)
	if err != nil {
		return Outcome{}, ErrAuthority
	}
	if err := admissionVerifierRequired(join, cfg.AdmissionVerifier); err != nil {
		return Outcome{}, err
	}
	invite, err := enrollment.VerifyInvite(ctx, cfg.Invite.Bytes(), join, cfg.ServerNodeID, cfg.Authority, cfg.Clock(), cfg.EnrollmentLimits)
	if err != nil {
		return Outcome{}, ErrAuthority
	}
	view, end, err := snapshot(ctx, cfg.AuthProvider, join, invite, Initial, cfg.Clock(), cfg.Limits.AuthorizationBudget, cfg.BookID, cfg.ServerNodeID, cfg.ServerKeySet, cfg.Ingress)
	if err != nil {
		return Outcome{}, err
	}
	var authMu sync.Mutex
	check := func(phase Phase) error {
		authMu.Lock()
		defer authMu.Unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if cfg.Revocation.Err() != nil {
			return ErrAuthority
		}
		current, currentEnd, err := snapshot(ctx, cfg.AuthProvider, join, invite, phase, cfg.Clock(), cfg.Limits.AuthorizationBudget, cfg.BookID, cfg.ServerNodeID, cfg.ServerKeySet, cfg.Ingress)
		if err != nil || current != view || !currentEnd.After(cfg.Clock()) {
			return ErrAuthority
		}
		return nil
	}
	secure := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, InsecureSkipVerify: true, SessionTicketsDisabled: true, ClientSessionCache: nil, Renegotiation: tls.RenegotiateNever, VerifyConnection: func(state tls.ConnectionState) error {
		if err := check(TLSPhase); err != nil {
			return err
		}
		return verifyServerTLS(state, cfg.ServerKeySet, cfg.Clock())
	}})
	if secure.HandshakeContext(ctx) != nil {
		return Outcome{}, ErrPeer
	}
	state := secure.ConnectionState()
	if !state.HandshakeComplete || verifyServerTLS(state, cfg.ServerKeySet, cfg.Clock()) != nil {
		return Outcome{}, ErrPeer
	}
	deadline = minTime(deadline, end, state.PeerCertificates[0].NotAfter)
	appCtx, appCancel := context.WithDeadline(ctx, deadline)
	defer appCancel()
	appStop := watch(appCtx, cfg.Revocation, func() { cancel(); closeRaw() })
	defer appStop()
	if raw.SetDeadline(deadline) != nil {
		return Outcome{}, ErrTransport
	}
	clientNonce, err := nonce(32)
	if err != nil {
		return Outcome{}, err
	}
	start := startWire{Join: b64(join.Bytes()), Invite: b64(invite.Bytes()), Nonce: clientNonce, Helper: cfg.Ingress.Helper, Inbound: cfg.Ingress.InboundID, Service: cfg.Ingress.Service, View: view}
	if len(join.Bytes()) > 8192 || len(invite.Bytes()) > 16384 {
		return Outcome{}, ErrProtocol
	}
	f1, err := encodeFrame(1, start)
	if err != nil {
		return Outcome{}, err
	}
	if err := writeFrame(secure, f1); err != nil {
		return Outcome{}, err
	}
	monitorCtx, monitorCancel := context.WithCancel(appCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(cfg.Limits.MonitorInterval)
		defer ticker.Stop()
		for {
			select {
			case <-monitorCtx.Done():
				return
			case <-ticker.C:
				if check(MonitorPhase) != nil {
					cancel()
					closeRaw()
					return
				}
			}
		}
	}()
	defer func() { monitorCancel(); <-done }()
	var challenge challengeWire
	f2, err := readFrame(secure, 2, &challenge)
	if err != nil {
		return Outcome{}, err
	}
	c := challenge.Context
	if !isNonce(c.ServerNonce, 32) || !isNonce(c.Instance, 16) || c.Deadline == 0 || c.Deadline >= 253402300799 || !time.Unix(int64(c.Deadline), 0).After(cfg.Clock()) || time.Unix(int64(c.Deadline), 0).After(deadline) || !recipeValid(c.Recipe, join, invite, view, cfg.Clock()) {
		return Outcome{}, ErrProtocol
	}
	exporter, err := state.ExportKeyingMaterial("EXPORTER-Channel-Binding", []byte{}, 32)
	if err != nil {
		return Outcome{}, ErrPeer
	}
	expected := makeContext(join, invite, cfg.Ingress, view, view, clientNonce, c.ServerNonce, c.Instance, state, state.PeerCertificates[0].Raw, exporter, time.Unix(int64(c.Deadline), 0), c.Recipe, f1, cfg.ServerKeySet)
	actualBytes, err := canon(c)
	if err != nil || len(actualBytes) > 8192 {
		return Outcome{}, ErrProtocol
	}
	expectedBytes, _ := canon(expected)
	if !bytes.Equal(actualBytes, expectedBytes) {
		return Outcome{}, ErrProtocol
	}
	if _, err := recipeApproval(appCtx, c.Recipe, invite, cfg.Authority, cfg.Clock()); err != nil {
		return Outcome{}, err
	}
	if err := check(ChallengePhase); err != nil {
		return Outcome{}, err
	}
	enc, err := unb64(challenge.Enc, 32)
	if err != nil {
		return Outcome{}, err
	}
	ciphertext, err := unb64(challenge.Ciphertext, 48)
	if err != nil {
		return Outcome{}, err
	}
	proofCtx, proofCancel := context.WithDeadline(appCtx, time.Unix(int64(c.Deadline), 0))
	defer proofCancel()
	proofStop := watch(proofCtx, cfg.Revocation, func() { cancel(); closeRaw() })
	defer proofStop()
	t2 := digest("xtier/bootstrap/transcript/v1", []byte{1}, f1, []byte{2}, f2)
	proof, err := cfg.Authenticator.prove(proofCtx, join, c, enrollment.LiveChallenge{Encapsulated: enc, Ciphertext: ciphertext}, t2)
	if err != nil {
		return Outcome{}, err
	}
	if err := check(ProofPhase); err != nil {
		return Outcome{}, err
	}
	f3, err := encodeFrame(3, proof)
	proof.Response = ""
	if err != nil {
		return Outcome{}, err
	}
	defer clear(f3)
	// Register uncertainty before the first write. Even a partial write can
	// leave the caller unable to establish what the sponsor received or stored.
	submitted := Outcome{State: "commit-unknown", Reason: "commit-unknown", InstanceID: c.Instance, InviteDigest: invite.Digest()}
	verifiedResult := false
	defer func() {
		if resultErr != nil && !verifiedResult {
			resultOutcome = submitted
		}
	}()
	if err := writeFrame(secure, f3); err != nil {
		return Outcome{}, err
	}
	t3 := digest("xtier/bootstrap/authenticated-transcript/v1", t2[:], []byte{1}, f3)
	clear(f3)
	var result resultWire
	f4, err := readFrame(secure, 4, &result)
	if err != nil {
		return Outcome{}, err
	}
	if join.Version() == enrollment.Version && len(f4)-12 > legacyResultLimit {
		return Outcome{}, ErrProtocol
	}
	if err := check(ResultPhase); err != nil {
		return Outcome{}, err
	}
	baseRaw, err := canon(result.resultBase)
	if err != nil {
		return Outcome{}, err
	}
	want := hexHash(digest("xtier/bootstrap/result/v1", t3[:], []byte{2}, baseRaw))
	if result.Instance != c.Instance || result.Invite != invite.Digest() || result.Transcript != hexHash(t3) || subtle.ConstantTimeCompare([]byte(want), []byte(result.Commitment)) != 1 {
		return Outcome{}, ErrProtocol
	}
	outcome := Outcome{State: result.Outcome, Reason: result.Reason, InstanceID: c.Instance, InviteDigest: result.Invite, MembershipDigest: result.MembershipDigest, CheckpointDigest: result.CheckpointDigest}
	switch result.Outcome {
	case "membership-prepared":
		if result.Reason != "none" {
			return Outcome{}, ErrProtocol
		}
		wire, err := artifact(result.Membership, MaxMembershipArtifactBytes)
		if err != nil {
			return Outcome{}, err
		}
		record, err := verifyArtifact(proofCtx, wire, c.Recipe, invite, cfg.Authority, cfg.Clock())
		if err != nil || record.Digest() != result.MembershipDigest {
			return Outcome{}, ErrAuthority
		}
		var proof []byte
		if join.Version() == enrollment.Version {
			if result.Checkpoint != "" || result.CheckpointDigest != "" {
				return Outcome{}, ErrProtocol
			}
		} else {
			proof, err = artifact(result.Checkpoint, MaxAdmissionProofBytes)
			if err != nil || !isDigest(string(result.CheckpointDigest)) || admissionDigest(proof) != result.CheckpointDigest {
				return Outcome{}, ErrProtocol
			}
		}
		if err := verifyAdmission(proofCtx, cfg.AdmissionVerifier, join, invite, c.Recipe, wire, proof, cfg.Clock(), cfg.Limits.AuthorizationBudget); err != nil {
			return Outcome{}, err
		}
		if join.Version() == enrollment.OperationalJoinVersion {
			if err := check(ResultPhase); err != nil {
				return Outcome{}, err
			}
		}
		outcome.Membership = wire
		outcome.Checkpoint = proof
	case "rejected", "commit-unknown":
		if result.Membership != "" || result.MembershipDigest != "" || result.Checkpoint != "" || result.CheckpointDigest != "" {
			return Outcome{}, ErrProtocol
		}
		if result.Outcome == "commit-unknown" && result.Reason != "commit-unknown" || result.Outcome == "rejected" && result.Reason != "storage-failed" {
			return Outcome{}, ErrProtocol
		}
	default:
		return Outcome{}, ErrProtocol
	}
	verifiedResult = true
	return outcome, nil
}
