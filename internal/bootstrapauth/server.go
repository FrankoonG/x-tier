package bootstrapauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

func (o *ServerOwner) Accept(ctx context.Context, raw net.Conn, ingress ActualIngress) (Outcome, error) {
	if raw == nil {
		return Outcome{}, ErrConfig
	}
	s, err := o.begin(ctx, raw)
	if err != nil {
		_ = raw.Close()
		return Outcome{}, err
	}
	defer s.finish()
	s.ingress = ingress
	if ingress.Helper != o.cfg.ServerNodeID || ingress.Service != enrollment.BootstrapService || ingress.InboundID == "" {
		return Outcome{}, ErrConfig
	}
	stop := watch(s.ctx, o.cfg.Revocation, func() { s.cancel(); s.closeRaw() })
	defer stop()
	if err := raw.SetDeadline(s.deadline); err != nil {
		return Outcome{}, ErrTransport
	}
	certificate, err := makeCertificate(o.cfg.Material, o.cfg.ServerKeySet, o.cfg.Clock())
	if err != nil {
		return Outcome{}, err
	}
	s.tls = tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{certificate}, ClientAuth: tls.NoClientCert, SessionTicketsDisabled: true, Renegotiation: tls.RenegotiateNever})
	if s.tls.HandshakeContext(s.ctx) != nil {
		return Outcome{}, ErrPeer
	}
	state := s.tls.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.DidResume || state.NegotiatedProtocol != ALPN || !state.HandshakeComplete {
		return Outcome{}, ErrPeer
	}
	var start startWire
	f1, err := readFrame(s.tls, 1, &start)
	if err != nil {
		return Outcome{}, err
	}
	defer clear(f1)
	if start.Helper != ingress.Helper || start.Inbound != ingress.InboundID || start.Service != ingress.Service || !isNonce(start.Nonce, 32) {
		return Outcome{}, ErrProtocol
	}
	joinRaw, err := artifact(start.Join, 8192)
	if err != nil {
		return Outcome{}, err
	}
	inviteRaw, err := artifact(start.Invite, 16384)
	if err != nil {
		return Outcome{}, err
	}
	var preview struct {
		Join enrollment.JoinBody `json:"join"`
	}
	if json.Unmarshal(joinRaw, &preview) != nil {
		return Outcome{}, ErrProtocol
	}
	s.join, err = enrollment.VerifyJoin(joinRaw, o.cfg.BookID, preview.Join.Identity.NodeID, o.cfg.Clock(), o.cfg.EnrollmentLimits)
	if err != nil {
		return Outcome{}, ErrAuthority
	}
	if err := admissionVerifierRequired(s.join, o.cfg.AdmissionVerifier); err != nil {
		return Outcome{}, err
	}
	s.invite, err = enrollment.VerifyInvite(s.ctx, inviteRaw, s.join, o.cfg.ServerNodeID, o.cfg.Authority, o.cfg.Clock(), o.cfg.EnrollmentLimits)
	if err != nil {
		return Outcome{}, ErrAuthority
	}
	view, end, err := snapshot(s.ctx, o.cfg.AuthProvider, s.join, s.invite, Initial, o.cfg.Clock(), o.cfg.Limits.AuthorizationBudget, o.cfg.BookID, o.cfg.ServerNodeID, o.cfg.ServerKeySet, ingress)
	if err != nil || view != start.View {
		return Outcome{}, ErrAuthority
	}
	s.view = view
	s.deadline = minTime(s.deadline, end, certificate.Leaf.NotAfter)
	s.deadline = time.Unix(s.deadline.Unix(), 0)
	if !s.deadline.After(o.cfg.Clock()) {
		return Outcome{}, ErrExpired
	}
	appCtx, cancel := context.WithDeadline(s.ctx, s.deadline)
	defer cancel()
	s.ctx = appCtx
	if err := raw.SetDeadline(s.deadline); err != nil {
		return Outcome{}, ErrTransport
	}
	appStop := watch(s.ctx, o.cfg.Revocation, func() { s.cancel(); s.closeRaw() })
	defer appStop()
	s.recipe, err = o.cfg.Recipes.PrepareRecipe(s.ctx, s.join, s.invite, o.cfg.Clock())
	if err != nil {
		return Outcome{}, ErrAuthority
	}
	s.recipe = clone(s.recipe)
	if !recipeValid(s.recipe, s.join, s.invite, s.view, o.cfg.Clock()) {
		return Outcome{}, ErrAuthority
	}
	if _, err := recipeApproval(s.ctx, s.recipe, s.invite, o.cfg.Authority, o.cfg.Clock()); err != nil {
		return Outcome{}, err
	}
	if err := s.check(ChallengePhase); err != nil {
		return Outcome{}, err
	}
	s.instance, err = nonce(16)
	if err != nil {
		return Outcome{}, err
	}
	serverNonce, err := nonce(32)
	if err != nil {
		return Outcome{}, err
	}
	exporter, err := state.ExportKeyingMaterial("EXPORTER-Channel-Binding", []byte{}, 32)
	if err != nil {
		return Outcome{}, ErrPeer
	}
	c := makeContext(s.join, s.invite, ingress, s.view, start.View, start.Nonce, serverNonce, s.instance, state, certificate.Certificate[0], exporter, s.deadline, s.recipe, f1, o.cfg.ServerKeySet)
	contextRaw, err := canon(c)
	if err != nil || len(contextRaw) > 8192 {
		return Outcome{}, ErrProtocol
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return Outcome{}, ErrProtocol
	}
	defer clear(challenge)
	secret, err := enrollment.NewBootstrapSecret(challenge, o.cfg.EnrollmentLimits)
	if err != nil {
		return Outcome{}, ErrConfig
	}
	defer secret.Destroy()
	sealed, err := enrollment.SealLiveChallenge(s.join, contextRaw, secret)
	if err != nil {
		return Outcome{}, ErrProtocol
	}
	f2, err := encodeFrame(2, challengeWire{c, b64(sealed.Encapsulated), b64(sealed.Ciphertext)})
	if err != nil {
		return Outcome{}, err
	}
	if err = writeFrame(s.tls, f2); err != nil {
		return Outcome{}, err
	}
	monitorCtx, monitorCancel := context.WithCancel(s.ctx)
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(o.cfg.Limits.MonitorInterval)
		defer ticker.Stop()
		for {
			select {
			case <-monitorCtx.Done():
				return
			case <-ticker.C:
				if s.check(MonitorPhase) != nil {
					s.cancel()
					s.closeRaw()
					return
				}
			}
		}
	}()
	defer func() { monitorCancel(); <-monitorDone }()
	var proof applicantProof
	f3, err := readFrame(s.tls, 3, &proof)
	if err != nil {
		return Outcome{}, err
	}
	defer clear(f3)
	response, err := unb64(proof.Response, 32)
	if err != nil {
		return Outcome{}, ErrProtocol
	}
	defer clear(response)
	signature, err := unb64(proof.Signature, 64)
	if err != nil {
		return Outcome{}, ErrProtocol
	}
	t2 := digest("xtier/bootstrap/transcript/v1", []byte{1}, f1, []byte{2}, f2)
	hr := digest("xtier/bootstrap/recipient-challenge/v1", response)
	signBytes, _ := canon(signInput{1, "applicant", s.instance, hexHash(t2), hexHash(hr)})
	if proof.Instance != s.instance || subtle.ConstantTimeCompare(challenge, response) != 1 || !s.join.Body().Identity.Verify(proofPurpose, signBytes, signature) {
		return Outcome{}, ErrAuthority
	}
	if err := s.check(ProofPhase); err != nil {
		return Outcome{}, err
	}
	s.transcript = digest("xtier/bootstrap/authenticated-transcript/v1", t2[:], []byte{1}, f3)
	proof.Response = ""
	clear(response)
	clear(challenge)
	secret.Destroy()
	s.evidence = make([]byte, 32)
	if _, err := rand.Read(s.evidence); err != nil {
		return Outcome{}, ErrReceipt
	}
	s.binding = enrollment.ChannelBinding{BookID: o.cfg.BookID, InviteID: s.invite.Header().InviteID, IntendedNode: s.join.Body().Identity.NodeID, EnrollmentKey: s.join.Body().EnrollmentKey, Sponsor: o.cfg.ServerNodeID, Helper: enrollment.Helper{NodeID: ingress.Helper, InboundID: ingress.InboundID}, Service: enrollment.BootstrapService, Binding: addressbook.Digest(hexHash(s.transcript)), ValidUntil: s.deadline, SponsorCapabilityDigest: s.view.Admit.CapabilityDigest, HelperCapabilityDigest: s.view.Helper.CapabilityDigest, TrustBindingDigest: s.view.Trust}
	o.mu.Lock()
	if s.invalid || s.ctx.Err() != nil {
		o.mu.Unlock()
		return Outcome{}, ErrClosed
	}
	s.state = proven
	o.mu.Unlock()
	call, err := s.call()
	if err != nil {
		return Outcome{}, err
	}
	if err := s.check(ConsumePhase); err != nil {
		return Outcome{}, err
	}
	artifacts, consumeErr := o.cfg.Consumer.Consume(s.ctx, call)
	o.mu.Lock()
	receiptState := s.state
	if receiptState == claimed {
		s.state = uncertain
		receiptState = uncertain
	}
	o.mu.Unlock()
	outcome := Outcome{InstanceID: s.instance, InviteDigest: s.invite.Digest(), State: "rejected", Reason: "storage-failed"}
	if receiptState == uncertain || receiptState == committed && consumeErr != nil || errors.Is(consumeErr, &enrollment.Error{Reason: enrollment.CommitUnknown}) {
		outcome.State = "commit-unknown"
		outcome.Reason = "commit-unknown"
	} else if receiptState == committed && consumeErr == nil {
		// Durable consumption is known, but the peer must reconcile if current
		// authorization/artifact checks prevent us from delivering its result.
		outcome.State = "commit-unknown"
		outcome.Reason = "commit-unknown"
		if err := s.check(ResultPhase); err != nil {
			return outcome, err
		}
		record, err := verifyArtifact(s.ctx, artifacts.Membership, s.recipe, s.invite, o.cfg.Authority, o.cfg.Clock())
		if err != nil {
			return outcome, err
		}
		if err := verifyAdmission(s.ctx, o.cfg.AdmissionVerifier, s.join, s.invite, s.recipe, artifacts.Membership, artifacts.Checkpoint, o.cfg.Clock(), o.cfg.Limits.AuthorizationBudget); err != nil {
			return outcome, err
		}
		if s.join.Version() == enrollment.OperationalJoinVersion {
			if err := s.check(ResultPhase); err != nil {
				return outcome, err
			}
		}
		outcome.State = "membership-prepared"
		outcome.Reason = "none"
		outcome.Membership = append([]byte(nil), artifacts.Membership...)
		outcome.MembershipDigest = record.Digest()
		outcome.Checkpoint = append([]byte(nil), artifacts.Checkpoint...)
		outcome.CheckpointDigest = admissionDigest(outcome.Checkpoint)
	}
	base := resultBase{Instance: s.instance, Outcome: outcome.State, Reason: outcome.Reason, Invite: s.invite.Digest(), Membership: b64(outcome.Membership), MembershipDigest: outcome.MembershipDigest, Checkpoint: b64(outcome.Checkpoint), CheckpointDigest: outcome.CheckpointDigest, Transcript: hexHash(s.transcript)}
	baseRaw, _ := canon(base)
	result := resultWire{base, hexHash(digest("xtier/bootstrap/result/v1", s.transcript[:], []byte{2}, baseRaw))}
	f4, err := encodeFrame(4, result)
	if err != nil {
		return outcome, err
	}
	if err := writeFrame(s.tls, f4); err != nil {
		return outcome, err
	}
	return outcome, consumeErr
}

func makeContext(join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, ingress ActualIngress, server, client securityView, clientNonce, serverNonce, instance string, state tls.ConnectionState, certificate, exporter []byte, deadline time.Time, recipe GrantRecipe, f1 []byte, keys nodekeys.VerifiedKeySet) challengeContext {
	j, i := join.Body(), invite.Header()
	cert := sha256.Sum256(certificate)
	key, _ := keys.Key(nodekeys.PurposeNodeSession)
	return challengeContext{Version: 1, Protocol: "xtier-bootstrap", ALPN: ALPN, ApplicantRole: "applicant", ServerRole: "admin-sponsor-direct-helper", Mode: 0, KEM: 32, KDF: 1, AEAD: 1, Book: j.BookID, Applicant: j.Identity.NodeID, Sponsor: i.Sponsor, Helper: ingress.Helper, Inbound: ingress.InboundID, Service: ingress.Service, Group: j.Group, Join: join.Digest(), Invite: invite.Digest(), RequestID: j.RequestID, InviteID: i.InviteID, JoinNonce: j.Nonce, InviteNonce: i.Nonce, EnrollmentKey: j.EnrollmentKey, ClientNonce: clientNonce, ServerNonce: serverNonce, Instance: instance, ClientView: client, ServerView: server, TLSVersion: state.Version, Cipher: state.CipherSuite, Certificate: hexHash(cert), SessionKeyID: key.KeyID, Exporter: b64(exporter), Deadline: uint64(deadline.Unix()), Start: hexHash(digest("xtier/bootstrap/start/v1", f1)), Recipe: recipe}
}
