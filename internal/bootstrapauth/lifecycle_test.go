package bootstrapauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

func TestServerPostTLSWatchdogRevocationAndCloseJoinWorkers(t *testing.T) {
	for _, mode := range []string{"deadline", "close", "revocation", "authority-change"} {
		t.Run(mode, func(t *testing.T) {
			f, server, client, _ := sessionConfigs(t)
			rev, cancel := context.WithCancel(context.Background())
			defer cancel()
			server.Revocation = rev
			server.Limits.SessionBudget = 2 * time.Second
			owner, err := NewServerOwner(server)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close(context.Background())
			raw, done := startAccept(t, owner, client, true)
			app := openApplicant(t, raw, client)
			switch mode {
			case "close":
				ctx, c := context.WithTimeout(context.Background(), time.Second)
				defer c()
				if err := owner.Close(ctx); err != nil {
					t.Fatal(err)
				}
			case "revocation":
				cancel()
			case "authority-change":
				f.auth.deny.Store(true)
			}
			sr := takeServer(t, done)
			if sr.err == nil || owner.InUse() != 0 || f.issuer.calls.Load() != 0 {
				t.Fatal("post-TLS challenge survived stop", mode, sr.err)
			}
			var one [1]byte
			if _, err := app.tls.Read(one[:]); err == nil {
				t.Fatal("underlying stream remained reusable")
			}
		})
	}
}

func TestClientPostTLSWatchdogClosesNoDeadlineTransport(t *testing.T) {
	for _, mode := range []string{"deadline", "revocation", "authority-change"} {
		t.Run(mode, func(t *testing.T) {
			f, server, client, _ := sessionConfigs(t)
			client.Limits.SessionBudget = 200 * time.Millisecond
			rev, cancel := context.WithCancel(context.Background())
			defer cancel()
			client.Revocation = rev
			cert, err := makeCertificate(server.Material, server.ServerKeySet, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			a, b := net.Pipe()
			ready := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				defer b.Close()
				conn := tls.Server(noDeadlineConn{b}, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
				if err := conn.HandshakeContext(context.Background()); err != nil {
					done <- err
					return
				}
				var start startWire
				if _, err := readFrame(conn, 1, &start); err != nil {
					done <- err
					return
				}
				close(ready)
				var one [1]byte
				_, err := conn.Read(one[:])
				done <- err
			}()
			clientDone := make(chan endpointResult, 1)
			go func() {
				out, err := RunClient(context.Background(), noDeadlineConn{a}, client)
				clientDone <- endpointResult{out, err}
			}()
			select {
			case <-ready:
			case <-time.After(time.Second):
				t.Fatal("client did not reach application exchange")
			}
			switch mode {
			case "revocation":
				cancel()
			case "authority-change":
				f.auth.deny.Store(true)
			}
			select {
			case result := <-clientDone:
				if result.err == nil {
					t.Fatal("stalled client succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("client failed to close blocked application read")
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("server transport remained live")
				}
			case <-time.After(time.Second):
				t.Fatal("server read did not unblock")
			}
		})
	}
}

func TestRealTLSRejectsDowngradeAndWrongALPN(t *testing.T) {
	for _, mode := range []string{"tls12", "wrong-alpn", "missing-alpn"} {
		t.Run(mode, func(t *testing.T) {
			f, server, client, _ := sessionConfigs(t)
			owner, err := NewServerOwner(server)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close(context.Background())
			raw, done := startAccept(t, owner, client, false)
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, InsecureSkipVerify: true, NextProtos: []string{ALPN}}
			switch mode {
			case "tls12":
				cfg.MinVersion = tls.VersionTLS12
				cfg.MaxVersion = tls.VersionTLS12
			case "wrong-alpn":
				cfg.NextProtos = []string{"xtier-node/1"}
			case "missing-alpn":
				cfg.NextProtos = nil
			}
			conn := tls.Client(raw, cfg)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = conn.HandshakeContext(ctx)
			_ = raw.Close()
			sr := takeServer(t, done)
			if sr.err == nil || f.issuer.calls.Load() != 0 {
				t.Fatal("unsupported TLS context admitted", mode)
			}
		})
	}
}

type recordingSessionCache struct {
	tls.ClientSessionCache
	puts atomic.Int64
}

func (c *recordingSessionCache) Put(key string, state *tls.ClientSessionState) {
	if state != nil {
		c.puts.Add(1)
	}
	c.ClientSessionCache.Put(key, state)
}
func TestRealTLSServerNeverIssuesResumptionTickets(t *testing.T) {
	_, server, client, _ := sessionConfigs(t)
	owner, err := NewServerOwner(server)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	cache := &recordingSessionCache{ClientSessionCache: tls.NewLRUClientSessionCache(2)}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, ServerName: "bootstrap.invalid", InsecureSkipVerify: true, ClientSessionCache: cache, VerifyConnection: func(s tls.ConnectionState) error { return verifyServerTLS(s, client.ServerKeySet, time.Now()) }}
	for i := 0; i < 2; i++ {
		raw, done := startAccept(t, owner, client, false)
		app := openApplicantTLS(t, raw, client, tlsConfig)
		if app.tls.ConnectionState().DidResume {
			t.Fatal("server resumed bootstrap TLS")
		}
		if i == 0 {
			proof := app.proof(t, client)
			frame, _ := encodeFrame(3, proof)
			if err := writeFrame(app.tls, frame); err != nil {
				t.Fatal(err)
			}
			var result resultWire
			if _, err := readFrame(app.tls, 4, &result); err != nil {
				t.Fatal(err)
			}
			if result.Outcome != "membership-prepared" {
				t.Fatal("first session failed")
			}
		}
		_ = raw.Close()
		_ = takeServer(t, done)
	}
	if cache.puts.Load() != 0 {
		t.Fatal("server issued resumption material")
	}
}

func TestCertificatePinsOnlyCurrentNodeSessionPurpose(t *testing.T) {
	f, server, _, _ := sessionConfigs(t)
	valid, err := makeCertificate(server.Material, server.ServerKeySet, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"valid", "root", "record-signing", "resumed", "expired", "wrong-use", "ca", "chain"} {
		t.Run(mode, func(t *testing.T) {
			cert := valid.Leaf
			state := tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: ALPN, PeerCertificates: []*x509.Certificate{cert}}
			if mode == "resumed" {
				state.DidResume = true
			} else if mode == "chain" {
				state.PeerCertificates = append(state.PeerCertificates, cert)
			} else if mode != "valid" {
				template := *cert
				template.SerialNumber = big.NewInt(999)
				template.Raw = nil
				template.RawTBSCertificate = nil
				var signer crypto.Signer
				signer, err = f.serverMaterial.Signer(nodekeys.PurposeNodeSession, server.ServerKeySet, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				var public any = signer.Public()
				switch mode {
				case "root":
					syntheticSeed, err := hkdf.Key(sha256.New, bytes.Repeat([]byte{22}, 32), nil, identity.IdentityDomainLabel, 32)
					if err != nil {
						t.Fatal(err)
					}
					signer = ed25519.NewKeyFromSeed(syntheticSeed)
					public = signer.Public()
				case "record-signing":
					signer, err = f.serverMaterial.Signer(nodekeys.PurposeRecordSigning, server.ServerKeySet, time.Now())
					if err != nil {
						t.Fatal(err)
					}
					public = signer.Public()
				case "expired":
					template.NotAfter = time.Now().Add(-time.Second)
				case "wrong-use":
					template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
				case "ca":
					template.IsCA = true
				}
				template.PublicKey = public
				der, err := x509.CreateCertificate(rand.Reader, &template, &template, public, signer)
				if err != nil {
					t.Fatal(err)
				}
				cert, err = x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				state.PeerCertificates = []*x509.Certificate{cert}
			}
			err := verifyServerTLS(state, server.ServerKeySet, time.Now())
			if mode == "valid" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("wrong certificate/purpose accepted", mode)
			}
		})
	}
}

type consumeFunc func(context.Context, ConsumeCall) (Artifacts, error)

func (f consumeFunc) Consume(ctx context.Context, c ConsumeCall) (Artifacts, error) { return f(ctx, c) }

func TestOwnedReceiptRejectsForeignEvidenceExpiredClockAndConcurrentClaims(t *testing.T) {
	for _, mode := range []string{"evidence", "invite", "foreign-owner", "concurrent-verify", "concurrent-claim", "different-binding", "different-header", "different-payload", "owner-clock", "revocation"} {
		t.Run(mode, func(t *testing.T) {
			f, server, client, _ := sessionConfigs(t)
			var clockOffset atomic.Int64
			server.Clock = func() time.Time { return time.Now().Add(time.Duration(clockOffset.Load())) }
			rev, cancel := context.WithCancel(context.Background())
			defer cancel()
			server.Revocation = rev
			server.Consumer = consumeFunc(func(ctx context.Context, call ConsumeCall) (Artifacts, error) {
				v := call.ChannelVerifier()
				evidence := call.Evidence()
				invite := call.Invite()
				if mode == "evidence" {
					evidence[0] ^= 1
				} else if mode == "invite" {
					invite = enrollment.VerifiedInvite{}
				} else if mode == "foreign-owner" {
					v = &receiptVerifier{}
				}
				if mode == "evidence" || mode == "invite" || mode == "foreign-owner" {
					if _, _, err := v.Verify(ctx, invite, evidence, time.Now()); err == nil {
						t.Error("foreign receipt accepted")
					}
					return Artifacts{}, ErrReceipt
				}
				if mode == "concurrent-verify" {
					var wins atomic.Int64
					var wg sync.WaitGroup
					for range 8 {
						wg.Add(1)
						go func() {
							defer wg.Done()
							if _, lease, err := v.Verify(ctx, invite, evidence, time.Now()); err == nil {
								wins.Add(1)
								lease.Settle(enrollment.ConsumeRetired)
							}
						}()
					}
					wg.Wait()
					if wins.Load() != 1 {
						t.Error("receipt yielded multiple leases", wins.Load())
					}
					return Artifacts{}, ErrReceipt
				}
				binding, lease, err := v.Verify(ctx, invite, evidence, time.Now())
				if err != nil {
					t.Error(err)
					return Artifacts{}, err
				}
				if _, _, err := v.Verify(ctx, invite, evidence, time.Now()); err == nil {
					t.Error("second reservation succeeded")
				}
				if mode == "owner-clock" {
					clockOffset.Store(int64(time.Hour))
				} else if mode == "revocation" {
					cancel()
				}
				if mode == "concurrent-claim" {
					var wins atomic.Int64
					var wg sync.WaitGroup
					for range 8 {
						wg.Add(1)
						go func() {
							defer wg.Done()
							if lease.Claim(ctx, binding, f.issuer.record, time.Now()) == nil {
								wins.Add(1)
							}
						}()
					}
					wg.Wait()
					if wins.Load() != 1 {
						t.Error("receipt claimed more than once", wins.Load())
					}
				} else {
					grant := f.issuer.record
					if mode == "different-binding" {
						binding.Service = "address-sync"
					} else if mode == "different-header" || mode == "different-payload" {
						recipe := call.Recipe()
						if mode == "different-header" {
							recipe.Header.IssuedAt--
						} else {
							recipe.Payload.Scope.Groups = []string{"other-group"}
						}
						payload, err := canon(recipe.Payload)
						if err != nil {
							t.Error(err)
							return Artifacts{}, err
						}
						grant, err = addressbook.Sign(recipe.Header, payload, f.cfg.Signer, addressbook.DefaultLimits())
						if err != nil {
							t.Error(err)
							return Artifacts{}, err
						}
					}
					if err := lease.Claim(ctx, binding, grant, time.Now()); err == nil {
						t.Error("stale or wrong claim succeeded", mode)
					}
				}
				lease.Settle(enrollment.ConsumeRetired)
				return Artifacts{}, ErrReceipt
			})
			cr, sr, _ := runPair(t, server, client)
			if cr.out.State == "membership-prepared" || sr.out.State == "membership-prepared" || f.issuer.calls.Load() != 0 {
				t.Fatal("receipt probe published membership")
			}
		})
	}
}

func TestTransportClosesAfterOneCompleteInstance(t *testing.T) {
	f, server, client, _ := sessionConfigs(t)
	owner, err := NewServerOwner(server)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	raw, done := startAccept(t, owner, client, false)
	app := openApplicant(t, raw, client)
	proof := app.proof(t, client)
	frame, _ := encodeFrame(3, proof)
	if err := writeFrame(app.tls, frame); err != nil {
		t.Fatal(err)
	}
	var result resultWire
	if _, err := readFrame(app.tls, 4, &result); err != nil {
		t.Fatal(err)
	}
	sr := takeServer(t, done)
	if sr.err != nil || result.Outcome != "membership-prepared" || f.issuer.calls.Load() != 1 {
		t.Fatal("first instance failed", sr.err)
	}
	if err := writeFrame(app.tls, app.start); err == nil {
		t.Fatal("same TLS stream accepted another start")
	}
	var one [1]byte
	if n, err := app.tls.Read(one[:]); n != 0 || err == nil {
		t.Fatal("finished bootstrap stream returned another instance")
	}
}

func TestOpaqueHandlesRedactAndZeroCallsFail(t *testing.T) {
	_, _, client, _ := sessionConfigs(t)
	for _, value := range []any{client.Authenticator, *client.Authenticator, ConsumeCall{evidence: []byte("synthetic-private-receipt-token")}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if !bytes.Contains([]byte(fmt.Sprintf(format, value)), []byte("REDACTED")) {
				t.Fatal("authenticator not redacted")
			}
		}
	}
	zero := ConsumeCall{}
	_ = zero.Join()
	_ = zero.Invite()
	if _, _, err := zero.ChannelVerifier().Verify(context.Background(), enrollment.VerifiedInvite{}, nil, time.Now()); !errors.Is(err, ErrReceipt) {
		t.Fatal("zero receipt accepted")
	}
}
