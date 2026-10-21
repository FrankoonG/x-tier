package nodesession

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func setFixtureValidity(f *pairFixture, expiry time.Time) {
	for _, state := range []*authState{f.clientAuth, f.serverAuth} {
		state.mu.Lock()
		state.view.LocalAuthorization.ValidUntil = expiry
		state.view.PeerAuthorization.ValidUntil = expiry
		state.mu.Unlock()
	}
}

func TestIndependentAuthorizationRevisionsAndCanonicalTimesAgree(t *testing.T) {
	f := newPairFixture(t)
	if f.clientAuth.view.LocalAuthorization.Revision == f.clientAuth.view.PeerAuthorization.Revision {
		t.Fatal("fixture must use independent authority revision counters")
	}
	// Same instant, different timezone representation: the protocol normalizes
	// both decisions before hashing, while leaving each authority's counter alone.
	f.serverAuth.view.PeerAuthorization.ValidUntil = f.serverAuth.view.PeerAuthorization.ValidUntil.In(time.FixedZone("fixture", 3600))
	client, server := connectedFixture(t, f)
	proof, err := client.Proof()
	if err != nil || server.VerifyProof(proof) != nil {
		t.Fatal("corresponding independent decision snapshots did not agree", err)
	}
	view, err := verifyView(context.Background(), f.client, clientRole, ProofPhase)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := bindingBytes(f.client, view, clientRole)
	if err != nil {
		t.Fatal(err)
	}
	var binding wireBinding
	if json.Unmarshal(raw, &binding) != nil || binding.SourceAuthorization.Revision != 7 || binding.TargetAuthorization.Revision != 11 {
		t.Fatal("transcript lost role-ordered authority decisions")
	}
}

func changeSnapshot(snapshot *AuthorizationSnapshot, field string, replacement AuthorizationSnapshot) {
	switch field {
	case "authority":
		snapshot.Authority = replacement.Authority
	case "revision":
		snapshot.Revision++
	case "scope":
		snapshot.ScopeDigest = strings.Repeat("e", 64)
	case "capability":
		snapshot.CapabilityDigest = strings.Repeat("f", 64)
	case "validity":
		snapshot.ValidUntil = snapshot.ValidUntil.Add(-time.Minute)
	}
}

func TestCorrespondingAuthorizationSnapshotMismatchRejectsHandshake(t *testing.T) {
	for _, field := range []string{"authority", "revision", "scope", "capability", "validity"} {
		t.Run(field, func(t *testing.T) {
			f := newPairFixture(t)
			changeSnapshot(&f.serverAuth.view.PeerAuthorization, field, f.serverAuth.view.LocalAuthorization)
			client, server, ce, se := connectFixture(t, f)
			if client != nil || server != nil || ce == nil || !errors.Is(se, ErrBinding) {
				t.Fatal("different corresponding authorization decisions became ready", ce, se)
			}
		})
	}
}

func TestAuthorizationSnapshotChangeDuringReadyRejectsHandshake(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		t.Run(side, func(t *testing.T) {
			f := newPairFixture(t)
			state := f.clientAuth
			if side == "server" {
				state = f.serverAuth
			}
			state.hook = func(phase Phase) error {
				if phase == ReadyPhase {
					state.view.PeerAuthorization.Revision++
				}
				return nil
			}
			client, server, ce, se := connectFixture(t, f)
			if client != nil || server != nil || ce == nil || se == nil {
				t.Fatal("keysets alone preserved a ready session across a decision change")
			}
		})
	}
}

func TestAuthorizationSnapshotChangesInvalidateIOAndExistingProof(t *testing.T) {
	for _, field := range []string{"authority", "revision", "scope", "capability"} {
		for _, subject := range []string{"local", "peer"} {
			t.Run(field+"/"+subject, func(t *testing.T) {
				f := newPairFixture(t)
				client, _ := connectedFixture(t, f)
				proof, err := client.Proof()
				if err != nil {
					t.Fatal(err)
				}
				f.clientAuth.mu.Lock()
				snapshot, replacement := &f.clientAuth.view.LocalAuthorization, f.clientAuth.view.PeerAuthorization
				if subject == "peer" {
					snapshot, replacement = &f.clientAuth.view.PeerAuthorization, f.clientAuth.view.LocalAuthorization
				}
				changeSnapshot(snapshot, field, replacement)
				f.clientAuth.mu.Unlock()
				if _, err := client.Write(nil); !errors.Is(err, ErrAuthorization) {
					t.Fatal("IO reused old authorization despite unchanged keysets", err)
				}
				if err := client.VerifyProof(proof); !errors.Is(err, ErrAuthorization) {
					t.Fatal("an old proof survived the authorization decision change", err)
				}
				awaitDone(t, client.Done())
			})
		}
	}
}

func TestFreshProofAndMonitorCheckAuthorizationSnapshots(t *testing.T) {
	for _, phase := range []Phase{ProofPhase, MonitorPhase} {
		t.Run(string(phase), func(t *testing.T) {
			f := newPairFixture(t)
			client, _ := connectedFixture(t, f)
			proof, err := client.Proof()
			if err != nil {
				t.Fatal(err)
			}
			f.clientAuth.mu.Lock()
			f.clientAuth.view.PeerAuthorization.Revision++
			f.clientAuth.mu.Unlock()
			if phase == ProofPhase && !errors.Is(client.VerifyProof(proof), ErrAuthorization) {
				t.Fatal("proof verification ignored a fresh decision snapshot")
			}
			awaitDone(t, client.Done())
		})
	}
}

func TestAuthorizationValidityCannotRenewExistingSession(t *testing.T) {
	f := newPairFixture(t)
	expiry := time.Now().UTC().Truncate(time.Second).Add(2 * time.Second)
	setFixtureValidity(f, expiry)
	client, server := connectedFixture(t, f)
	setFixtureValidity(f, expiry.Add(time.Hour))
	proof, err := client.Proof()
	if err != nil || server.VerifyProof(proof) != nil {
		t.Fatal("a validity extension changed the original binding identity", err)
	}
	client.mu.Lock()
	retainedExpiry := client.expires
	client.mu.Unlock()
	if retainedExpiry.After(expiry) {
		t.Fatal("fresh validity extended an already authenticated session")
	}
	awaitDone(t, client.Done())
	if !errors.Is(client.VerifyProof(proof), ErrExpired) {
		t.Fatal("extended decision kept an old proof alive past its original expiry")
	}
}

func TestShorterAuthorizationValidityTightensWithoutRebinding(t *testing.T) {
	f := newPairFixture(t)
	client, server := connectedFixture(t, f)
	proof, err := client.Proof()
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Add(100 * time.Millisecond)
	setFixtureValidity(f, expiry)
	if err := client.VerifyProof(proof); err != nil || server.VerifyProof(proof) != nil {
		t.Fatal("shorter validity changed the original live proof identity", err)
	}
	// A later extension must not undo even an intermediate tighter bound.
	setFixtureValidity(f, expiry.Add(time.Hour))
	if _, err := client.Proof(); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	retainedExpiry := client.expires
	client.mu.Unlock()
	if !retainedExpiry.Equal(expiry) {
		t.Fatal("intermediate authorization expiry was lost")
	}
	awaitDone(t, client.Done())
}

func TestAuthorizationSnapshotRequiresCanonicalDecisionIdentity(t *testing.T) {
	for _, invalid := range []string{"authority", "zero-revision", "zero-scope", "uppercase-capability", "missing-expiry", "invalid-year"} {
		t.Run(invalid, func(t *testing.T) {
			f := newPairFixture(t)
			snapshot := &f.clientAuth.view.LocalAuthorization
			switch invalid {
			case "authority":
				snapshot.Authority = "bearer-handle"
			case "zero-revision":
				snapshot.Revision = 0
			case "zero-scope":
				snapshot.ScopeDigest = strings.Repeat("0", 64)
			case "uppercase-capability":
				snapshot.CapabilityDigest = strings.Repeat("B", 64)
			case "missing-expiry":
				snapshot.ValidUntil = time.Time{}
			case "invalid-year":
				snapshot.ValidUntil = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			}
			client, server, ce, se := connectFixture(t, f)
			if client != nil || server != nil || !errors.Is(ce, ErrAuthorization) || se == nil {
				t.Fatal("invalid authorization snapshot was admitted", ce, se)
			}
		})
	}
}
