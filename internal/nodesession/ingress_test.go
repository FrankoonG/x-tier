package nodesession

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

// This fixture exercises the trusted ingress injection boundary. It does not
// represent a real Xray gate, manifest evaluator, or verified HopSession receipt.
type ingressState struct {
	mu       sync.Mutex
	expected IngressContext
	binding  ExpectedBinding
	reject   Phase
	calls    map[Phase]int
}

func (s *ingressState) validate(ctx context.Context, binding ExpectedBinding, ingress IngressContext, phase Phase) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[phase]++
	if ctx.Err() != nil || s.reject == phase || binding != s.binding || ingress != s.expected {
		return ErrIngress
	}
	return nil
}

func newTerminalFixture(t *testing.T, mode IngressMode) (*pairFixture, *ingressState) {
	t.Helper()
	f := newPairFixture(t)
	binding := f.client.Binding
	binding.Mode, binding.Service = Terminal, Rendr
	binding.InboundID, binding.ClaimedPrincipal, binding.ClaimedNodeID, binding.PrincipalClass = "", "", "", ""
	f.client.Binding, f.server.Binding = binding, binding
	f.client.Owner, _ = NewOwner(Rendr, 8)
	f.server.Owner, _ = NewOwner(Rendr, 8)
	ingress := IngressContext{Mode: mode, ImmediateNodeID: binding.SourceNodeID, InboundID: "c-node-inbound",
		AccountHandle: "a-account-at-c", PrincipalClass: "node", ManifestDigest: binding.ManifestDigest}
	if mode == IngressProtocolRelay {
		ingress.ImmediateNodeID = rootForTest(t, 0x91).NodeID()
		ingress.AccountHandle = "b-account-at-c"
	}
	state := &ingressState{expected: ingress, binding: binding, calls: make(map[Phase]int)}
	f.server.ServerIngress, f.server.ValidateIngress = &ingress, state.validate
	return f, state
}

func TestTerminalABCBindingPreservesActualRelayIngress(t *testing.T) {
	f, ingressVerifier := newTerminalFixture(t, IngressProtocolRelay)
	actual := *f.server.ServerIngress
	client, server := connectedFixture(t, f)
	if actual.ImmediateNodeID == client.Binding().SourceNodeID || actual.ImmediateNodeID == client.Binding().TargetNodeID {
		t.Fatal("fixture must have distinct origin A, relay B and terminal C")
	}
	observed, ok := server.Ingress()
	if !ok || observed != actual {
		t.Fatal("C replaced observed B identity/account with origin A")
	}
	if _, ok := client.Ingress(); ok {
		t.Fatal("origin was given terminal-local ingress")
	}
	view, err := verifyView(context.Background(), f.client, clientRole, ProofPhase)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := bindingBytes(f.client, view, clientRole)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct{ Expected map[string]json.RawMessage }
	if json.Unmarshal(raw, &decoded) != nil {
		t.Fatal("invalid terminal binding")
	}
	for _, hopField := range []string{"inbound_id", "claimed_principal", "claimed_node_id", "principal_class"} {
		if _, ok := decoded.Expected[hopField]; ok {
			t.Fatal("terminal cross-end binding carried a hop-local field", hopField)
		}
	}
	if bytes.Contains(raw, []byte(actual.ImmediateNodeID)) || bytes.Contains(raw, []byte(actual.AccountHandle)) {
		t.Fatal("A needed knowledge of B's local identity/account at C")
	}
	// Both the caller's input and accessor result are detached from the copy
	// used by fresh authorization on the ready connection.
	f.server.ServerIngress.ImmediateNodeID = f.client.Binding.SourceNodeID
	f.server.ServerIngress.AccountHandle = "modified-input"
	observed.AccountHandle = "modified-output"
	observed, ok = server.Ingress()
	if !ok || observed != actual {
		t.Fatal("ingress facts were mutable after authentication")
	}
	written := make(chan error, 1)
	go func() { _, err := client.Write([]byte("A-to-C")); written <- err }()
	var payload [6]byte
	if _, err := io.ReadFull(server, payload[:]); err != nil || string(payload[:]) != "A-to-C" {
		t.Fatal("terminal IO lost actual relay ingress", err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	proof, err := client.Proof()
	if err != nil || server.VerifyProof(proof) != nil {
		t.Fatal("terminal proof did not preserve the cross-end binding", err)
	}
	ingressVerifier.mu.Lock()
	defer ingressVerifier.mu.Unlock()
	if ingressVerifier.calls[HandshakePhase] < 2 || ingressVerifier.calls[ReadyPhase] < 2 || ingressVerifier.calls[IOPhase] < 2 || ingressVerifier.calls[ProofPhase] == 0 {
		t.Fatal("terminal ingress was not checked through TLS, ready, IO and proof phases")
	}
}

func TestDirectAndOpaqueTerminalIngressRequireTheOrigin(t *testing.T) {
	for _, mode := range []IngressMode{IngressDirect, IngressOpaqueForward} {
		t.Run(string(mode), func(t *testing.T) {
			f, _ := newTerminalFixture(t, mode)
			client, server := connectedFixture(t, f)
			ingress, ok := server.Ingress()
			if !ok || ingress.ImmediateNodeID != client.Binding().SourceNodeID {
				t.Fatal("direct/opaque forwarding lost the origin as immediate node")
			}
		})
	}
}

func TestTerminalIngressRejectionAfterTLSPreventsReady(t *testing.T) {
	f, state := newTerminalFixture(t, IngressProtocolRelay)
	state.reject = ReadyPhase
	client, server, ce, se := connectFixture(t, f)
	if client != nil || server != nil || ce == nil || !errors.Is(se, ErrIngress) {
		t.Fatal("TLS authentication bypassed terminal ingress rejection", ce, se)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.calls[HandshakePhase] < 2 || state.calls[ReadyPhase] != 1 {
		t.Fatal("test did not exercise rejection after authenticated TLS")
	}
	if f.client.Owner.InUse() != 0 || f.server.Owner.InUse() != 0 {
		t.Fatal("denied terminal ingress retained owner slots")
	}
}

func TestTerminalIngressRecheckedDuringIOProofAndMonitor(t *testing.T) {
	for _, phase := range []Phase{IOPhase, ProofPhase, MonitorPhase} {
		t.Run(string(phase), func(t *testing.T) {
			f, state := newTerminalFixture(t, IngressProtocolRelay)
			client, server := connectedFixture(t, f)
			proof, err := client.Proof()
			if err != nil {
				t.Fatal(err)
			}
			state.mu.Lock()
			state.reject = phase
			state.mu.Unlock()
			switch phase {
			case IOPhase:
				if _, err := server.Write(nil); !errors.Is(err, ErrIngress) {
					t.Fatal("IO ignored revoked ingress", err)
				}
			case ProofPhase:
				if err := server.VerifyProof(proof); !errors.Is(err, ErrIngress) {
					t.Fatal("proof ignored revoked ingress", err)
				}
			}
			awaitDone(t, server.Done())
			if f.server.Owner.InUse() != 0 {
				t.Fatal("revoked terminal ingress retained its slot")
			}
		})
	}
}

func TestTerminalIngressConfigurationFailsClosed(t *testing.T) {
	for _, invalid := range []string{"missing-ingress", "missing-validator", "unknown-mode", "direct-with-relay", "opaque-with-relay", "manifest", "inbound", "account", "principal-class", "node-id", "client-ingress", "client-validator", "terminal-hop-fields"} {
		t.Run(invalid, func(t *testing.T) {
			f, _ := newTerminalFixture(t, IngressProtocolRelay)
			switch invalid {
			case "missing-ingress":
				f.server.ServerIngress = nil
			case "missing-validator":
				f.server.ValidateIngress = nil
			case "unknown-mode":
				f.server.ServerIngress.Mode = "fallback"
			case "direct-with-relay":
				f.server.ServerIngress.Mode = IngressDirect
			case "opaque-with-relay":
				f.server.ServerIngress.Mode = IngressOpaqueForward
			case "manifest":
				f.server.ServerIngress.ManifestDigest = strings.Repeat("a", 64)
			case "inbound":
				f.server.ServerIngress.InboundID = ""
			case "account":
				f.server.ServerIngress.AccountHandle = ""
			case "principal-class":
				f.server.ServerIngress.PrincipalClass = "user"
			case "node-id":
				f.server.ServerIngress.ImmediateNodeID = "not-a-node-id"
			case "client-ingress":
				f.client.ServerIngress = f.server.ServerIngress
			case "client-validator":
				f.client.ValidateIngress = f.server.ValidateIngress
			case "terminal-hop-fields":
				f.client.Binding.ClaimedPrincipal = f.server.ServerIngress.AccountHandle
			}
			client, server, ce, se := connectFixture(t, f)
			if client != nil || server != nil || ce == nil || se == nil || (!errors.Is(ce, ErrConfig) && !errors.Is(se, ErrConfig)) {
				t.Fatal("invalid terminal ingress became ready", ce, se)
			}
		})
	}
}

func TestHopBindingRequiresActualSourceNodePrincipal(t *testing.T) {
	for _, invalid := range []string{"claimed-node", "principal-class", "terminal-ingress"} {
		t.Run(invalid, func(t *testing.T) {
			f := newPairFixture(t)
			switch invalid {
			case "claimed-node":
				f.server.Binding.ClaimedNodeID = rootForTest(t, 0x91).NodeID()
			case "principal-class":
				f.server.Binding.PrincipalClass = "user"
			case "terminal-ingress":
				f.server.ServerIngress = &IngressContext{}
			}
			client, server, ce, se := connectFixture(t, f)
			if client != nil || server != nil || ce == nil || !errors.Is(se, ErrConfig) {
				t.Fatal("hop identity was replaceable by unrelated ingress claims", ce, se)
			}
		})
	}
}
