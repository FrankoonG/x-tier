package rendradapter

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// The bearer claim is the only origin assurance: a caller cannot inject a
// carrier under any other assurance string.
func TestInjectCarrierRefusesAnyAssuranceButXrayBearer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target := newTestRuntime(t)
	for _, assurance := range []string{"", "node_session", "xray_bearer "} {
		left, right := net.Pipe()
		claim := testOriginClaim
		claim.Assurance = assurance
		if err := target.InjectCarrier(ctx, claim, right); err == nil {
			t.Fatalf("assurance %q injected a carrier", assurance)
		}
		_ = left.Close()
		_ = right.Close()
	}
	if status := target.Status(); status.TotalAccepted != 0 {
		t.Fatalf("refused carriers were admitted: %+v", status)
	}
}

// terminalObservedEgress reports when the terminal closed its egress.
type terminalObservedEgress struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *terminalObservedEgress) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}
func (c *terminalObservedEgress) CloseWrite() error {
	half, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return ErrHalfCloseUnsupported
	}
	return half.CloseWrite()
}

func waitTerminalSignal(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatal(description)
	}
}
