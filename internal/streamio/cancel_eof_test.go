package streamio

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

// endsWithContext is a raw connection that ends its read stream when the
// owner's context ends, as a carrier dialled under that context does: the
// remote side tears the link down on the same cancellation.
type endsWithContext struct {
	noopDeadlines
	ctx context.Context
}

func (c endsWithContext) Read([]byte) (int, error) {
	<-c.ctx.Done()
	return 0, io.EOF
}

// Cancelling the owner's context closes the stream: a pending read reports
// net.ErrClosed even when the raw read ends at the same moment with EOF
// (internal/xrayrt TestPinnedXraySessionAndManagerCloseStopActiveCarrier
// read EOF under -race).
func TestCancelClosesAPendingReadEvenWhenRawEndsWithEOF(t *testing.T) {
	for range 200 {
		a, peer := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		c, err := New(ctx, endsWithContext{noopDeadlines: noopDeadlines{a}, ctx: ctx}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		read := make(chan error, 1)
		go func() { _, err := c.Read(make([]byte, 8)); read <- err }()
		cancel()
		if err := await(t, read); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("a read pending at cancellation returned %v", err)
		}
		await(t, c.Done())
		_ = peer.Close()
	}
}
