package daemon

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBookBarrierReviewCanceledWaiterDoesNotReleaseActiveMutation(t *testing.T) {
	d := &Daemon{}
	ctx := context.Background()
	if err := d.PauseBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	held := true
	defer func() {
		if held {
			_ = d.ResumeBookSecurity(ctx)
		}
	}()
	for attempt := 0; attempt < 2; attempt++ {
		wait, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		err := d.PauseBookSecurity(wait)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("waiting mutation stole or released another mutation's gate", err)
		}
	}
	if err := d.ResumeBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	held = false
	if err := d.PauseBookSecurity(ctx); err != nil {
		t.Fatal("owner did not release mutation gate", err)
	}
	held = true
	if err := d.ResumeBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	held = false
}

func TestBookBarrierReviewDuplicateResumeReturnsWithoutBlocking(t *testing.T) {
	d := &Daemon{}
	ctx := context.Background()
	if err := d.PauseBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.ResumeBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.ResumeBookSecurity(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("unpaired resume should reject ownership mismatch")
		}
	case <-time.After(time.Second):
		// This also cleans up the pre-fix implementation's blocked send into
		// its already-full gate, so the regression test cannot leak a worker.
		select {
		case <-d.bookSecurityGate:
		default:
		}
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		t.Fatal("duplicate Resume ignored deadline/ownership and blocked")
	}
	if err := d.PauseBookSecurity(ctx); err != nil {
		t.Fatal("rejected unpaired resume corrupted gate", err)
	}
	if err := d.ResumeBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
}
