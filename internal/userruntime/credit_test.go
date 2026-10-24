package userruntime

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// pump writes size bytes through conn while peer drains them, and returns
// what conn accepted and the write error.
func pump(t *testing.T, conn net.Conn, peer net.Conn, size int) (int, error) {
	t.Helper()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		_, _ = io.Copy(io.Discard, peer)
	}()
	n, err := conn.Write(make([]byte, size))
	_ = conn.Close()
	_ = peer.Close()
	<-drained
	return n, err
}

// A flow commits the ledger once per credit block, not twice per 32 KiB
// chunk: the commits are what held a managed user's flow to the speed of
// the disk (15 strategy/bond).
func TestAFlowCommitsTheLedgerPerCreditBlock(t *testing.T) {
	m := usageManager(t, nil, 0)
	lease := usageLease(t, m)
	raw, peer := net.Pipe()
	conn := lease.WrapConn(raw)
	m.mu.Lock()
	before := m.ledger.Revision
	m.mu.Unlock()
	const size = 8 << 20
	if n, err := pump(t, conn, peer, size); err != nil || n != size {
		t.Fatal(n, err)
	}
	m.mu.Lock()
	commits := m.ledger.Revision - before
	m.mu.Unlock()
	// Blocks of 64 KiB doubling to 4 MiB, the release at close, and at most a
	// few settlements forced by creditSettleEvery on a slow machine.
	if commits > 16 {
		t.Fatalf("%d commits for 8 MiB, want a handful (one per credit block)", commits)
	}
	view := m.Snapshot("alice")
	if len(view) != 1 || view[0].UploadBytes != size || view[0].ReservedBytes != 0 || view[0].ChargedBytes != size {
		t.Fatalf("after the flow ended: %+v", view)
	}
}

// Credit never lets a flow past the traffic limit, and what one lease holds
// does not starve another lease of the same user for long.
func TestCreditKeepsTheTrafficLimit(t *testing.T) {
	const limit = 100 << 10
	m := usageManager(t, nil, limit)
	lease := usageLease(t, m)
	raw, peer := net.Pipe()
	conn := lease.WrapConn(raw)
	n, err := pump(t, conn, peer, 200<<10)
	if !errors.Is(err, ErrQuota) || n > limit {
		t.Fatalf("wrote %d of a %d limit: %v", n, limit, err)
	}
	view := m.Snapshot("alice")
	if len(view) != 1 || view[0].ChargedBytes > limit || view[0].UploadBytes != uint64(n) || view[0].ReservedBytes != 0 {
		t.Fatalf("after the flow ended: %+v (wrote %d)", view, n)
	}
	// The flow used the quota up to the last chunk it could not fit.
	if limit-n >= maxIOChunk {
		t.Fatalf("wrote %d of a %d limit: credit kept quota away from the flow", n, limit)
	}
}

// A held credit is settled creditSettleEvery after it was reserved, used up
// or not: the settled totals and the session counters keep up, and a quiet
// session holds no reservation.
func TestAHeldCreditIsSettledSoon(t *testing.T) {
	m := usageManager(t, nil, 0)
	lease := usageLease(t, m)
	raw, peer := net.Pipe()
	conn := lease.WrapConn(raw)
	defer conn.Close()
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	defer peer.Close()
	if _, err := conn.Write(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	if view := m.Snapshot("alice"); view[0].ReservedBytes != 1024 || view[0].ChargedBytes != 1024 {
		t.Fatalf("a first block holds more than the chunk at hand: %+v", view)
	}
	deadline := time.Now().Add(5 * creditSettleEvery)
	for {
		view, sessions := m.Snapshot("alice"), m.Sessions("alice")
		if view[0].ReservedBytes == 0 && view[0].UploadBytes == 1024 && sessions[0].MeteredUploadBytes == 1024 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a quiet session's credit was not settled: %+v %+v", view, sessions)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The next chunk reserves again, twice what the last block carried.
	if _, err := conn.Write(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if view := m.Snapshot("alice"); view[0].ReservedBytes != 2048 {
		t.Fatalf("the next block: %+v", view)
	}
}

// Chunks that do not fit what is left of a block are not cut short: a short
// grant is how Read reports the quota used up.
func TestUnevenChunksReadThroughCreditBlocks(t *testing.T) {
	m := usageManager(t, nil, 0)
	lease := usageLease(t, m)
	raw, peer := net.Pipe()
	conn := lease.WrapConn(raw)
	defer conn.Close()
	sizes := []int{7000, 13000, 31000, 1, 20000}
	total := 0
	go func() {
		defer peer.Close()
		for i := 0; total < 1<<20; i++ {
			n := sizes[i%len(sizes)]
			if _, err := peer.Write(make([]byte, n)); err != nil {
				return
			}
			total += n
		}
	}()
	got, err := io.Copy(io.Discard, conn)
	if err != nil || got < 1<<20 {
		t.Fatalf("read %d bytes: %v", got, err)
	}
}
