package rendradapter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

// countingObserver counts what a lane reports.
type countingObserver struct {
	opened, closed, failed atomic.Int32
}

func (o *countingObserver) LaneOpened()      { o.opened.Add(1) }
func (o *countingObserver) LaneClosed()      { o.closed.Add(1) }
func (o *countingObserver) LaneFailed(error) { o.failed.Add(1) }

// carrierListener accepts TCP carriers for target as if its node inbound
// had authenticated them.
func carrierListener(t *testing.T, target *Runtime) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				if err := target.InjectCarrier(context.Background(), testOriginClaim, conn); err != nil {
					_ = conn.Close()
				}
			}()
		}
	}()
	return listener.Addr().String()
}

// link is one network path to the target: a byte relay that, like a
// transit node's port mapping or nesting dial, only moves bytes. Kill ends
// it and every connection through it, as when the relay dies.
type link struct {
	listener net.Listener
	// blocked refuses new dials, as a path that is down does.
	blocked atomic.Bool
	mu      sync.Mutex
	conns   []net.Conn
	dead    bool
}

func newLink(t *testing.T, target string) *link {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &link{listener: listener}
	t.Cleanup(l.kill)
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil || !l.track(in, out) {
				_ = in.Close()
				if out != nil {
					_ = out.Close()
				}
				continue
			}
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	return l
}

func (l *link) track(conns ...net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dead {
		return false
	}
	l.conns = append(l.conns, conns...)
	return true
}

func (l *link) kill() {
	l.mu.Lock()
	l.dead = true
	conns := l.conns
	l.conns = nil
	l.mu.Unlock()
	_ = l.listener.Close()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (l *link) lane(name, fateGroup string, observer LaneObserver) *CarrierBinding {
	address := l.listener.Addr().String()
	return &CarrierBinding{Name: name, FateGroup: fateGroup, Observer: observer, Dial: func(ctx context.Context) (net.Conn, error) {
		if l.blocked.Load() {
			return nil, errors.New("path down")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}}
}

// A route's lanes are a direct path, a port mapping through one transit
// node and a nesting through another (13 §1). Under selector, race and
// bond, whichever lane dies mid-transfer, the session goes on over the
// others and the bytes arrive whole (15 strategy/selector-failover,
// fault/relay-kill-*). The relays only move bytes; rendr runs end to end.
func TestStrategiesFailOverAcrossDirectMappedAndNestedLanes(t *testing.T) {
	for _, strategy := range []string{"selector", "race", "bond"} {
		for _, victim := range []string{"direct", "mapped", "nested"} {
			t.Run(strategy+"/"+victim, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				target, origin := newTestRuntime(t), newTestRuntime(t)
				echo := startEcho(t)
				if err := target.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
				}); err != nil {
					t.Fatal(err)
				}
				inbound := carrierListener(t, target)
				links := map[string]*link{"direct": newLink(t, inbound), "mapped": newLink(t, inbound), "nested": newLink(t, inbound)}
				observers := map[string]*countingObserver{"direct": {}, "mapped": {}, "nested": {}}
				groups := map[string]string{"direct": "", "mapped": "r:00000000000000a1", "nested": "r:00000000000000a2"}
				// Only the victim's path is up while the session opens, so it
				// carries the session whatever the strategy would pick; the
				// others come up before it dies.
				group := &CarrierBinding{Strategy: strategy}
				for _, name := range []string{"direct", "mapped", "nested"} {
					group.Children = append(group.Children, links[name].lane(name, groups[name], observers[name]))
					links[name].blocked.Store(name != victim)
				}
				conn, err := origin.DialWithCarrier(ctx, "failover-"+strategy, destinationFromAddr(t, echo.Addr().String()), group)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
				chunk := bytes.Repeat([]byte(strategy+"/"+victim+" lane bytes|"), 2048)
				const chunks = 48
				first := make([]byte, len(chunk))
				if _, err := conn.Write(chunk); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(conn, first); err != nil || !bytes.Equal(first, chunk) {
					t.Fatalf("session did not open on the %s lane: %v", victim, err)
				}
				if observers[victim].opened.Load() == 0 {
					t.Fatalf("the %s lane did not carry the session", victim)
				}
				for _, l := range links {
					l.blocked.Store(false)
				}
				written := make(chan error, 1)
				go func() {
					for i := 1; i < chunks; i++ {
						if i == chunks/3 {
							links[victim].kill()
						}
						if _, err := conn.Write(chunk); err != nil {
							written <- err
							return
						}
						time.Sleep(2 * time.Millisecond)
					}
					written <- nil
				}()
				got := make([]byte, len(chunk)*(chunks-1))
				if _, err := io.ReadFull(conn, got); err != nil {
					t.Fatalf("session did not survive the %s lane: %v", victim, err)
				}
				if want := bytes.Repeat(chunk, chunks-1); !bytes.Equal(got, want) {
					t.Fatal("bytes changed across the failover")
				}
				if err := <-written; err != nil {
					t.Fatal(err)
				}
				// The victim lost its carrier; another lane took over.
				if observers[victim].closed.Load() == 0 {
					t.Fatalf("the %s lane's carrier never closed", victim)
				}
				others := 0
				for name, o := range observers {
					if name != victim {
						others += int(o.opened.Load())
					}
				}
				if others == 0 {
					t.Fatal("no other lane took the session over")
				}
			})
		}
	}
}

// Each leaf carries its fate group into rendr's Props (13 §9.4).
func TestLaneCarriesItsFateGroupIntoRendr(t *testing.T) {
	runtime := newTestRuntime(t)
	dial := func(context.Context) (net.Conn, error) { return nil, errors.New("unused") }
	group := &CarrierBinding{Strategy: "bond", Children: []*CarrierBinding{
		{Name: "a", Dial: dial, FateGroup: "r:0123456789abcdef"},
		{Name: "b", Dial: dial, FateGroup: "r:0123456789abcdef"},
		{Name: "c", Dial: dial},
	}}
	frozen, err := cloneCarrierGroup(group)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, _, err := runtime.peerConfig("fate", frozen, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"r:0123456789abcdef", "r:0123456789abcdef", ""}
	for index, carrier := range cfg.Carriers {
		if got := carrier.(rendr.StreamCarrier).Props.FateGroup; got != want[index] || !carrier.(rendr.StreamCarrier).Props.CheapSubflow {
			t.Fatalf("carrier %d group %q", index, got)
		}
	}
	if _, err := runtime.rt.NewPeer(cfg); err != nil {
		t.Fatalf("rendr refused the fate groups: %v", err)
	}
	long := &CarrierBinding{Strategy: "bond", Children: []*CarrierBinding{{Name: "a", Dial: dial, FateGroup: strings.Repeat("x", MaxFateGroup+1)}}}
	if _, err := cloneCarrierGroup(long); err == nil {
		t.Fatal("a fate group rendr would refuse was accepted")
	}
	grouped := &CarrierBinding{Strategy: "bond", FateGroup: "r:1", Children: []*CarrierBinding{{Name: "a", Dial: dial}}}
	if _, err := cloneCarrierGroup(grouped); err == nil {
		t.Fatal("a group that is not a leaf took a fate group")
	}
}

// A lane reports a failed dial, but not one rendr or the flow cancelled;
// a dialled carrier reports opening and, once, closing (13 §4.4).
func TestLaneReportsItsCarriersToTheObserver(t *testing.T) {
	runtime := newTestRuntime(t)
	observer := &countingObserver{}
	gate := &laneGate{authority: context.Background(), opening: true, lanes: 1, failed: map[int]bool{}}
	fail := runtime.laneCarrier(0, "fail", "", observer, func(context.Context) (net.Conn, error) { return nil, errors.New("refused") }, gate)
	if _, err := fail.Dial(context.Background()); err == nil || observer.failed.Load() != 1 {
		t.Fatalf("failed=%d err=%v", observer.failed.Load(), err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	abandoned := runtime.laneCarrier(0, "abandoned", "", observer, func(ctx context.Context) (net.Conn, error) {
		cancel()
		<-ctx.Done()
		return nil, ctx.Err()
	}, gate)
	if _, err := abandoned.Dial(cancelled); err == nil || observer.failed.Load() != 1 {
		t.Fatalf("a cancelled attempt was reported: failed=%d", observer.failed.Load())
	}
	left, right := net.Pipe()
	defer right.Close()
	ok := runtime.laneCarrier(0, "ok", "", observer, func(context.Context) (net.Conn, error) { return left, nil }, gate)
	conn, err := ok.Dial(context.Background())
	if err != nil || observer.opened.Load() != 1 || observer.closed.Load() != 0 {
		t.Fatalf("opened=%d err=%v", observer.opened.Load(), err)
	}
	_ = conn.Close()
	_ = conn.Close()
	if observer.closed.Load() != 1 {
		t.Fatalf("closed=%d", observer.closed.Load())
	}
}
