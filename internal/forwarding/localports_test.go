package forwarding

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

func TestParseLocalPortsReadsTheSysctlText(t *testing.T) {
	got, err := ParseLocalPorts("32768\t60999\n", "\n")
	if err != nil || got.Ephemeral != (PortRange{First: 32768, Last: 60999}) || got.Reserved != nil {
		t.Fatalf("plain range = %+v, %v", got, err)
	}
	got, err = ParseLocalPorts("1024 65535", "8080,9148-9200\n")
	want := []PortRange{{First: 8080, Last: 8080}, {First: 9148, Last: 9200}}
	if err != nil || got.Ephemeral != (PortRange{First: 1024, Last: 65535}) || !reflect.DeepEqual(got.Reserved, want) {
		t.Fatalf("reserved = %+v, %v", got, err)
	}
	for _, bad := range [][2]string{{"", ""}, {"32768", ""}, {"60999 32768", ""}, {"0 100", ""}, {"1 65536", ""}, {"1 2", "x"}, {"1 2", "9-8"}, {"1 2", "8,,9"}} {
		if _, err := ParseLocalPorts(bad[0], bad[1]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q %q parsed: %v", bad[0], bad[1], err)
		}
	}
}

// The harness reserved 42000-42999 for a kernel lease, inside Linux's
// default ephemeral range: a socket of the relay's own could hold one of
// them, and the lease fell back to userspace at random.
func TestEgressPortsInsideTheEphemeralRangeAreRefusedUnlessReserved(t *testing.T) {
	linux := LocalPorts{Ephemeral: PortRange{First: 32768, Last: 60999}}
	cases := []struct {
		name     string
		ports    LocalPorts
		egress   PortRange
		first    uint16
		refusing bool
	}{
		{"inside", linux, PortRange{First: 42000, Last: 42999}, 42000, true},
		{"below", linux, PortRange{First: 31000, Last: 31999}, 0, false},
		{"above", linux, PortRange{First: 61000, Last: 61999}, 0, false},
		{"straddling the start", linux, PortRange{First: 32000, Last: 32768}, 32768, true},
		{"straddling the end", linux, PortRange{First: 60999, Last: 61500}, 60999, true},
		{"reserved", LocalPorts{Ephemeral: linux.Ephemeral, Reserved: []PortRange{{First: 41000, Last: 43000}}}, PortRange{First: 42000, Last: 42999}, 0, false},
		{"partly reserved", LocalPorts{Ephemeral: linux.Ephemeral, Reserved: []PortRange{{First: 42000, Last: 42499}}}, PortRange{First: 42000, Last: 42999}, 42500, true},
		{"top port", LocalPorts{Ephemeral: PortRange{First: 1024, Last: 65535}}, PortRange{First: 65535, Last: 65535}, 65535, true},
	}
	spec := KernelSpec{IngressInterface: "eth0", EgressInterface: "eth1", ConntrackZone: 7, FlowMark: 9}
	for _, c := range cases {
		first, ok := c.ports.EphemeralIn(c.egress)
		if ok != c.refusing || first != c.first {
			t.Errorf("%s: EphemeralIn = %d, %v; want %d, %v", c.name, first, ok, c.first, c.refusing)
		}
		spec.EgressPorts = c.egress
		err := checkEgressPorts(c.ports, spec)
		var unsupported *UnsupportedError
		if c.refusing != (err != nil) || err != nil && (!errors.As(err, &unsupported) || unsupported.Reason != ReasonEgressPortsEphemeral) {
			t.Errorf("%s: checkEgressPorts = %v", c.name, err)
		}
	}
}

type acceptingKernel struct{ installed, removed int }

func (*acceptingKernel) Check(context.Context, KernelLease) error { return nil }
func (k *acceptingKernel) Install(context.Context, KernelLease) error {
	k.installed++
	return nil
}
func (*acceptingKernel) Renew(context.Context, KernelLease) error { return nil }
func (k *acceptingKernel) Remove(context.Context, KernelLease) error {
	k.removed++
	return nil
}

// A socket holding an egress port makes the kernel attempt fail with a
// reason that says so; the lease falls back to userspace and keeps both
// attempts. That lease holds no kernel reservation: once the port is free
// the next lease gets the kernel backend.
func TestHeldEgressPortFallsBackWithItsReasonAndHoldsNoKernelReservation(t *testing.T) {
	driver := &acceptingKernel{}
	o := testOwner(t, &memoryJournal{}, testAuthority(context.Background()), driver)
	held, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := held.Addr().(*net.TCPAddr).AddrPort().Port()
	spec := testSpec(t, TCP)
	spec.Listen = reserveTestPort(t, TCP)
	spec.Limits.MaxFlows = 1
	spec.Kernel = &KernelSpec{IngressInterface: "eth0", EgressInterface: "eth1", ConntrackZone: 31002, FlowMark: 18, EgressPorts: PortRange{First: port, Last: port}}
	view, err := o.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	want := []Attempt{{Backend: KernelNFT, Reason: ReasonEgressPortInUse}, {Backend: UserspaceStream, Selected: true}}
	if view.Backend != UserspaceStream || !reflect.DeepEqual(view.Attempts, want) || driver.installed != 0 {
		t.Fatalf("view = %s %+v, installed %d", view.Backend, view.Attempts, driver.installed)
	}
	views, err := o.Status(context.Background())
	if err != nil || len(views) != 1 || !reflect.DeepEqual(views[0].Attempts, want) {
		t.Fatalf("status attempts = %+v, %v", views, err)
	}
	_ = held.Close()

	second := testSpec(t, TCP)
	second.ID = "lease-two"
	second.Listen = reserveTestPort(t, TCP)
	second.Limits.MaxFlows = 1
	second.Kernel = spec.Kernel
	view, err = o.Create(context.Background(), second)
	if err != nil || view.Backend != KernelNFT || !reflect.DeepEqual(view.Attempts, []Attempt{{Backend: KernelNFT, Selected: true}}) {
		t.Fatalf("second lease = %s %+v, %v", view.Backend, view.Attempts, err)
	}
	third := testSpec(t, TCP)
	third.ID = "lease-three"
	third.Listen = reserveTestPort(t, TCP)
	third.Kernel = spec.Kernel
	if _, err := o.Create(context.Background(), third); !errors.Is(err, ErrCapacity) {
		t.Fatalf("a second kernel lease on the same zone and mark: %v", err)
	}
}

// A listen port someone else holds is named as such.
func TestHeldListenPortIsNamed(t *testing.T) {
	o := testOwner(t, &memoryJournal{}, testAuthority(context.Background()), nil)
	held, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	spec := testSpec(t, TCP)
	spec.Preference = []Backend{UserspaceStream}
	spec.Listen = held.Addr().(*net.TCPAddr).AddrPort()
	view, err := o.Create(context.Background(), spec)
	if !errors.Is(err, ErrNoBackend) || !reflect.DeepEqual(view.Attempts, []Attempt{{Backend: UserspaceStream, Reason: ReasonListenPortInUse}}) {
		t.Fatalf("attempts = %+v, %v", view.Attempts, err)
	}
}
