package forwarding

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

type KernelLease struct {
	Spec      Spec   `json:"spec"`
	Family    string `json:"family"`
	Table     string `json:"table"`
	Ownership string `json:"ownership"`
}
type KernelDriver interface {
	Check(context.Context, KernelLease) error
	Install(context.Context, KernelLease) error
	Renew(context.Context, KernelLease) error
	Remove(context.Context, KernelLease) error
}

func newKernelLease(spec Spec) (KernelLease, error) {
	id, err := newID()
	if err != nil {
		return KernelLease{}, err
	}
	family := "ip"
	if spec.Listen.Addr().Is6() {
		family = "ip6"
	}
	return KernelLease{Spec: cloneSpec(spec), Family: family, Table: "xtier_fwd_" + id, Ownership: "xtier-forward-" + id}, nil
}
func validateKernelLease(k KernelLease) error {
	if ValidateSpec(k.Spec) != nil || k.Spec.Kernel == nil || len(k.Table) != 42 || k.Table[:10] != "xtier_fwd_" || !validHex(k.Table[10:], 16) || k.Ownership != "xtier-forward-"+k.Table[10:] || k.Family != "ip" && k.Family != "ip6" || k.Spec.Listen.Addr().Is4() != (k.Family == "ip") {
		return ErrOwnership
	}
	return nil
}

// portReservationError names why a port could not be pinned: inUse when a
// socket on this host holds it, else a generic reservation failure.
func portReservationError(err error, inUse string) error {
	if addrInUse(err) {
		return &UnsupportedError{inUse}
	}
	return &UnsupportedError{ReasonPortReservation}
}

// wsaAddrInUse is WSAEADDRINUSE, which Windows returns where POSIX
// systems return EADDRINUSE.
const wsaAddrInUse = syscall.Errno(10048)

func addrInUse(err error) bool {
	var errno syscall.Errno
	return errors.Is(err, syscall.EADDRINUSE) || runtime.GOOS == "windows" && errors.As(err, &errno) && errno == wsaAddrInUse
}

type kernelResource struct {
	driver KernelDriver
	lease  KernelLease
	pins   []io.Closer
	closed atomic.Bool
}

func startKernel(ctx context.Context, driver KernelDriver, lease KernelLease) (resource, error) {
	if err := driver.Check(ctx, lease); err != nil {
		return nil, err
	}
	// These sockets reserve ports only. Payload is DNAT/SNAT in the kernel and
	// no Accept/Read/Write loop exists in this backend.
	var pins []io.Closer
	closePins := func() {
		for _, pin := range pins {
			_ = pin.Close()
		}
	}
	reserve := func(address string) error {
		var closer io.Closer
		var err error
		if lease.Spec.Protocol == TCP {
			closer, err = (&net.ListenConfig{}).Listen(ctx, "tcp", address)
		} else {
			closer, err = (&net.ListenConfig{}).ListenPacket(ctx, "udp", address)
		}
		if err == nil {
			pins = append(pins, closer)
		}
		return err
	}
	if err := reserve(lease.Spec.Listen.String()); err != nil {
		return nil, portReservationError(err, ReasonListenPortInUse)
	}
	for port := uint32(lease.Spec.Kernel.EgressPorts.First); port <= uint32(lease.Spec.Kernel.EgressPorts.Last); port++ {
		if err := reserve(net.JoinHostPort(lease.Spec.SourceIP.String(), portString(uint16(port)))); err != nil {
			closePins()
			return nil, portReservationError(err, ReasonEgressPortInUse)
		}
	}
	if err := driver.Install(ctx, lease); err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), OperationTimeout)
		defer cancel()
		cleanupErr := driver.Remove(cleanup, lease)
		if cleanupErr != nil {
			return &kernelResource{driver: driver, lease: lease, pins: pins}, errors.Join(ErrUncertain, err, cleanupErr)
		}
		closePins()
		return nil, &UnsupportedError{"kernel_install_failed_cleaned"}
	}
	return &kernelResource{driver: driver, lease: lease, pins: pins}, nil
}

// KernelCounters reads explicit kernel counters; it does not invent zero
// usage when a platform/driver lacks observation support.
type KernelCounterReader interface {
	Counters(context.Context, KernelLease) (Statistics, error)
}

func (k *kernelResource) Activate(ctx context.Context) error { return k.driver.Renew(ctx, k.lease) }
func (k *kernelResource) Close(ctx context.Context) error {
	if err := k.driver.Remove(ctx, k.lease); err != nil {
		return err
	}
	for _, pin := range k.pins {
		_ = pin.Close()
	}
	k.pins = nil
	k.closed.Store(true)
	return nil
}
func (k *kernelResource) Stats() Statistics {
	return Statistics{Available: false, Closed: k.closed.Load()}
}
func kernelRemaining(k KernelLease) (uint64, error) {
	remaining := time.Until(k.Spec.ExpiresAt) - OperationTimeout
	if remaining < time.Second || remaining > MaxLeaseLifetime {
		return 0, ErrInvalid
	}
	return uint64(remaining / time.Second), nil
}
