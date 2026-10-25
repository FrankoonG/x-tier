package forwarding

import (
	"strconv"
	"strings"
)

// LocalPorts is the host's local port policy for one network namespace:
// the range the kernel draws ports from for connect() and bind(0)
// (net.ipv4.ip_local_port_range, which IPv6 sockets use too) and the ports
// reserved out of it (net.ipv4.ip_local_reserved_ports).
//
// A kernel lease pins its egress ports as listening sockets on the source
// address so this host never hands them out while the lease lives. A port
// the kernel may give an outgoing socket can already be taken when a lease
// starts: an open connection or one in TIME_WAIT holds it for a minute.
// The lease then cannot start, at random, so egress ports must lie outside
// the ephemeral range or be reserved out of it. The operator chooses
// either; nothing here changes a sysctl (13 §5.1).
type LocalPorts struct {
	Ephemeral PortRange
	Reserved  []PortRange
}

// ParseLocalPorts reads the two sysctl values as /proc/sys shows them:
// "32768\t60999" and "" or "8080,9148-9200".
func ParseLocalPorts(portRange, reserved string) (LocalPorts, error) {
	fields := strings.Fields(portRange)
	if len(fields) != 2 {
		return LocalPorts{}, ErrInvalid
	}
	first, err1 := parsePort(fields[0])
	last, err2 := parsePort(fields[1])
	if err1 != nil || err2 != nil || last < first {
		return LocalPorts{}, ErrInvalid
	}
	out := LocalPorts{Ephemeral: PortRange{First: first, Last: last}}
	reserved = strings.TrimSpace(reserved)
	if reserved == "" {
		return out, nil
	}
	for _, item := range strings.Split(reserved, ",") {
		low, high, isRange := strings.Cut(strings.TrimSpace(item), "-")
		first, err := parsePort(low)
		if err != nil {
			return LocalPorts{}, ErrInvalid
		}
		last := first
		if isRange {
			if last, err = parsePort(high); err != nil || last < first {
				return LocalPorts{}, ErrInvalid
			}
		}
		out.Reserved = append(out.Reserved, PortRange{First: first, Last: last})
	}
	return out, nil
}

func parsePort(text string) (uint16, error) {
	value, err := strconv.ParseUint(text, 10, 16)
	if err != nil || value == 0 {
		return 0, ErrInvalid
	}
	return uint16(value), nil
}

func (l LocalPorts) reserved(port uint16) bool {
	for _, r := range l.Reserved {
		if r.First <= port && port <= r.Last {
			return true
		}
	}
	return false
}

// EphemeralIn returns the first port of r the kernel may hand an outgoing
// socket: inside the ephemeral range and not reserved.
func (l LocalPorts) EphemeralIn(r PortRange) (uint16, bool) {
	first, last := max(r.First, l.Ephemeral.First), min(r.Last, l.Ephemeral.Last)
	for port := uint32(first); first <= last && port <= uint32(last); port++ {
		if !l.reserved(uint16(port)) {
			return uint16(port), true
		}
	}
	return 0, false
}

// checkEgressPorts refuses egress ports the kernel may hand out.
func checkEgressPorts(ports LocalPorts, k KernelSpec) error {
	if _, ok := ports.EphemeralIn(k.EgressPorts); ok {
		return &UnsupportedError{ReasonEgressPortsEphemeral}
	}
	return nil
}

// Attempt reasons of the kernel backend about ports.
const (
	// ReasonEgressPortsEphemeral: transit.kernel.egress_ports overlap
	// the ephemeral range and are not reserved out of it.
	ReasonEgressPortsEphemeral = "kernel_egress_ports_ephemeral"
	// ReasonLocalPortsUnreadable: the local port policy could not be read.
	ReasonLocalPortsUnreadable = "kernel_local_ports_unreadable"
	// ReasonEgressPortInUse: a socket on this host holds an egress port
	// on the source address.
	ReasonEgressPortInUse = "kernel_egress_port_in_use"
	// ReasonListenPortInUse: a socket on this host holds the listen port.
	ReasonListenPortInUse = "listen_port_in_use"
	// ReasonPortReservation: a port could not be pinned for another
	// reason.
	ReasonPortReservation = "port_reservation_failed"
)
