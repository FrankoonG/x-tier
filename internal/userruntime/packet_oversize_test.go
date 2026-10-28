package userruntime

import (
	"net"
	"testing"
)

type droppingPacket struct {
	net.PacketConn
	drops int
}

func (p *droppingPacket) DropOversizedPacket() bool { p.drops++; return true }
func (*droppingPacket) Close() error                { return nil }

// A user's datagram the bridge dropped for exceeding the mesh limit passes
// through the metering wrapper to the session it wraps, uncharged (13 §9.6).
func TestMeteredPacketPassesAnOversizedDropOnUncharged(t *testing.T) {
	m := usageManager(t, nil, 0)
	lease := usageLease(t, m)
	session := new(droppingPacket)
	wrapped, ok := lease.WrapPacket(session).(interface{ DropOversizedPacket() bool })
	if !ok || !wrapped.DropOversizedPacket() || session.drops != 1 {
		t.Fatalf("the metered packet did not pass the drop on (forwards %v, session counted %d)", ok, session.drops)
	}
	if view := m.Snapshot("alice"); len(view) != 1 || view[0].UploadBytes != 0 || view[0].ChargedBytes != 0 || view[0].ReservedBytes != 0 {
		t.Fatalf("a dropped datagram was charged: %+v", view)
	}
	if lease.WrapPacket(&net.UDPConn{}).(interface{ DropOversizedPacket() bool }).DropOversizedPacket() {
		t.Fatal("a session that cannot count reported the drop counted")
	}
}
