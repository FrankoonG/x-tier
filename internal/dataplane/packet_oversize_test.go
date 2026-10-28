package dataplane

import (
	"context"
	"net"
	"testing"

	"github.com/FrankoonG/x-tier/internal/rendradapter"
)

// droppingSession stands for a packet session that counts the datagrams
// the bridge dropped for it.
type droppingSession struct {
	net.PacketConn
	drops int
}

func (s *droppingSession) DropOversizedPacket() bool { s.drops++; return true }

// The bridge's drop of a user's oversized datagram reaches the packet
// session through the wrappers DialPacket puts around it, so it counts on
// the session's flow; with no session to the destination, or one that
// cannot count, it counts on the current runtime (13 §9.6).
func TestDropOversizedPacketReachesTheSessionThroughItsWrappers(t *testing.T) {
	runtime, err := rendradapter.NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	plane := &Plane{rendr: runtime}
	session := new(droppingSession)
	for _, wrapped := range []net.PacketConn{
		&intentPacketConn{PacketConn: session},
		&userFlowPacket{PacketConn: session},
		&userFlowPacket{PacketConn: &intentPacketConn{PacketConn: session}},
	} {
		plane.DropOversizedPacket(wrapped)
	}
	if session.drops != 3 || runtime.Status().PacketsDroppedOversizeUpload != 0 {
		t.Fatalf("the session counted %d of 3 drops, the runtime %d of 0", session.drops, runtime.Status().PacketsDroppedOversizeUpload)
	}
	plane.DropOversizedPacket(nil)
	plane.DropOversizedPacket(&userFlowPacket{PacketConn: &fixedUserPacket{}})
	if status := runtime.Status(); status.PacketsDroppedOversizeUpload != 2 || status.PacketsDroppedOversizeDownload != 0 || session.drops != 3 {
		t.Fatalf("runtime counts %d upload and %d download drops, the session %d; want 2, 0, 3",
			status.PacketsDroppedOversizeUpload, status.PacketsDroppedOversizeDownload, session.drops)
	}
	(*Plane)(nil).DropOversizedPacket(nil)
}
