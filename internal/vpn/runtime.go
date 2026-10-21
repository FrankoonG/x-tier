package vpn

import (
	"context"
	"io"
	"net/netip"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
)

// PacketDevice belongs to exactly one authenticated tunnel and one interface
// generation. Read yields complete raw IP packets; Write returns complete raw
// replies to that same tunnel. Closing must interrupt pending reads and writes.
type PacketDevice interface {
	io.ReadWriteCloser
	Name() string
	MTU() int
}

type Session struct {
	ID             string       `json:"id"`
	ServiceID      string       `json:"service_id"`
	UserID         string       `json:"user_id"`
	Protocol       string       `json:"protocol"`
	Interface      string       `json:"interface"`
	InterfaceIndex int          `json:"interface_index"`
	Address        netip.Prefix `json:"address"`
	StartedAt      time.Time    `json:"started_at"`
}

type Status struct {
	ID       string    `json:"id"`
	Protocol string    `json:"protocol"`
	State    string    `json:"state"`
	Failure  string    `json:"failure,omitempty"`
	Sessions []Session `json:"sessions"`
}

type Capabilities struct {
	Platform  string   `json:"platform"`
	Available bool     `json:"available"`
	Missing   []string `json:"missing"`
	// A probe reports local prerequisites only, never successful interoperability.
	InteroperabilityTested bool `json:"interoperability_tested"`
}

// Options.Root must be an existing private, canonical absolute directory.
// Start creates one exclusive generation directory beneath it. No existing
// service config, host firewall chain, daemon PID or socket is adopted.
type Options struct {
	Root             string
	HelperExecutable string
	// CharonExecutable is explicit because distributions install it outside PATH.
	CharonExecutable string
	Users            *userruntime.Manager
	// Certificate supplies an already authorized server certificate and key.
	Certificate func(context.Context, string) (certificate, key []byte, err error)
	// Attach connects a trusted L3 device to the product routing pipeline. A nil
	// callback is rejected; services must not claim readiness without a dataplane.
	Attach func(context.Context, Session, PacketDevice) (io.Closer, error)
}

type Service interface {
	Status() Status
	// RevokeUser ends this generation's user access. L2TP tears down its owned
	// service because pppd reads shared CHAP credentials for every new call.
	RevokeUser(context.Context, string) error
	Close(context.Context) error
}

// Start launches an owned Linux IPsec service. WireGuard and local TUN remain
// native-inbound lifecycles, with NewNativeBinding installed at their boundary.
func Start(ctx context.Context, cfg configstore.Config, id string, options Options) (Service, error) {
	return startPlatform(ctx, cfg, id, options)
}

// SendHook is the private CLI helper entry point used only by generated PPP
// scripts. Server-side SO_PEERCRED and process ancestry, not the request text,
// determine whether it may report an authenticated PPP session.
func SendHook(ctx context.Context, socket, event string, args []string) error {
	return sendHookPlatform(ctx, socket, event, args)
}
