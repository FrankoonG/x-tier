package cli

import (
	"context"
	"errors"
	"flag"
	"io"
	"maps"
	"net"
	"net/netip"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivity"
)

// ConnectivityRuntime is the daemon's configuration/inbound ownership adapter.
// CLI input cannot attest an inbound generation or substitute a source tuple.
type ConnectivityRuntime interface {
	ConnectivityStatus(context.Context) ([]connectivity.Lease, error)
	AddMapping(context.Context, int64, string, string) (connectivity.Lease, error)
	RenewMapping(context.Context, int64, connectivity.Handle) (connectivity.Lease, error)
	RemoveMapping(context.Context, int64, connectivity.Handle) (connectivity.Lease, error)
}
type connectivityRuntimeKey struct{}

func WithConnectivityRuntime(ctx context.Context, runtime ConnectivityRuntime) context.Context {
	return context.WithValue(ctx, connectivityRuntimeKey{}, runtime)
}

func localConnectivity(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"connectivity.arguments", errors.New("use local connectivity interfaces, probe <helper-IP:port> --source <local-IP> [--interface <OS-index>], or mapping status|add|renew|remove")}
	}
	if len(args) == 0 {
		return invalid()
	}
	if args[0] == "profile" {
		return localConnectivityProfile(g, args[1:], out)
	}
	if args[0] == "interfaces" && len(args) == 1 {
		inventory, err := connectivity.Inventory(g.ctx)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "scope": "host-local", "inventory": inventory})
	}
	if args[0] == "probe" {
		if len(args) < 2 || g.dryRun {
			return invalid()
		}
		helper, err := netip.ParseAddrPort(args[1])
		if err != nil {
			return invalid()
		}
		flags := flag.NewFlagSet("connectivity probe", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		source := flags.String("source", "", "")
		index := flags.Int("interface", 0, "")
		sourcePort := flags.Uint("source-port", 0, "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *sourcePort > 65535 {
			return invalid()
		}
		address, err := netip.ParseAddr(*source)
		if err != nil {
			return invalid()
		}
		inventory, err := connectivity.Inventory(g.ctx)
		if err != nil {
			return err
		}
		selection, err := connectivity.SelectSource(inventory, *index, address, false)
		if err != nil {
			return err
		}
		network := "udp4"
		if address.Is6() {
			network = "udp6"
		}
		conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, uint16(*sourcePort))))
		if err != nil {
			return commandError{"connectivity.source_bind", errors.New("selected local UDP source could not be bound")}
		}
		defer conn.Close()
		observation, err := connectivity.Probe(g.ctx, conn, helper, selection)
		if err != nil {
			return err
		}
		// This diagnostic socket closes after output. It must never be installed
		// as a data candidate for a different listener or socket generation.
		return writeOutput(g, out, map[string]any{"ok": true, "observation": observation, "socket_retained": false, "candidate_usable": false})
	}
	if args[0] != "mapping" || len(args) < 2 {
		return invalid()
	}
	runtime, ok := g.ctx.Value(connectivityRuntimeKey{}).(ConnectivityRuntime)
	if !g.daemon || !ok {
		return commandError{"connectivity.daemon_required", errors.New("mapping leases require the owning daemon")}
	}
	if args[1] == "status" && len(args) == 2 {
		leases, err := runtime.ConnectivityStatus(g.ctx)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "leases": leases})
	}
	if len(args) < 3 || g.dryRun || g.revision < 0 {
		return invalid()
	}
	flags := flag.NewFlagSet("connectivity mapping", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profile := flags.String("profile", "", "")
	owner := flags.String("owner-generation", "", "")
	fence := flags.Uint64("fence", 0, "")
	if flags.Parse(args[3:]) != nil || flags.NArg() != 0 {
		return invalid()
	}
	var lease connectivity.Lease
	var err error
	switch args[1] {
	case "add":
		if *profile == "" || *owner != "" || *fence != 0 {
			return invalid()
		}
		lease, err = runtime.AddMapping(g.ctx, g.revision, args[2], *profile)
	case "renew", "remove":
		if *profile != "" || *owner == "" || *fence == 0 {
			return invalid()
		}
		handle := connectivity.Handle{ID: args[2], OwnerGeneration: *owner, Fence: *fence}
		if args[1] == "renew" {
			lease, err = runtime.RenewMapping(g.ctx, g.revision, handle)
		} else {
			lease, err = runtime.RemoveMapping(g.ctx, g.revision, handle)
		}
	default:
		return invalid()
	}
	if err != nil {
		if errors.Is(err, connectivity.ErrUncertain) {
			return commandError{"connectivity.outcome_uncertain", errors.Join(configstore.ErrCommitOutcomeUnknown, errors.New("gateway operation may have applied; inspect mapping status before any further mutation"))}
		}
		return err
	}
	if err := writeOutput(g, out, map[string]any{"ok": true, "lease": lease}); err != nil {
		return commandError{"connectivity.outcome_uncertain", errors.Join(configstore.ErrCommitOutcomeUnknown, err)}
	}
	return nil
}

func localConnectivityProfile(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"connectivity.profile_arguments", errors.New("use profile list, set <id> --protocol pcp|nat_pmp|upnp --gateway <IP:port> --source <IP> --interface <index> --internal-port <port> --external-port <port> --inbound <id> [--lease 60] [--device-url <URL>] [--enabled] [--trusted-network], or remove <id>")}
	}
	if len(args) == 0 {
		return invalid()
	}
	if args[0] == "list" && len(args) == 1 {
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "profiles": cfg.Connectivity})
	}
	if len(args) < 2 {
		return invalid()
	}
	if args[0] == "remove" && len(args) == 2 {
		return mutate(g, out, func(cfg *configstore.Config) (any, error) {
			prior, ok := cfg.Connectivity[args[1]]
			if !ok {
				return nil, connectivity.ErrInvalid
			}
			if err := connectivityProfileIdle(g, prior); err != nil {
				return nil, err
			}
			cfg.Connectivity = maps.Clone(cfg.Connectivity)
			delete(cfg.Connectivity, args[1])
			return map[string]any{"removed": args[1]}, nil
		})
	}
	if args[0] != "set" {
		return invalid()
	}
	flags := flag.NewFlagSet("connectivity profile set", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	protocol := flags.String("protocol", "", "")
	transport := flags.String("transport", "udp", "")
	gateway := flags.String("gateway", "", "")
	source := flags.String("source", "", "")
	index := flags.Int("interface", 0, "")
	internalPort := flags.Uint("internal-port", 0, "")
	externalPort := flags.Uint("external-port", 0, "")
	inbound := flags.String("inbound", "", "")
	lifetime := flags.Uint("lease", 60, "")
	deviceURL := flags.String("device-url", "", "")
	enabled := flags.Bool("enabled", false, "")
	trusted := flags.Bool("trusted-network", false, "")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *index <= 0 || *internalPort > 65535 || *externalPort > 65535 || *lifetime > connectivity.MaxLeaseSeconds {
		return invalid()
	}
	address, err := netip.ParseAddr(*source)
	if err != nil {
		return invalid()
	}
	target, err := netip.ParseAddrPort(*gateway)
	if err != nil {
		return invalid()
	}
	view, err := connectivity.Inventory(g.ctx)
	if err != nil {
		return err
	}
	selection, err := connectivity.SelectSource(view, *index, address, false)
	if err != nil {
		return err
	}
	profile := connectivity.Profile{Enabled: *enabled, TrustedNetwork: *trusted, Protocol: connectivity.MappingProtocol(*protocol), Transport: connectivity.Transport(*transport), Gateway: target, DeviceURL: *deviceURL, Source: selection, Internal: netip.AddrPortFrom(address, uint16(*internalPort)), ExternalPort: uint16(*externalPort), LifetimeSeconds: uint32(*lifetime), InboundID: *inbound}
	if err := connectivity.ValidateProfile(profile); err != nil {
		return err
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		if prior, ok := cfg.Connectivity[args[1]]; ok && prior != profile {
			if err := connectivityProfileIdle(g, prior); err != nil {
				return nil, err
			}
		}
		cfg.Connectivity = maps.Clone(cfg.Connectivity)
		if cfg.Connectivity == nil {
			cfg.Connectivity = map[string]connectivity.Profile{}
		}
		cfg.Connectivity[args[1]] = profile
		return map[string]any{"profile": args[1]}, nil
	})
}

func connectivityProfileIdle(g globals, profile connectivity.Profile) error {
	runtime, ok := g.ctx.Value(connectivityRuntimeKey{}).(ConnectivityRuntime)
	if !g.daemon || !ok {
		return nil
	}
	leases, err := runtime.ConnectivityStatus(g.ctx)
	if err != nil {
		return err
	}
	for _, lease := range leases {
		if lease.Profile == profile {
			return commandError{"connectivity.profile_in_use", errors.New("remove the profile's owned mapping leases before changing this profile")}
		}
	}
	return nil
}
