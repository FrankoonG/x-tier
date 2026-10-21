package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/daemon"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("xtierd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", os.Getenv("XTIER_CONFIG"), "config path")
	controlAddr := fs.String("control", controlapi.DefaultAddr, "loopback control listen address")
	webAddr := fs.String("web", os.Getenv("XTIER_WEB_ADDR"), "optional literal web listen address")
	webRoot := fs.String("web-root", os.Getenv("XTIER_WEB_ROOT"), "built frontend directory served by --web")
	webHosts := fs.String("web-host", os.Getenv("XTIER_WEB_HOSTS"), "comma-separated hostnames allowed to access the HTTPS panel")
	webInsecurePrivateNetwork := fs.Bool("web-insecure-private-network", false, "removed: the panel requires HTTPS")
	bootstrapListen := fs.String("bootstrap-listen", "", "optional direct bootstrap TLS listen IP:port")
	bootstrapBook := fs.String("bootstrap-book", "", "book ID owned by the original governance administrator")
	bootstrapInbound := fs.String("bootstrap-inbound", "", "bootstrap helper inbound resource explicitly covered by its grant")
	vpnRoot := fs.String("vpn-runtime-root", "", "existing private runtime directory for owned Linux VPN services")
	vpnHelper := fs.String("vpn-helper", "", "absolute xtierctl executable for owned PPP hooks")
	charon := fs.String("charon", "", "absolute strongSwan charon executable")
	nodeListen := fs.String("node-listen", "", "optional authenticated address-sync listen IP:port")
	nodeBook := fs.String("node-book", "", "locally installed book used for address-sync")
	nodeInbound := fs.String("node-inbound", "", "address-sync resource covered by an explicit sync grant")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "xtierd does not accept positional arguments")
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "--config is required")
		return 2
	}
	if *webRoot != "" && *webAddr == "" {
		fmt.Fprintln(stderr, "--web-root requires --web")
		return 2
	}
	if *webInsecurePrivateNetwork {
		fmt.Fprintln(stderr, "--web-insecure-private-network is no longer supported; --web serves HTTPS")
		return 2
	}
	if *webHosts != "" && *webAddr == "" {
		fmt.Fprintln(stderr, "--web-host requires --web")
		return 2
	}
	var allowedHosts []string
	if *webHosts != "" {
		for _, host := range strings.Split(*webHosts, ",") {
			allowedHosts = append(allowedHosts, strings.TrimSpace(host))
		}
	}
	d, err := daemon.Start(ctx, daemon.Options{VPNRuntimeRoot: *vpnRoot, VPNHelper: *vpnHelper, CharonExecutable: *charon,
		NodeListen: *nodeListen, NodeBookID: *nodeBook, NodeInboundID: *nodeInbound,
		BootstrapListen: *bootstrapListen, BootstrapBookID: *bootstrapBook, BootstrapInboundID: *bootstrapInbound,
		ConfigPath:      *configPath,
		ControlAddr:     *controlAddr,
		WebAddr:         *webAddr,
		WebRoot:         *webRoot,
		WebAllowedHosts: allowedHosts,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "READY control=%s", d.Addr())
	if d.WebAddr() != "" {
		fmt.Fprintf(stdout, " web=https://%s", d.WebAddr())
	}
	if d.BootstrapAddr() != "" {
		fmt.Fprintf(stdout, " bootstrap=tls://%s", d.BootstrapAddr())
	}
	if d.NodeServiceAddr() != "" {
		fmt.Fprintf(stdout, " node=tls://%s", d.NodeServiceAddr())
	}
	fmt.Fprintf(stdout, " config=%s\n", d.ConfigPath())
	if err := d.Wait(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
