//go:build linux

package dataplane

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
)

const (
	tunRendrOrigin       = "10.99.241.2:24431"
	tunRendrUDPOrigin    = "10.99.241.2:24432"
	tunRendrCarrier      = "10.99.240.2:24430"
	tunRendrPayloadBytes = 64 << 10
)

type tunRendrHelperResult struct {
	Role             string                     `json:"role"`
	PID              int                        `json:"pid"`
	NetworkNamespace string                     `json:"network_namespace"`
	TUN              string                     `json:"tun,omitempty"`
	Bytes            int                        `json:"bytes"`
	SHA256           string                     `json:"sha256"`
	RendrAfterTCP    rendradapter.RuntimeStatus `json:"rendr_after_tcp"`
	RendrAfterUDP    rendradapter.RuntimeStatus `json:"rendr_after_udp"`
	UDPOriginPackets int64                      `json:"udp_origin_packets"`
	UDPRejected      bool                       `json:"udp_rejected"`
	UDPSourceInvalid int64                      `json:"udp_source_invalid"`
	Datagrams        []tunRendrDatagram         `json:"datagrams,omitempty"`
}

type tunRendrDatagram struct {
	Bytes       int    `json:"bytes"`
	SHA256      string `json:"sha256"`
	ReplySource string `json:"reply_source"`
}

type tunRendrHelperProcess struct {
	command  *exec.Cmd
	output   bytes.Buffer
	done     chan error
	finished bool
	result   error
}

// This deliberately uses two network namespaces on one VM/kernel. It proves
// kernel TUN ingress and the real Xray -> Rendr -> terminal Xray data path,
// not independent kernels, hosts, NATs, or resource accounting.
func TestNativeTUNThroughRendrNamespaces(t *testing.T) {
	runTUNRendrNamespaces(t, false, false)
}

func TestNativeTUNUDPThroughRendrNamespaces(t *testing.T) {
	runTUNRendrNamespaces(t, true, false)
}

// Direct uses source policy routing only inside the owned client namespace.
// The client source enters TUN; Xray's own socket uses the separate main route
// to the origin. This avoids routing Direct back into its own TUN recursively.
func TestNativeTUNDirectNamespaces(t *testing.T) {
	runTUNRendrNamespaces(t, true, true)
}

func runTUNRendrNamespaces(t *testing.T, udpAuthorized, nativeDirect bool) {
	if os.Getenv("XTIER_TEST_PRIVILEGED_NATIVE_TUN") != "1" || os.Geteuid() != 0 {
		t.Skip("requires explicit isolated Linux VM TUN permission and root")
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal("iproute2 is required for the isolated TUN test")
	}
	testExecutable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	var randomID [4]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(randomID[:])
	namespaces := []string{"xtier-tun-" + strconv.Itoa(os.Getpid()) + "-" + suffix + "-a", "xtier-tun-" + strconv.Itoa(os.Getpid()) + "-" + suffix + "-b"}
	vethA, vethB := "xta"+suffix, "xtb"+suffix
	for _, name := range namespaces {
		if _, err := os.Stat(filepath.Join("/var/run/netns", name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("test namespace name is already occupied or cannot be inspected")
		}
	}
	for _, name := range []string{vethA, vethB} {
		if _, err := net.InterfaceByName(name); err == nil {
			t.Fatal("test veth name is already occupied")
		}
	}
	rootBefore := tunRendrRootNetwork(t, ipPath)
	created := map[string]bool{}
	vethCreated := false
	var processes []*tunRendrHelperProcess
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(runDir, "stop"), []byte("stop\n"), 0600)
		for _, process := range processes {
			if !process.finished {
				select {
				case process.result = <-process.done:
					process.finished = true
				case <-time.After(8 * time.Second):
					_ = process.command.Process.Kill()
					select {
					case process.result = <-process.done:
						process.finished = true
					case <-time.After(3 * time.Second):
						t.Error("TUN helper did not exit after forced stop")
					}
				}
			}
			if process.result != nil {
				t.Errorf("TUN helper failed: %v\n%s", process.result, process.output.String())
			}
		}
		cancel()
		for _, name := range namespaces {
			if created[name] {
				if output, err := tunRendrIP(ipPath, "netns", "delete", name); err != nil {
					t.Errorf("remove owned namespace %s: %v %s", name, err, output)
				}
			}
			if _, err := os.Stat(filepath.Join("/var/run/netns", name)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("owned namespace %s remains", name)
			}
		}
		// A setup failure before moving the pair can leave one owned host link.
		if vethCreated {
			for _, name := range []string{vethA, vethB} {
				if _, err := net.InterfaceByName(name); err == nil {
					if output, err := tunRendrIP(ipPath, "link", "delete", name); err != nil {
						t.Errorf("remove owned veth: %v %s", err, output)
					}
				}
			}
		}
		for _, name := range []string{vethA, vethB} {
			if _, err := net.InterfaceByName(name); err == nil {
				t.Errorf("owned veth %s remains", name)
			}
		}
		rootAfter := tunRendrRootNetwork(t, ipPath)
		for key, before := range rootBefore {
			if !bytes.Equal(before, rootAfter[key]) {
				t.Errorf("root namespace %s changed after isolated TUN test", key)
			}
		}
		t.Log("checked owned process/namespace/veth cleanup and unchanged root addresses, routes and rules; any discrepancy fails this test")
	})
	command := func(args ...string) {
		t.Helper()
		if output, err := tunRendrIP(ipPath, args...); err != nil {
			t.Fatalf("isolated network setup failed: %v %s", err, output)
		}
	}
	for _, name := range namespaces {
		command("netns", "add", name)
		created[name] = true
		command("-n", name, "link", "set", "lo", "up")
	}
	command("link", "add", vethA, "type", "veth", "peer", "name", vethB)
	vethCreated = true
	command("link", "set", vethA, "netns", namespaces[0])
	command("link", "set", vethB, "netns", namespaces[1])
	command("-n", namespaces[0], "addr", "add", "10.99.240.1/30", "dev", vethA)
	command("-n", namespaces[1], "addr", "add", "10.99.240.2/30", "dev", vethB)
	command("-n", namespaces[0], "link", "set", vethA, "up")
	command("-n", namespaces[1], "link", "set", vethB, "up")
	command("-n", namespaces[1], "addr", "add", "10.99.241.2/32", "dev", "lo")
	if nativeDirect {
		command("-n", namespaces[0], "addr", "add", "10.99.241.1/32", "dev", "lo")
		command("-n", namespaces[0], "route", "add", "10.99.241.2/32", "via", "10.99.240.2", "dev", vethA)
	}
	startHelper := func(role, namespace string) *tunRendrHelperProcess {
		t.Helper()
		process := &tunRendrHelperProcess{done: make(chan error, 1)}
		process.command = exec.CommandContext(ctx, ipPath, "netns", "exec", namespace, testExecutable, "-test.run=^TestTUNRendrNamespaceHelper$", "-test.v", "-test.timeout=75s")
		process.command.Env = append(os.Environ(), "XTIER_TUN_HELPER_ROLE="+role, "XTIER_TUN_HELPER_DIR="+runDir, "XTIER_TUN_HELPER_UDP_AUTHORIZED="+strconv.FormatBool(udpAuthorized), "XTIER_TUN_HELPER_DIRECT="+strconv.FormatBool(nativeDirect))
		process.command.Stdout = &process.output
		process.command.Stderr = &process.output
		if err := process.command.Start(); err != nil {
			t.Fatal(err)
		}
		processes = append(processes, process)
		go func() { process.done <- process.command.Wait() }()
		return process
	}
	terminal := startHelper("terminal", namespaces[1])
	tunRendrWaitFile(t, ctx, filepath.Join(runDir, "terminal-ready"), terminal)
	entry := startHelper("entry", namespaces[0])
	tunRendrWaitFile(t, ctx, filepath.Join(runDir, "entry-result.json"), entry)
	tunRendrWaitFile(t, ctx, filepath.Join(runDir, "terminal-result.json"), terminal)
	var a, b tunRendrHelperResult
	tunRendrReadJSON(t, filepath.Join(runDir, "entry-result.json"), &a)
	tunRendrReadJSON(t, filepath.Join(runDir, "terminal-result.json"), &b)
	payload := tunRendrPayload()
	digest := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(digest[:])
	if a.Bytes != len(payload) || b.Bytes != len(payload) || a.SHA256 != wantHash || b.SHA256 != wantHash {
		t.Fatal("TUN -> Rendr payload length or SHA-256 mismatch")
	}
	if !nativeDirect && (a.RendrAfterTCP.TotalClient == 0 || b.RendrAfterTCP.TotalAccepted == 0) {
		t.Fatal("payload did not traverse real Rendr client and accepted sessions")
	}
	if udpAuthorized {
		wantSessionDelta := uint64(1)
		if nativeDirect {
			wantSessionDelta = 0
		}
		if a.UDPRejected || b.UDPRejected || len(a.Datagrams) != 3 || b.UDPOriginPackets != 3 || b.UDPSourceInvalid != 0 ||
			a.RendrAfterUDP.TotalClient != a.RendrAfterTCP.TotalClient+wantSessionDelta || b.RendrAfterUDP.TotalAccepted != b.RendrAfterTCP.TotalAccepted+wantSessionDelta {
			t.Fatal("authorized TUN UDP did not cross one real Rendr packet session with terminal egress")
		}
		for index, size := range []int{1, 1200, 4096} {
			digest := sha256.Sum256(tunRendrUDPPayload(size))
			if a.Datagrams[index].Bytes != size || a.Datagrams[index].SHA256 != hex.EncodeToString(digest[:]) || a.Datagrams[index].ReplySource != tunRendrUDPOrigin {
				t.Fatal("TUN UDP checksum, datagram boundary or reply-source metadata mismatch")
			}
		}
	} else if !a.UDPRejected || !b.UDPRejected || b.UDPOriginPackets != 0 || a.RendrAfterUDP.TotalClient != a.RendrAfterTCP.TotalClient || b.RendrAfterUDP.TotalAccepted <= b.RendrAfterTCP.TotalAccepted {
		t.Fatal("TUN UDP bypassed its required grant or lacked terminal OPEN denial evidence")
	}
	if nativeDirect && (a.RendrAfterTCP.TotalClient != 0 || a.RendrAfterUDP.TotalClient != 0 || b.RendrAfterTCP.TotalAccepted != 0 || b.RendrAfterUDP.TotalAccepted != 0) {
		t.Fatal("native Direct unexpectedly created a Rendr session")
	}
	if a.PID == b.PID || a.NetworkNamespace == b.NetworkNamespace {
		t.Fatal("helpers did not run in separate processes and network namespaces")
	}
	if a.RendrAfterTCP.State != "running" || b.RendrAfterTCP.State != "running" {
		t.Fatal("Rendr runtime was not running during payload verification")
	}
	_ = os.WriteFile(filepath.Join(runDir, "stop"), []byte("stop\n"), 0600)
	encoded, _ := json.Marshal(map[string]any{"topology": "one VM/kernel; two network namespaces; real TUN", "native_direct": nativeDirect, "udp_authorized": udpAuthorized, "entry": a, "terminal": b})
	t.Log(string(encoded))
}

func TestTUNRendrNamespaceHelper(t *testing.T) {
	role := os.Getenv("XTIER_TUN_HELPER_ROLE")
	if role == "" {
		t.Skip("subprocess helper")
	}
	if os.Getenv("XTIER_TEST_PRIVILEGED_NATIVE_TUN") != "1" || os.Geteuid() != 0 {
		t.Fatal("TUN namespace helper lacks explicit permission")
	}
	directory := os.Getenv("XTIER_TUN_HELPER_DIR")
	if !filepath.IsAbs(directory) {
		t.Fatal("TUN helper report directory must be absolute")
	}
	if role == "terminal" {
		tunRendrTerminalHelper(t, directory)
	} else if role == "entry" {
		tunRendrEntryHelper(t, directory)
	} else {
		t.Fatal("unknown TUN helper role")
	}
}

func tunRendrTerminalHelper(t *testing.T, directory string) {
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	origin, err := net.Listen("tcp4", tunRendrOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	udpAddress, _ := net.ResolveUDPAddr("udp4", tunRendrUDPOrigin)
	udp, err := net.ListenUDP("udp4", udpAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var udpPackets atomic.Int64
	var udpSourceInvalid atomic.Int64
	nativeDirect := os.Getenv("XTIER_TUN_HELPER_DIRECT") == "true"
	wantSource := "10.99.241.2"
	if nativeDirect {
		wantSource = "10.99.240.1"
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, source, err := udp.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			udpPackets.Add(1)
			if source.IP.String() != wantSource {
				udpSourceInvalid.Add(1)
			}
			_, _ = udp.WriteToUDP(buffer[:n], source)
		}
	}()
	type originResult struct {
		bytes  int
		digest [32]byte
		err    error
	}
	originDone := make(chan originResult, 1)
	go func() {
		conn, err := origin.Accept()
		if err != nil {
			originDone <- originResult{err: err}
			return
		}
		defer conn.Close()
		if remote, ok := conn.RemoteAddr().(*net.TCPAddr); !ok || remote.IP.String() != wantSource {
			originDone <- originResult{err: errors.New("origin TCP source does not match selected Direct/terminal egress")}
			return
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		payload := make([]byte, tunRendrPayloadBytes)
		count, err := io.ReadFull(conn, payload)
		if err == nil {
			_, err = io.Copy(conn, bytes.NewReader(payload))
		}
		originDone <- originResult{bytes: count, digest: sha256.Sum256(payload[:count]), err: err}
	}()
	configuration := terminalConfig(tunRendrCarrier)
	udpAuthorized := os.Getenv("XTIER_TUN_HELPER_UDP_AUTHORIZED") == "true"
	if udpAuthorized {
		grant := configstore.NodeEgressGrant{SourceNodeID: configuration.Peers[0].NodeID, Network: "udp",
			AllowPrivateCIDRs: []string{"10.99.241.2/32"}, AllowPorts: []configstore.EgressPortRange{{From: 24432, To: 24432}}}
		if err := configstore.PutNodeEgressGrant(configuration.NodeEgressGrants, grant); err != nil {
			t.Fatal(err)
		}
	}
	plane, err := Start(ctx, configuration)
	if err != nil {
		t.Fatal(err)
	}
	defer closePlane(t, plane)
	tunRendrWriteJSON(t, filepath.Join(directory, "terminal-ready"), map[string]bool{"ready": true})
	var received originResult
	select {
	case received = <-originDone:
	case <-ctx.Done():
		t.Fatal("terminal origin did not receive TUN payload")
	}
	if received.err != nil {
		t.Fatalf("terminal origin transfer: %v", received.err)
	}
	afterTCP := plane.Status().Rendr
	if !nativeDirect && afterTCP.TotalAccepted == 0 {
		t.Fatal("terminal received bytes without an accepted Rendr session")
	}
	tunRendrWriteJSON(t, filepath.Join(directory, "terminal-tcp-complete"), map[string]bool{"ready": true})
	tunRendrWaitFile(t, ctx, filepath.Join(directory, "entry-udp-complete"), nil)
	afterUDP := plane.Status().Rendr
	result := tunRendrHelperResult{Role: "terminal", PID: os.Getpid(), NetworkNamespace: tunRendrNamespace(t), Bytes: received.bytes, SHA256: hex.EncodeToString(received.digest[:]), RendrAfterTCP: afterTCP, RendrAfterUDP: afterUDP, UDPOriginPackets: udpPackets.Load(), UDPSourceInvalid: udpSourceInvalid.Load(), UDPRejected: udpPackets.Load() == 0 && afterUDP.TotalAccepted > afterTCP.TotalAccepted}
	tunRendrWriteJSON(t, filepath.Join(directory, "terminal-result.json"), result)
	tunRendrWaitFile(t, ctx, filepath.Join(directory, "stop"), nil)
}

func tunRendrEntryHelper(t *testing.T, directory string) {
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	tunName := "xtn" + strconv.Itoa(os.Getpid())
	if _, err := net.InterfaceByName(tunName); err == nil {
		t.Fatal("TUN name is already occupied")
	}
	cfg := entryConfig("", tunRendrCarrier)
	cfg.NodeInbound = []configstore.InboundConfig{nativeTestInbound("tun-rendr", "tun", "", map[string]any{"name": tunName, "mtu": 1500, "gateway": []string{}, "dns": []string{}})}
	cfg.NodeInbound[0].ExitPeer = "B"
	nativeDirect := os.Getenv("XTIER_TUN_HELPER_DIRECT") == "true"
	if nativeDirect {
		cfg.NodeInbound[0].ExitPeer = ""
	}
	plane, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		closePlane(t, plane)
		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, err := net.InterfaceByName(tunName); err != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Error("entry Plane.Close left owned TUN interface behind")
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	if _, err := net.InterfaceByName(tunName); err != nil {
		t.Fatal("native TUN was not created")
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	clientSource := "10.99.240.1"
	if nativeDirect {
		clientSource = "10.99.241.1"
		if output, err := tunRendrIP(ipPath, "route", "add", "10.99.241.2/32", "dev", tunName, "src", clientSource, "table", "240"); err != nil {
			t.Fatalf("owned Direct TUN table: %v %s", err, output)
		}
		if output, err := tunRendrIP(ipPath, "rule", "add", "priority", "20000", "from", clientSource+"/32", "lookup", "240"); err != nil {
			t.Fatalf("owned Direct TUN source rule: %v %s", err, output)
		}
	} else if output, err := tunRendrIP(ipPath, "route", "add", "10.99.241.2/32", "dev", tunName, "src", clientSource); err != nil {
		t.Fatalf("route test destination through owned TUN: %v %s", err, output)
	}
	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientSource)}}
	conn, err := dialer.DialContext(ctx, "tcp4", tunRendrOrigin)
	if err != nil {
		t.Fatalf("kernel TCP through TUN: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	payload := tunRendrPayload()
	if _, err := io.Copy(conn, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatal("TUN echoed payload changed")
	}
	digest := sha256.Sum256(echo)
	_ = conn.Close()
	tunRendrWaitFile(t, ctx, filepath.Join(directory, "terminal-tcp-complete"), nil)
	afterTCP := plane.Status().Rendr
	if !nativeDirect && afterTCP.TotalClient == 0 {
		t.Fatal("TUN stream bypassed the configured Rendr exit")
	}
	remote, _ := net.ResolveUDPAddr("udp4", tunRendrUDPOrigin)
	udp, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(clientSource)}, remote)
	if err != nil {
		t.Fatal(err)
	}
	udpAuthorized := os.Getenv("XTIER_TUN_HELPER_UDP_AUTHORIZED") == "true"
	var datagrams []tunRendrDatagram
	if udpAuthorized {
		defer udp.Close()
		for _, size := range []int{1, 1200, 4096} {
			_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
			payload := tunRendrUDPPayload(size)
			if _, err := udp.Write(payload); err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, 65535)
			n, source, err := udp.ReadFromUDP(buffer)
			if err != nil {
				t.Fatalf("authorized kernel UDP through TUN: %v", err)
			}
			if !bytes.Equal(buffer[:n], payload) || source.String() != tunRendrUDPOrigin {
				t.Fatal("TUN UDP datagram or reply source changed")
			}
			digest := sha256.Sum256(buffer[:n])
			datagrams = append(datagrams, tunRendrDatagram{Bytes: n, SHA256: hex.EncodeToString(digest[:]), ReplySource: source.String()})
		}
	} else {
		_ = udp.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := udp.Write([]byte("TUN UDP requires an independent terminal grant")); err != nil {
			udp.Close()
			t.Fatal(err)
		}
		_, readErr := udp.Read(make([]byte, 128))
		if readErr == nil {
			t.Fatal("TUN UDP bypassed its required terminal grant")
		}
	}
	_ = udp.Close()
	afterUDP := plane.Status().Rendr
	expectedClient := afterTCP.TotalClient
	if udpAuthorized && !nativeDirect {
		expectedClient++
	}
	if afterUDP.TotalClient != expectedClient {
		t.Fatal("TUN UDP Rendr client-session count mismatch")
	}
	tunRendrWriteJSON(t, filepath.Join(directory, "entry-udp-complete"), map[string]bool{"complete": true})
	result := tunRendrHelperResult{Role: "entry", PID: os.Getpid(), NetworkNamespace: tunRendrNamespace(t), TUN: tunName, Bytes: len(echo), SHA256: hex.EncodeToString(digest[:]), RendrAfterTCP: afterTCP, RendrAfterUDP: afterUDP, UDPRejected: !udpAuthorized, Datagrams: datagrams}
	tunRendrWriteJSON(t, filepath.Join(directory, "entry-result.json"), result)
}

func tunRendrPayload() []byte {
	payload := make([]byte, tunRendrPayloadBytes)
	for index := range payload {
		payload[index] = byte(index*29 + 17)
	}
	return payload
}

func tunRendrUDPPayload(size int) []byte {
	payload := make([]byte, size)
	for index := range payload {
		payload[index] = byte(index*31 + 11)
	}
	return payload
}
func tunRendrNamespace(t *testing.T) string {
	t.Helper()
	name, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	return name
}
func tunRendrIP(path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, path, args...).CombinedOutput()
}

func tunRendrRootNetwork(t *testing.T, ipPath string) map[string][]byte {
	t.Helper()
	result := map[string][]byte{}
	for name, args := range map[string][]string{"addresses": {"-j", "addr"}, "routes4": {"-j", "route", "show", "table", "all"}, "routes6": {"-6", "-j", "route", "show", "table", "all"}, "rules": {"-j", "rule"}} {
		output, err := tunRendrIP(ipPath, args...)
		if err != nil {
			t.Fatalf("inspect root network: %v", err)
		}
		result[name] = bytes.TrimSpace(output)
	}
	return result
}

func tunRendrWaitFile(t *testing.T, ctx context.Context, path string, process *tunRendrHelperProcess) {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if process != nil && !process.finished {
			select {
			case process.result = <-process.done:
				process.finished = true
				t.Fatalf("helper exited before %s: %v\n%s", filepath.Base(path), process.result, process.output.String())
			default:
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for helper %s", filepath.Base(path))
		case <-ticker.C:
		}
	}
}

func tunRendrWriteJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	temporary := path + "." + strconv.Itoa(os.Getpid()) + ".tmp"
	if err := os.WriteFile(temporary, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temporary, path); err != nil {
		t.Fatal(err)
	}
}
func tunRendrReadJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(payload, value) != nil {
		t.Fatal("invalid TUN helper result")
	}
}
