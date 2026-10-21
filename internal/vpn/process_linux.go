//go:build linux

package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
	"golang.org/x/sys/unix"
)

type ownedProcess struct {
	cmd   *exec.Cmd
	done  chan struct{}
	once  sync.Once
	start uint64
}

func privateDirectory(root, prefix string) (string, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsAny(root, "\x00\r\n\"'\\") {
		return "", ErrConfiguration
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil || real != root || !privateParents(root) {
		return "", ErrConfiguration
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", ErrConfiguration
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return "", ErrConfiguration
	}
	var token [12]byte
	if _, err = rand.Read(token[:]); err != nil {
		return "", ErrLifecycle
	}
	dir := filepath.Join(root, prefix+hex.EncodeToString(token[:]))
	if os.Mkdir(dir, 0700) != nil {
		return "", ErrLifecycle
	}
	return dir, nil
}
func privateFile(path string, data []byte, executable bool) error {
	if err := statestore.WriteSecretExportExclusive(path, data); err != nil {
		return ErrLifecycle
	}
	if executable && os.Chmod(path, 0700) != nil {
		return ErrLifecycle
	}
	return nil
}
func safeExecutable(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	real, e := filepath.EvalSymlinks(path)
	return ok && st.Uid == 0 && e == nil && privateParents(filepath.Dir(path)) && privateParents(filepath.Dir(real))
}

func privateParents(path string) bool {
	for {
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return false
		}
		parent := filepath.Dir(path)
		if parent == path {
			return true
		}
		path = parent
	}
}
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

func spawnOwned(ctx context.Context, args []string, env []string) (*ownedProcess, error) {
	if len(args) == 0 {
		return nil, ErrConfiguration
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}, env...)
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	// CommandContext must terminate the owned process group, including PPP
	// children, without matching a process name or adopting unrelated daemons.
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return unix.Kill(-cmd.Process.Pid, unix.SIGTERM)
	}
	cmd.WaitDelay = 3 * time.Second
	if cmd.Start() != nil {
		return nil, ErrLifecycle
	}
	_, started, err := processIdentity(cmd.Process.Pid)
	if err != nil {
		_ = cmd.Cancel()
		_ = cmd.Wait()
		return nil, ErrLifecycle
	}
	p := &ownedProcess{cmd: cmd, done: make(chan struct{}), start: started}
	go func() { _ = cmd.Wait(); close(p.done) }()
	return p, nil
}
func (p *ownedProcess) alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}
func (p *ownedProcess) close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.once.Do(func() {
		if p.alive() {
			_ = unix.Kill(-p.cmd.Process.Pid, unix.SIGTERM)
		}
	})
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		// No PID reuse is possible while the original group leader remains alive.
		if _, start, e := processIdentity(p.cmd.Process.Pid); e == nil && start == p.start {
			_ = unix.Kill(-p.cmd.Process.Pid, unix.SIGKILL)
		}
		return errors.Join(ErrLifecycle, ctx.Err())
	}
}
func processIdentity(pid int) (parent int, started uint64, err error) {
	if pid <= 1 {
		return 0, 0, ErrDenied
	}
	raw, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if e != nil {
		return 0, 0, ErrDenied
	}
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return 0, 0, ErrDenied
	}
	fields := strings.Fields(string(raw[end+1:]))
	if len(fields) < 20 {
		return 0, 0, ErrDenied
	}
	parent, e = strconv.Atoi(fields[1])
	if e != nil {
		return 0, 0, ErrDenied
	}
	started, e = strconv.ParseUint(fields[19], 10, 64)
	if e != nil {
		return 0, 0, ErrDenied
	}
	return parent, started, nil
}

// runOwned never returns subprocess output, which may contain configuration or
// authentication details. Commands accept only argument arrays and bounded stdin.
func runOwned(ctx context.Context, name string, args []string, input string) error {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Stdin = strings.NewReader(input)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return ErrLifecycle
	}
	return nil
}

const hostRunsIPsec = true

func Detect(ctx context.Context, protocol string, options Options) Capabilities {
	c := Capabilities{Platform: "linux"}
	if protocol != "l2tp" && protocol != "ikev2" {
		c.Missing = append(c.Missing, "IPsec service protocol")
		return c
	}
	if ctx == nil || ctx.Err() != nil {
		c.Missing = append(c.Missing, "live context")
		return c
	}
	if os.Geteuid() != 0 {
		c.Missing = append(c.Missing, "root service owner")
	}
	raw, e := os.ReadFile("/proc/self/status")
	caps := uint64(0)
	if e == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "CapEff:") {
				caps, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
			}
		}
	}
	for _, v := range []struct {
		bit  uint
		name string
	}{{unix.CAP_NET_ADMIN, "CAP_NET_ADMIN"}, {unix.CAP_NET_RAW, "CAP_NET_RAW"}, {unix.CAP_SYS_ADMIN, "CAP_SYS_ADMIN"}} {
		if caps&(uint64(1)<<v.bit) == 0 {
			c.Missing = append(c.Missing, v.name)
		}
	}
	for _, tool := range []string{"ip", "nft", "unshare", "mount", "sh"} {
		p, e := exec.LookPath(tool)
		if e != nil || !safeExecutable(p) {
			c.Missing = append(c.Missing, tool)
		}
	}
	if !safeExecutable(options.CharonExecutable) {
		c.Missing = append(c.Missing, "owned strongSwan charon executable")
	}
	if _, e := os.Stat("/proc/net/xfrm_stat"); e != nil {
		c.Missing = append(c.Missing, "kernel XFRM")
	}
	if actual, e := filepath.EvalSymlinks("/var/run"); e != nil || actual != "/run" {
		c.Missing = append(c.Missing, "/var/run must resolve to isolated /run")
	}
	if protocol == "l2tp" {
		if root, e := user.LookupId("0"); e != nil {
			c.Missing = append(c.Missing, "root PPP profile inspection")
		} else if _, e = os.Lstat(filepath.Join(root.HomeDir, ".ppprc")); !os.IsNotExist(e) {
			c.Missing = append(c.Missing, "host root PPP overrides must be absent")
		}
		if !safeExecutable(options.HelperExecutable) {
			c.Missing = append(c.Missing, "private xtierctl helper")
		}
		for _, tool := range []string{"xl2tpd", "pppd"} {
			p, e := exec.LookPath(tool)
			if e != nil || !safeExecutable(p) {
				c.Missing = append(c.Missing, tool)
			}
		}
		f, e := os.OpenFile("/dev/ppp", os.O_RDWR, 0)
		if e != nil {
			c.Missing = append(c.Missing, "accessible /dev/ppp")
		} else {
			_ = f.Close()
		}
		// net-init-script is required to gate the PPP interface before IP traffic.
		cmd := exec.CommandContext(ctx, "pppd", "--version")
		out, e := cmd.Output()
		if e != nil || !bytes.Contains(out, []byte("version 2.5.")) {
			c.Missing = append(c.Missing, "pppd 2.5.x net-init-script")
		}
	}
	c.Available = len(c.Missing) == 0
	return c
}
