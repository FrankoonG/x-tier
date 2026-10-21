//go:build linux

package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/strongswan/govici/vici"
	"golang.org/x/sys/unix"
)

// socket-default listens on UDP 500/4500 for both IKE versions. All services in
// one daemon share this exclusively owned charon; connection names, credentials,
// interfaces, PPP processes and session admission remain service-scoped.
var charonOwner struct {
	sync.Mutex
	shared *ownedCharon
}

type ownedCharon struct {
	keyMu                         sync.Mutex
	keys                          map[string]int
	root, executable, dir, socket string
	process                       *ownedProcess
	cancel                        context.CancelFunc
	refs                          int
}

func acquireCharon(ctx context.Context, options Options) (*ownedCharon, error) {
	charonOwner.Lock()
	defer charonOwner.Unlock()
	if c := charonOwner.shared; c != nil {
		if c.root != options.Root || c.executable != options.CharonExecutable || !c.process.alive() {
			return nil, ErrLifecycle
		}
		c.refs++
		return c, nil
	}
	// Refuse to compete with another service, even if its sockets allow reuse.
	ports := []*net.UDPConn{}
	defer func() {
		for _, p := range ports {
			_ = p.Close()
		}
	}()
	for _, port := range []int{500, 4500} {
		p, e := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
		if e != nil {
			return nil, ErrLifecycle
		}
		ports = append(ports, p)
	}
	dir, err := privateDirectory(options.Root, "charon-")
	if err != nil {
		return nil, err
	}
	c := &ownedCharon{root: options.Root, executable: options.CharonExecutable, dir: dir, socket: filepath.Join(dir, "run", "charon.vici"), refs: 1, keys: map[string]int{}}
	if len(c.socket) > 100 {
		return nil, ErrConfiguration
	}
	if os.Mkdir(filepath.Join(dir, "run"), 0700) != nil {
		return nil, ErrLifecycle
	}
	conf := "charon {\n load = random nonce aes des sha1 sha2 md4 md5 hmac kdf gmp pem pkcs1 pkcs8 x509 pubkey openssl kernel-netlink socket-default vici eap-identity eap-mschapv2\n install_routes = no\n plugins {\n  vici {\n   socket = unix:///run/charon.vici\n  }\n  socket-default {\n   use_ipv6 = no\n  }\n  kernel-netlink {\n   install_routes = no\n   install_routes_xfrmi = no\n  }\n }\n}\n"
	if err = privateFile(filepath.Join(dir, "strongswan.conf"), []byte(conf), false); err != nil {
		return nil, err
	}
	// A PID namespace guarantees descendant teardown even when pppd/charon
	// detach into another session. The private /run hides compile-time PID paths.
	script := "#!/bin/sh\nset -eu\numask 077\nexec 9<" + shellQuote(filepath.Join(dir, "strongswan.conf")) + "\nmount --bind " + shellQuote(filepath.Join(dir, "run")) + " /run\nexec " + shellQuote(options.CharonExecutable) + "\n"
	if err = privateFile(filepath.Join(dir, "start.sh"), []byte(script), false); err != nil {
		return nil, err
	}
	owned, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	for _, p := range ports {
		_ = p.Close()
	}
	ports = nil
	c.process, err = spawnOwned(owned, []string{"unshare", "--mount", "--propagation", "private", "--pid", "--fork", "--kill-child=SIGKILL", "--mount-proc", "--", "sh", filepath.Join(dir, "start.sh")}, []string{"STRONGSWAN_CONF=/proc/self/fd/9"})
	if err != nil {
		cancel()
		return nil, err
	}
	deadline := time.NewTimer(8 * time.Second)
	ready := false
	defer func() {
		if !ready {
			cancel()
			cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if c.process.close(cleanup) == nil {
				_ = removeOwnedDirectory(c.dir)
			}
		}
	}()
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		client, e := c.connect(ctx)
		if e == nil {
			_, e = client.Call(ctx, "version", vici.NewMessage())
			_ = client.Close()
			if e == nil {
				ready = true
				charonOwner.shared = c
				return c, nil
			}
		}
		select {
		case <-ctx.Done():
			cancel()
			return nil, ctx.Err()
		case <-deadline.C:
			cancel()
			return nil, ErrLifecycle
		case <-c.process.done:
			cancel()
			return nil, ErrLifecycle
		case <-tick.C:
		}
	}
}

func (c *ownedCharon) loadKey(ctx context.Context, client *vici.Session, key []byte) (string, error) {
	c.keyMu.Lock()
	defer c.keyMu.Unlock()
	m, err := viciMessage(map[string]any{"type": "any", "data": string(key)})
	if err != nil {
		return "", err
	}
	limit, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	response, err := client.Call(limit, "load-key", m)
	if err != nil {
		return "", ErrLifecycle
	}
	id := messageString(response, "id")
	if id == "" {
		return "", ErrLifecycle
	}
	c.keys[id]++
	return id, nil
}
func (c *ownedCharon) releaseKey(ctx context.Context, client *vici.Session, id string) error {
	if id == "" {
		return nil
	}
	c.keyMu.Lock()
	defer c.keyMu.Unlock()
	if c.keys[id] > 1 {
		c.keys[id]--
		return nil
	}
	if err := viciCall(ctx, client, "unload-key", map[string]any{"id": id}); err != nil {
		return err
	}
	delete(c.keys, id)
	return nil
}

func (c *ownedCharon) connect(ctx context.Context) (*vici.Session, error) {
	return vici.NewSession(vici.WithSocketPath(c.socket), vici.WithDialContext(func(_ context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: time.Second}
		conn, err := d.DialContext(ctx, network, address)
		if err != nil {
			return nil, ErrLifecycle
		}
		u, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			return nil, ErrDenied
		}
		cred, e := unixCredential(u)
		if e != nil || cred.Uid != 0 || !descendsFrom(int(cred.Pid), c.process, false) {
			_ = conn.Close()
			return nil, ErrDenied
		}
		return conn, nil
	}))
}
func (c *ownedCharon) release(ctx context.Context) error {
	charonOwner.Lock()
	defer charonOwner.Unlock()
	if c != charonOwner.shared {
		return nil
	}
	c.refs--
	if c.refs > 0 {
		return nil
	}
	c.cancel()
	err := c.process.close(ctx)
	if err == nil {
		charonOwner.shared = nil
		err = removeOwnedDirectory(c.dir)
	}
	return err
}

func unixCredential(conn *net.UnixConn) (*unix.Ucred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, ErrDenied
	}
	var cred *unix.Ucred
	var e error
	err = raw.Control(func(fd uintptr) { cred, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || e != nil || cred == nil {
		return nil, ErrDenied
	}
	return cred, nil
}
func descendsFrom(pid int, owner *ownedProcess, requirePPP bool) bool {
	if owner == nil || !owner.alive() {
		return false
	}
	foundPPP := !requirePPP
	for depth := 0; depth < 32 && pid > 1; depth++ {
		parent, start, e := processIdentity(pid)
		if e != nil {
			return false
		}
		if pid == owner.cmd.Process.Pid {
			return start == owner.start && foundPPP
		}
		if requirePPP {
			if path, e := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); e == nil && filepath.Base(path) == "pppd" && safeExecutable(path) {
				foundPPP = true
			}
		}
		pid = parent
	}
	return false
}

func viciMessage(values map[string]any) (*vici.Message, error) {
	m := vici.NewMessage()
	for k, v := range values {
		if nested, ok := v.(map[string]any); ok {
			n, e := viciMessage(nested)
			if e != nil {
				return nil, e
			}
			v = n
		}
		if m.Set(k, v) != nil {
			return nil, ErrConfiguration
		}
	}
	return m, nil
}
func viciCall(ctx context.Context, c *vici.Session, command string, values map[string]any) error {
	m, err := viciMessage(values)
	if err != nil {
		return err
	}
	limit, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err = c.Call(limit, command, m)
	if err != nil {
		return ErrLifecycle
	}
	return nil
}

func removeOwnedDirectory(dir string) error {
	// Only a random generation path made by privateDirectory reaches this
	// helper; never glob, discover, or adopt previous runtime directories.
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrLifecycle
	}
	if e = os.RemoveAll(dir); e != nil {
		return errors.Join(ErrLifecycle, e)
	}
	return nil
}
