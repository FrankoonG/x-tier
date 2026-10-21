//go:build linux

package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type hookRequest struct {
	Event string   `json:"event"`
	Args  []string `json:"args"`
	Peer  string   `json:"peer,omitempty"`
}

func (s *linuxService) startPPP(ctx context.Context) error {
	for _, name := range []string{"ppp", "run"} {
		if os.Mkdir(filepath.Join(s.dir, name), 0700) != nil {
			return ErrLifecycle
		}
	}
	socket := filepath.Join(s.dir, "run", "hook.sock")
	if len(socket) > 100 {
		return ErrConfiguration
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return ErrLifecycle
	}
	s.hooks = listener
	if os.Chmod(socket, 0600) != nil {
		return ErrLifecycle
	}
	for _, event := range []string{"net-init", "ip-up", "ip-down"} {
		script := pppHookScript(s.options.HelperExecutable, event)
		if err = privateFile(filepath.Join(s.dir, "ppp", event), []byte(script), true); err != nil {
			return err
		}
	}
	var secrets strings.Builder
	for _, u := range s.sortedUsers() {
		fmt.Fprintf(&secrets, "%s xtier %s %s\n", pppQuote(u.user.Username), pppQuote(u.user.Credentials["l2tp"].Secret), u.address.Addr().String())
	}
	if err = privateFile(filepath.Join(s.dir, "ppp", "chap-secrets"), []byte(secrets.String()), false); err != nil {
		return err
	}
	for _, file := range []string{"options", "pap-secrets"} {
		if err = privateFile(filepath.Join(s.dir, "ppp", file), []byte("# X-Tier owned; no inherited configuration\n"), false); err != nil {
			return err
		}
	}
	pool, _ := parsePool(s.config.Pool)
	opts := fmt.Sprintf("name xtier\nauth\nrequire-mschap-v2\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrefuse-eap\nnoipv6\nnoccp\nnodefaultroute\nnoproxyarp\nnoipdefault\nmtu %d\nmru %d\nlcp-echo-failure 4\nlcp-echo-interval 15\nnet-init-script /etc/ppp/net-init\nip-up-script /etc/ppp/ip-up\nip-down-script /etc/ppp/ip-down\nipparam %s\n", s.mtu(), s.mtu(), s.table)
	for _, d := range s.config.DNS {
		opts += "ms-dns " + d + "\n"
	}
	if err = privateFile(filepath.Join(s.dir, "ppp", "options.xtier"), []byte(opts), false); err != nil {
		return err
	}
	xl := fmt.Sprintf("[global]\nport = 1701\nlisten-addr = %s\n[lns default]\nip range = %s\nlocal ip = %s\nrequire chap = yes\nrefuse pap = yes\nrequire authentication = yes\nname = xtier\npppoptfile = /etc/ppp/options.xtier\nlength bit = yes\n", s.config.Listen, pool, s.config.Pool[:strings.IndexByte(s.config.Pool, '/')])
	if err = privateFile(filepath.Join(s.dir, "xl2tpd.conf"), []byte(xl), false); err != nil {
		return err
	}
	if err = viciCall(ctx, s.client, "load-shared", map[string]any{"id": s.table, "type": "IKE", "data": s.config.PSK, "owners": []string{s.config.LocalID}}); err != nil {
		return err
	}
	s.l2tpShared = true
	connection := map[string]any{"version": "1", "local_addrs": []string{s.config.Listen}, "local": map[string]any{"auth": "psk", "id": s.config.LocalID}, "remote": map[string]any{"auth": "psk", "id": "%any"}, "children": map[string]any{"l2tp": map[string]any{"mode": "transport", "local_ts": []string{s.config.Listen + "[udp/1701]"}, "remote_ts": []string{"dynamic[udp]"}, "reqid": strconv.FormatUint(uint64(s.reqid), 10), "dpd_action": "clear", "start_action": "none"}}}
	if err = viciCall(ctx, s.client, "load-conn", map[string]any{s.table: connection}); err != nil {
		return err
	}
	s.l2tpLoaded = true
	script := "#!/bin/sh\nset -eu\numask 077\nexec 9<" + shellQuote(filepath.Join(s.dir, "xl2tpd.conf")) + "\nmount --bind " + shellQuote(filepath.Join(s.dir, "ppp")) + " /etc/ppp\nmount --bind " + shellQuote(filepath.Join(s.dir, "run")) + " /run\nexec xl2tpd -D -c /proc/self/fd/9 -p /run/xl2tpd.pid -C /run/xl2tp-control\n"
	if err = privateFile(filepath.Join(s.dir, "start.sh"), []byte(script), false); err != nil {
		return err
	}
	s.ppp, err = spawnOwned(s.ctx, []string{"unshare", "--mount", "--propagation", "private", "--pid", "--fork", "--kill-child=SIGKILL", "--mount-proc", "--", "sh", filepath.Join(s.dir, "start.sh")}, nil)
	if err != nil {
		return err
	}
	s.jobs.Add(1)
	go s.serveHooks()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if info, e := os.Lstat(filepath.Join(s.dir, "run", "xl2tp-control")); e == nil && info.Mode()&os.ModeNamedPipe != 0 && s.ppp.alive() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return ErrLifecycle
		case <-s.ppp.done:
			return ErrLifecycle
		case <-tick.C:
		}
	}
}

func pppHookScript(helper, event string) string {
	call := shellQuote(helper) + " vpn-hook /run/hook.sock " + shellQuote(event) + " \"$@\""
	if event == "ip-down" {
		return "#!/bin/sh\nexec " + call + "\n"
	}
	// pppd waits for net-init but ignores its exit status. Kill only the PPP
	// parent named by pppd's own protected script environment before returning
	// from a failed hook, so IPCP can never open a device without our drop rule.
	return "#!/bin/sh\nif " + call + "; then\n exit 0\nfi\nkill -KILL \"${PPPD_PID:-$PPID}\"\nexit 1\n"
}
func pppQuote(s string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(s) + "\""
}
func parsePool(raw string) (string, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", err
	}
	a := p.Addr().Next()
	end := p.Masked().Addr().As4()
	host := uint32(1) << (32 - p.Bits())
	n := uint32(end[0])<<24 | uint32(end[1])<<16 | uint32(end[2])<<8 | uint32(end[3])
	n += host - 2
	last := fmt.Sprintf("%d.%d.%d.%d", byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	return a.String() + "-" + last, nil
}

func (s *linuxService) serveHooks() {
	defer s.jobs.Done()
	for {
		conn, err := s.hooks.AcceptUnix()
		if err != nil {
			return
		}
		s.jobs.Add(1)
		go func() {
			defer s.jobs.Done()
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			cred, e := unixCredential(conn)
			if e != nil || cred.Uid != 0 || !descendsFrom(int(cred.Pid), s.ppp, true) {
				_, _ = conn.Write([]byte("denied\n"))
				return
			}
			var req hookRequest
			decoder := json.NewDecoder(io.LimitReader(conn, 8192))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&req) != nil {
				_, _ = conn.Write([]byte("denied\n"))
				return
			}
			pid, start, ok := s.pppAncestor(int(cred.Pid))
			if !ok {
				_, _ = conn.Write([]byte("denied\n"))
				return
			}
			s.ops.Lock()
			e = s.handleHook(req, pid, start)
			s.ops.Unlock()
			if e != nil {
				_, _ = conn.Write([]byte("denied\n"))
				return
			}
			_, _ = conn.Write([]byte("ok\n"))
		}()
	}
}
func (s *linuxService) pppAncestor(pid int) (int, uint64, bool) {
	if !descendsFrom(pid, s.ppp, true) {
		return 0, 0, false
	}
	for i := 0; i < 32 && pid > 1; i++ {
		parent, start, e := processIdentity(pid)
		if e != nil {
			return 0, 0, false
		}
		path, e := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if e == nil && filepath.Base(path) == "pppd" && safeExecutable(path) {
			return pid, start, true
		}
		pid = parent
	}
	return 0, 0, false
}
func (s *linuxService) handleHook(req hookRequest, pid int, start uint64) error {
	if s.ctx.Err() != nil || len(req.Args) > 6 || len(req.Args) < 4 || req.Args[len(req.Args)-1] != s.table {
		return ErrDenied
	}
	iface, e := net.InterfaceByName(req.Args[0])
	if e != nil {
		return ErrDenied
	}
	if req.Event == "net-init" {
		if len(req.Args) != 4 || iface.Flags&net.FlagUp != 0 {
			return ErrDenied
		}
		raw, e := os.ReadFile(filepath.Join("/sys/class/net", iface.Name, "type"))
		if e != nil || strings.TrimSpace(string(raw)) != "512" {
			return ErrDenied
		}
		if s.pppLinks[pid] != nil {
			return ErrDenied
		}
		for _, link := range s.pppLinks {
			if link.iface.Index == iface.Index {
				return ErrDenied
			}
		}
		if e = s.gateInterface(s.ctx, iface.Name, true); e != nil {
			return e
		}
		s.pppLinks[pid] = &pppLink{pid: pid, start: start, iface: *iface}
		return nil
	}
	link := s.pppLinks[pid]
	if link == nil || link.start != start || link.iface.Index != iface.Index || link.iface.Name != iface.Name {
		return ErrDenied
	}
	if req.Event == "ip-down" {
		s.detach(link.session)
		link.session = ""
		return nil // Keep the drop until pppd and its device actually exit.
	}
	if req.Event != "ip-up" || len(req.Args) != 6 || req.Peer == "" || req.Args[3] != strings.Split(s.config.Pool, "/")[0] {
		return ErrDenied
	}
	for _, u := range s.users {
		if u.user.Username == req.Peer && req.Args[4] == u.address.Addr().String() && s.userAllowed(u) {
			id := s.table + ":ppp:" + strconv.Itoa(pid) + ":" + strconv.FormatUint(start, 10)
			if e = s.attach(s.ctx, id, u, *iface); e != nil {
				return e
			}
			link.session = id
			return nil
		}
	}
	return ErrDenied
}
func (s *linuxService) pollPPP() error {
	for pid, link := range s.pppLinks {
		_, start, e := processIdentity(pid)
		iface, ie := net.InterfaceByIndex(link.iface.Index)
		if e == nil && start == link.start && ie == nil && iface.Name == link.iface.Name {
			continue
		}
		s.detach(link.session)
		// A disappearing interface can be safely ungated; a surviving or reused
		// name remains dropped until service teardown rather than being adopted.
		if _, e := net.InterfaceByName(link.iface.Name); e != nil {
			_ = s.gateInterface(s.ctx, link.iface.Name, false)
		}
		delete(s.pppLinks, pid)
	}
	return nil
}
func sendHookPlatform(ctx context.Context, socket, event string, args []string) error {
	if ctx == nil || !filepath.IsAbs(socket) || len(socket) > 100 || len(args) > 6 {
		return ErrDenied
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return ErrDenied
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return ErrDenied
	}
	cred, e := unixCredential(u)
	if e != nil || cred.Uid != 0 {
		return ErrDenied
	}
	req := hookRequest{Event: event, Args: args, Peer: os.Getenv("PEERNAME")}
	if json.NewEncoder(conn).Encode(req) != nil {
		return ErrDenied
	}
	response := make([]byte, 16)
	n, e := conn.Read(response)
	if e != nil || string(response[:n]) != "ok\n" {
		return ErrDenied
	}
	return nil
}
