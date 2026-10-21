//go:build linux

package vpn

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/strongswan/govici/vici"
	"github.com/vishvananda/netlink"
)

type linuxUser struct {
	user         configstore.User
	address      netip.Prefix
	name, iface  string
	ifid         uint32
	index        int
	loaded       bool
	sharedLoaded bool
	poolLoaded   bool
	revoked      bool
}
type liveSession struct {
	view   Session
	device PacketDevice
	bridge io.Closer
	cancel context.CancelFunc
}
type pppLink struct {
	pid     int
	start   uint64
	iface   net.Interface
	session string
}

type linuxService struct {
	ctx            context.Context
	cancel         context.CancelFunc
	config         configstore.VPNService
	options        Options
	dir, table     string
	keyID          string
	charon         *ownedCharon
	client         *vici.Session
	ppp            *ownedProcess
	hooks          *net.UnixListener
	users          map[string]*linuxUser
	pppLinks       map[int]*pppLink
	mu             sync.Mutex
	ops            sync.Mutex
	sessions       map[string]*liveSession
	state, failure string
	jobs           sync.WaitGroup
	closeOnce      sync.Once
	closed         chan struct{}
	closeErr       error
	nftOwned       bool
	reqid          uint32
	l2tpLoaded     bool
	l2tpShared     bool
}

func startPlatform(ctx context.Context, cfg configstore.Config, id string, options Options) (result Service, retErr error) {
	if ctx == nil || ctx.Err() != nil || options.Attach == nil || options.Users == nil || configstore.ValidateVPN(cfg) != nil {
		return nil, ErrConfiguration
	}
	conf, ok := cfg.VPN[id]
	if !ok || !conf.Enabled || conf.Protocol != "l2tp" && conf.Protocol != "ikev2" {
		return nil, ErrConfiguration
	}
	conf.DNS = slices.Clone(conf.DNS)
	conf.Users = slices.Clone(conf.Users)
	for i := range conf.Users {
		conf.Users[i].Addresses = slices.Clone(conf.Users[i].Addresses)
	}
	if !Detect(ctx, conf.Protocol, options).Available {
		return nil, ErrUnsupported
	}
	dir, err := privateDirectory(options.Root, "vpn-")
	if err != nil {
		return nil, err
	}
	owned, cancel := context.WithCancel(ctx)
	s := &linuxService{ctx: owned, cancel: cancel, config: conf, options: options, dir: dir, table: "xtier_" + filepath.Base(dir)[4:], users: map[string]*linuxUser{}, sessions: map[string]*liveSession{}, pppLinks: map[int]*pppLink{}, state: "starting", closed: make(chan struct{})}
	defer func() {
		if retErr != nil {
			cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			_ = s.Close(cleanup)
		}
	}()
	s.charon, err = acquireCharon(ctx, options)
	if err != nil {
		return nil, err
	}
	s.client, err = s.charon.connect(ctx)
	if err != nil {
		return nil, err
	}
	s.reqid, err = allocateXFRMID()
	if err != nil {
		return nil, err
	}
	for i, b := range conf.Users {
		u := cfg.Users[b.UserID]
		u.InboundIDs = slices.Clone(u.InboundIDs)
		credentials := make(map[string]configstore.UserCredential, len(u.Credentials))
		for k, v := range u.Credentials {
			credentials[k] = v
		}
		u.Credentials = credentials
		if !configstore.UserEligible(u, conf.Protocol, time.Now()) {
			continue
		}
		p, _ := netip.ParsePrefix(b.Addresses[0])
		name := fmt.Sprintf("%s_%d", s.table, i)
		s.users[name] = &linuxUser{user: u, address: p, name: name, iface: fmt.Sprintf("xtv%s%x", filepath.Base(dir)[4:10], i)}
	}
	if len(s.users) == 0 {
		return nil, ErrDenied
	}
	if err = s.installFirewall(ctx); err != nil {
		return nil, err
	}
	if conf.Protocol == "ikev2" {
		err = s.startIKE(ctx)
	} else {
		err = s.startPPP(ctx)
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.state = "ready"
	s.mu.Unlock()
	s.jobs.Add(1)
	go s.monitor()
	go func() {
		<-owned.Done()
		cleanup, stop := context.WithTimeout(context.Background(), 12*time.Second)
		defer stop()
		_ = s.Close(cleanup)
	}()
	return s, nil
}

var xfrmReservations = struct {
	sync.Mutex
	ids map[uint32]bool
}{ids: map[uint32]bool{}}

func allocateXFRMID() (uint32, error) {
	xfrmReservations.Lock()
	defer xfrmReservations.Unlock()
	states, e := netlink.XfrmStateList(netlink.FAMILY_ALL)
	if e != nil {
		return 0, ErrUnsupported
	}
	policies, e := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	if e != nil {
		return 0, ErrUnsupported
	}
	links, e := netlink.LinkList()
	if e != nil {
		return 0, ErrUnsupported
	}
	used := map[uint32]bool{}
	for _, st := range states {
		used[uint32(st.Reqid)] = true
	}
	for _, p := range policies {
		for _, t := range p.Tmpls {
			used[uint32(t.Reqid)] = true
		}
	}
	for _, l := range links {
		if x, ok := l.(*netlink.Xfrmi); ok {
			used[x.Ifid] = true
		}
	}
	for n := 0; n < 32; n++ {
		var raw [4]byte
		if _, e = rand.Read(raw[:]); e != nil {
			return 0, ErrLifecycle
		}
		v := binary.BigEndian.Uint32(raw[:]) & 0x7fffffff
		if v > 1024 && !used[v] && !xfrmReservations.ids[v] {
			xfrmReservations.ids[v] = true
			return v, nil
		}
	}
	return 0, ErrLifecycle
}

func (s *linuxService) installFirewall(ctx context.Context) error {
	rules := fmt.Sprintf("add table inet %s\nadd set inet %s ingress { type ifname; }\nadd chain inet %s capture { type filter hook prerouting priority -310; policy accept; }\nadd rule inet %s capture iifname @ingress drop\n", s.table, s.table, s.table, s.table)
	if s.config.Protocol == "l2tp" {
		rules += fmt.Sprintf("add chain inet %s ipsec_only { type filter hook input priority -310; policy accept; }\nadd rule inet %s ipsec_only ip daddr %s udp dport 1701 ipsec in reqid %d accept\nadd rule inet %s ipsec_only ip daddr %s udp dport 1701 drop\n", s.table, s.table, s.config.Listen, s.reqid, s.table, s.config.Listen)
	}
	if err := runOwned(ctx, "nft", []string{"-f", "-"}, rules); err != nil {
		return err
	}
	s.nftOwned = true
	return nil
}
func (s *linuxService) gateInterface(ctx context.Context, name string, add bool) error {
	if name == "" || len(name) > 15 {
		return ErrDenied
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return ErrDenied
		}
	}
	verb := "add"
	if !add {
		verb = "delete"
	}
	return runOwned(ctx, "nft", []string{"-f", "-"}, fmt.Sprintf("%s element inet %s ingress { \"%s\" }\n", verb, s.table, name))
}

func (s *linuxService) startIKE(ctx context.Context) error {
	var certificate []byte
	if s.config.Auth == "eap-mschapv2" {
		if s.options.Certificate == nil {
			return ErrConfiguration
		}
		cert, key, err := s.options.Certificate(ctx, s.config.CertificateID)
		if err != nil {
			return ErrConfiguration
		}
		defer clear(cert)
		defer clear(key)
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil || len(pair.Certificate) == 0 {
			return ErrConfiguration
		}
		certificate = pair.Certificate[0]
		if err = viciCall(ctx, s.client, "load-cert", map[string]any{"type": "X509", "flag": "NONE", "data": string(certificate)}); err != nil {
			return err
		}
		if s.keyID, err = s.charon.loadKey(ctx, s.client, key); err != nil {
			return err
		}
	}
	for _, u := range s.sortedUsers() {
		ifid, err := allocateXFRMID()
		if err != nil {
			return err
		}
		u.ifid = ifid
		if err = runOwned(ctx, "ip", []string{"link", "add", u.iface, "type", "xfrm", "if_id", strconv.FormatUint(uint64(ifid), 10)}, ""); err != nil {
			return err
		}
		iface, e := net.InterfaceByName(u.iface)
		if e != nil {
			return ErrLifecycle
		}
		u.index = iface.Index
		if err = s.gateInterface(ctx, u.iface, true); err != nil {
			return err
		}
		if err = runOwned(ctx, "ip", []string{"link", "set", "dev", u.iface, "mtu", strconv.Itoa(s.mtu()), "up"}, ""); err != nil {
			return err
		}
		pool := map[string]any{"addrs": u.address.String()}
		if len(s.config.DNS) > 0 {
			pool["dns"] = s.config.DNS
		}
		if err = viciCall(ctx, s.client, "load-pool", map[string]any{u.name: pool}); err != nil {
			return err
		}
		u.poolLoaded = true
		typ := "EAP"
		auth := "eap-mschapv2"
		local := map[string]any{"auth": "pubkey", "id": s.config.LocalID, "certs": []string{string(certificate)}}
		if s.config.Auth == "psk" {
			typ = "IKE"
			auth = "psk"
			local = map[string]any{"auth": "psk", "id": s.config.LocalID}
		}
		if err = viciCall(ctx, s.client, "load-shared", map[string]any{"id": u.name, "type": typ, "data": u.user.Credentials["ikev2"].Secret, "owners": []string{u.user.Username}}); err != nil {
			return err
		}
		u.sharedLoaded = true
		remote := map[string]any{"auth": auth, "id": u.user.Username}
		if auth != "psk" {
			remote["eap_id"] = u.user.Username
		}
		connection := map[string]any{"version": "2", "local_addrs": []string{s.config.Listen}, "pools": []string{u.name}, "unique": "replace", "local": local, "remote": remote, "children": map[string]any{"data": map[string]any{"local_ts": []string{"0.0.0.0/0"}, "remote_ts": []string{u.address.String()}, "if_id_in": strconv.FormatUint(uint64(ifid), 10), "if_id_out": strconv.FormatUint(uint64(ifid), 10), "reqid": strconv.FormatUint(uint64(ifid), 10), "dpd_action": "clear", "start_action": "none"}}}
		if err = viciCall(ctx, s.client, "load-conn", map[string]any{u.name: connection}); err != nil {
			return err
		}
		u.loaded = true
	}
	return nil
}
func (s *linuxService) mtu() int {
	if s.config.MTU != 0 {
		return int(s.config.MTU)
	}
	if s.config.Protocol == "l2tp" {
		return 1280
	}
	return 1400
}
func (s *linuxService) sortedUsers() []*linuxUser {
	ids := make([]string, 0, len(s.users))
	for id := range s.users {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]*linuxUser, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.users[id])
	}
	return out
}

func (s *linuxService) attach(ctx context.Context, id string, u *linuxUser, iface net.Interface) error {
	if s.ctx.Err() != nil || !s.userAllowed(u) {
		return ErrDenied
	}
	s.mu.Lock()
	_, exists := s.sessions[id]
	s.mu.Unlock()
	if exists {
		return nil
	}
	device, err := openPacketDevice(iface, u.address.Addr(), s.mtu())
	if err != nil {
		return err
	}
	bound, cancel := context.WithCancel(s.ctx)
	view := Session{ID: id, ServiceID: s.config.ID, UserID: u.user.ID, Protocol: s.config.Protocol, Interface: iface.Name, InterfaceIndex: iface.Index, Address: u.address, StartedAt: time.Now().UTC()}
	bridge, err := s.options.Attach(bound, view, device)
	if err != nil || bridge == nil {
		cancel()
		_ = device.Close()
		return ErrLifecycle
	}
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		cancel()
		_ = device.Close()
		_ = bridge.Close()
		return ErrClosed
	}
	s.sessions[id] = &liveSession{view: view, device: device, bridge: bridge, cancel: cancel}
	s.mu.Unlock()
	return nil
}
func (s *linuxService) detach(id string) {
	s.mu.Lock()
	live := s.sessions[id]
	delete(s.sessions, id)
	s.mu.Unlock()
	if live != nil {
		live.cancel()
		_ = live.device.Close()
		_ = live.bridge.Close()
	}
}
func (s *linuxService) userAllowed(u *linuxUser) bool {
	if u.revoked || !configstore.UserEligible(u.user, s.config.Protocol, time.Now()) {
		return false
	}
	views := s.options.Users.Snapshot(u.user.ID)
	if len(views) != 1 || !views[0].Healthy {
		return false
	}
	return u.user.TrafficLimitBytes == 0 || views[0].ChargedBytes < u.user.TrafficLimitBytes
}
func (s *linuxService) monitor() {
	defer s.jobs.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		s.ops.Lock()
		err := s.poll()
		s.ops.Unlock()
		if err != nil {
			s.mu.Lock()
			s.failure = "authenticated_session_monitor_failed"
			s.state = "failed"
			s.mu.Unlock()
			s.cancel()
			return
		}
	}
}
func (s *linuxService) poll() error {
	if !s.charon.process.alive() || s.ppp != nil && !s.ppp.alive() {
		return ErrLifecycle
	}
	for _, u := range s.users {
		if !s.userAllowed(u) {
			if s.config.Protocol == "l2tp" {
				return ErrDenied
			} // Stop PPP before stale secrets can authenticate another call.
			if !u.revoked {
				if err := s.revokeIKE(s.ctx, u); err != nil {
					return err
				}
			}
		}
	}
	if s.config.Protocol != "ikev2" {
		return s.pollPPP()
	}
	ctx, cancel := context.WithTimeout(s.ctx, 4*time.Second)
	defer cancel()
	seen := map[string]bool{}
	byUser := map[string][]ikeObservation{}
	for message, err := range s.client.CallStreaming(ctx, "list-sas", "list-sa", vici.NewMessage()) {
		if err != nil {
			return ErrLifecycle
		}
		for _, name := range message.Keys() {
			u := s.users[name]
			if u == nil || u.revoked {
				continue
			}
			sa, ok := message.Get(name).(*vici.Message)
			if !ok {
				return ErrDenied
			}
			ob, ok := s.verifyIKE(u, sa)
			if ok {
				byUser[name] = append(byUser[name], ob)
			}
		}
	}
	for name, observations := range byUser {
		if len(observations) != 1 {
			continue
		}
		u := s.users[name]
		ob := observations[0]
		id := name + ":" + ob.ikeID
		iface, err := net.InterfaceByIndex(u.index)
		if err != nil || iface.Name != u.iface {
			return ErrDenied
		}
		if err = s.attach(ctx, id, u, *iface); err != nil {
			return err
		}
		seen[id] = true
	}
	s.mu.Lock()
	ids := make([]string, 0, len(s.sessions))
	for id := range s.sessions {
		if !seen[id] {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.detach(id)
	}
	return nil
}

type ikeObservation struct{ ikeID string }

func (s *linuxService) verifyIKE(u *linuxUser, sa *vici.Message) (ikeObservation, bool) {
	id, _ := sa.Get("uniqueid").(string)
	n, e := strconv.ParseUint(id, 10, 64)
	if e != nil || n == 0 || sa.Get("version") != "2" || sa.Get("state") != "ESTABLISHED" || sa.Get("local-host") != s.config.Listen || sa.Get("local-id") != s.config.LocalID || sa.Get("remote-id") != u.user.Username {
		return ikeObservation{}, false
	}
	if s.config.Auth == "eap-mschapv2" && sa.Get("remote-eap-id") != u.user.Username {
		return ikeObservation{}, false
	}
	vips, ok := sa.Get("remote-vips").([]string)
	if !ok || len(vips) != 1 || vips[0] != u.address.Addr().String() {
		return ikeObservation{}, false
	}
	children, ok := sa.Get("child-sas").(*vici.Message)
	if !ok {
		return ikeObservation{}, false
	}
	for _, key := range children.Keys() {
		child, ok := children.Get(key).(*vici.Message)
		if !ok {
			continue
		}
		if child.Get("state") != "INSTALLED" || child.Get("mode") != "TUNNEL" || child.Get("protocol") != "ESP" {
			continue
		}
		reqid, _ := strconv.ParseUint(messageString(child, "reqid"), 10, 32)
		in, e1 := strconv.ParseUint(messageString(child, "if-id-in"), 16, 32)
		out, e2 := strconv.ParseUint(messageString(child, "if-id-out"), 16, 32)
		selectors, ok := child.Get("remote-ts").([]string)
		if !ok || len(selectors) != 1 || !exactSelector(selectors[0], u.address) || reqid != uint64(u.ifid) || e1 != nil || e2 != nil || in != uint64(u.ifid) || out != uint64(u.ifid) {
			continue
		}
		return ikeObservation{ikeID: id}, true
	}
	return ikeObservation{}, false
}
func messageString(m *vici.Message, key string) string { s, _ := m.Get(key).(string); return s }

func exactSelector(raw string, want netip.Prefix) bool {
	if p, err := netip.ParsePrefix(raw); err == nil {
		return p == want
	}
	a, err := netip.ParseAddr(raw)
	return err == nil && want.Bits() == a.BitLen() && a == want.Addr()
}

func (s *linuxService) RevokeUser(ctx context.Context, userID string) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrConfiguration
	}
	if s.config.Protocol == "l2tp" {
		for _, u := range s.users {
			if u.user.ID == userID {
				return s.Close(ctx)
			}
		}
		return nil
	}
	s.ops.Lock()
	defer s.ops.Unlock()
	if s.ctx.Err() != nil {
		return ErrClosed
	}
	for _, u := range s.users {
		if u.user.ID == userID {
			if err := s.revokeIKE(ctx, u); err != nil {
				s.cancel()
				return err
			}
		}
	}
	return nil
}
func (s *linuxService) revokeIKE(ctx context.Context, u *linuxUser) error {
	u.revoked = true
	if u.loaded {
		if err := viciCall(ctx, s.client, "unload-conn", map[string]any{"name": u.name}); err != nil {
			return err
		}
		u.loaded = false
	}
	if u.sharedLoaded {
		if err := viciCall(ctx, s.client, "unload-shared", map[string]any{"id": u.name}); err != nil {
			return err
		}
		u.sharedLoaded = false
	}
	if err := s.terminateIKE(ctx, u.name); err != nil {
		return err
	}
	s.mu.Lock()
	ids := []string{}
	for id, session := range s.sessions {
		if session.view.UserID == u.user.ID {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.detach(id)
	}
	return nil
}
func (s *linuxService) terminateIKE(ctx context.Context, name string) error {
	query, _ := viciMessage(map[string]any{"ike": name})
	limit, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ids := []string{}
	for message, err := range s.client.CallStreaming(limit, "list-sas", "list-sa", query) {
		if err != nil {
			return ErrLifecycle
		}
		sa, ok := message.Get(name).(*vici.Message)
		if !ok {
			continue
		}
		id := messageString(sa, "uniqueid")
		if n, e := strconv.ParseUint(id, 10, 64); e != nil || n == 0 {
			return ErrDenied
		}
		ids = append(ids, id)
	}
	for _, id := range ids {
		if err := viciCall(ctx, s.client, "terminate", map[string]any{"ike-id": id, "force": "yes"}); err != nil {
			return err
		}
	}
	return nil
}

func (s *linuxService) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Status{ID: s.config.ID, Protocol: s.config.Protocol, State: s.state, Failure: s.failure, Sessions: []Session{}}
	for _, session := range s.sessions {
		out.Sessions = append(out.Sessions, session.view)
	}
	slices.SortFunc(out.Sessions, func(a, b Session) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out
}
func (s *linuxService) Close(ctx context.Context) error {
	if ctx == nil {
		return ErrConfiguration
	}
	s.closeOnce.Do(func() { go s.cleanup() })
	select {
	case <-s.closed:
		return s.closeErr
	case <-ctx.Done():
		return errors.Join(ErrLifecycle, ctx.Err())
	}
}
func (s *linuxService) cleanup() {
	defer close(s.closed)
	s.cancel()
	if s.hooks != nil {
		_ = s.hooks.Close()
	}
	s.jobs.Wait()
	s.ops.Lock()
	defer s.ops.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var errs []error
	if s.ppp != nil {
		errs = append(errs, s.ppp.close(ctx))
	}
	s.mu.Lock()
	ids := make([]string, 0, len(s.sessions))
	for id := range s.sessions {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.detach(id)
	}
	if s.client != nil {
		for _, u := range s.users {
			if u.loaded {
				errs = append(errs, viciCall(ctx, s.client, "unload-conn", map[string]any{"name": u.name}))
			}
			if s.config.Protocol == "ikev2" {
				errs = append(errs, s.terminateIKE(ctx, u.name))
			}
			if u.sharedLoaded {
				errs = append(errs, viciCall(ctx, s.client, "unload-shared", map[string]any{"id": u.name}))
			}
			if u.poolLoaded {
				errs = append(errs, viciCall(ctx, s.client, "unload-pool", map[string]any{"name": u.name}))
			}
		}
		if s.l2tpLoaded {
			errs = append(errs, viciCall(ctx, s.client, "unload-conn", map[string]any{"name": s.table}), s.terminateIKE(ctx, s.table))
		}
		if s.l2tpShared {
			errs = append(errs, viciCall(ctx, s.client, "unload-shared", map[string]any{"id": s.table}))
		}
		if s.charon != nil {
			errs = append(errs, s.charon.releaseKey(ctx, s.client, s.keyID))
		}
		_ = s.client.Close()
	}
	for _, u := range s.users {
		if u.index > 0 {
			iface, e := net.InterfaceByIndex(u.index)
			if e == nil && iface.Name == u.iface {
				errs = append(errs, runOwned(ctx, "ip", []string{"link", "delete", "dev", u.iface}, ""))
			}
		}
	}
	if s.charon != nil {
		errs = append(errs, s.charon.release(ctx))
	}
	// Keep drops installed on an indeterminate teardown. Removing them before
	// every owned process/interface has stopped could reopen kernel forwarding.
	if errors.Join(errs...) == nil && s.nftOwned {
		errs = append(errs, runOwned(ctx, "nft", []string{"delete", "table", "inet", s.table}, ""))
	}
	if errors.Join(errs...) == nil {
		errs = append(errs, removeOwnedDirectory(s.dir))
	}
	if errors.Join(errs...) == nil {
		xfrmReservations.Lock()
		delete(xfrmReservations.ids, s.reqid)
		for _, u := range s.users {
			delete(xfrmReservations.ids, u.ifid)
		}
		xfrmReservations.Unlock()
	}
	s.mu.Lock()
	s.closeErr = errors.Join(errs...)
	if s.failure == "" {
		s.state = "stopped"
	}
	if s.closeErr != nil {
		s.state = "failed"
		s.failure = "owned_cleanup_incomplete"
	}
	s.mu.Unlock()
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}
