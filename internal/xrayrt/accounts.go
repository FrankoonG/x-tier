package xrayrt

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/trojan"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vmessin "github.com/xtls/xray-core/proxy/vmess/inbound"
	"google.golang.org/protobuf/proto"
)

// NodeAccountHandle reports whether an Xray account email is a node account
// handle, the r:<rid>:... form of realm.Principal.Handle (12 §9.3). Only these
// accounts are swapped in place: they change on every realm rotation, and the
// data plane closes connections of a superseded handle itself (12 §12.2).
// Any other account change still rebuilds the listener, as before, so
// removing a managed user keeps dropping that user's connections.
func NodeAccountHandle(email string) bool { return strings.HasPrefix(email, "r:") }

// AccountsInPlace reports whether node accounts of config can change without
// restarting its listener: its protocol keeps an account list that Xray's
// proxy.UserManager edits (VLESS, VMess, Trojan, Hysteria 2; 12 §12.3). For
// any other inbound a rotation rebuilds the listener, and the inbound detail
// says so.
func AccountsInPlace(config *core.InboundHandlerConfig) bool {
	_, _, ok := splitAccounts(config)
	return ok
}

// splitAccounts separates an inbound config into its account list and the
// rest of the config (a clone whose account list is empty). It reports false
// for protocols without an editable account list and for undecodable
// settings.
func splitAccounts(config *core.InboundHandlerConfig) (*core.InboundHandlerConfig, []*protocol.User, bool) {
	if config == nil || config.ProxySettings == nil {
		return nil, nil, false
	}
	message, err := config.ProxySettings.GetInstance()
	if err != nil {
		return nil, nil, false
	}
	var users []*protocol.User
	switch settings := message.(type) {
	case *vlessin.Config:
		users, settings.Users = settings.Users, nil
	case *vmessin.Config:
		users, settings.User = settings.User, nil
	case *trojan.ServerConfig:
		users, settings.Users = settings.Users, nil
	case *hysteria.ServerConfig:
		users, settings.Users = settings.Users, nil
	default:
		return nil, nil, false
	}
	rest := proto.Clone(config).(*core.InboundHandlerConfig)
	rest.ProxySettings = serial.ToTypedMessage(message)
	return rest, users, true
}

// accountSwap is the in-place change of one listener's node accounts.
type accountSwap struct {
	remove []string
	add    []*protocol.User
}

// planAccountSwap reports whether next differs from previous only in node
// accounts (NodeAccountHandle), and how. Everything else, the other accounts
// in their order included, must be identical; a listener whose node accounts
// did not change is not a swap (proto.Equal already retains it). A node
// account whose handle stays but whose credential changes is not a swap
// either: the listener is rebuilt.
func planAccountSwap(previous, next *core.InboundHandlerConfig) (accountSwap, bool) {
	if previous == nil || next == nil || previous.Tag != next.Tag {
		return accountSwap{}, false
	}
	previousRest, previousUsers, ok := splitAccounts(previous)
	if !ok {
		return accountSwap{}, false
	}
	nextRest, nextUsers, ok := splitAccounts(next)
	if !ok || !proto.Equal(previousRest, nextRest) {
		return accountSwap{}, false
	}
	previousOther, previousNode, ok := partitionAccounts(previousUsers)
	if !ok {
		return accountSwap{}, false
	}
	nextOther, nextNode, ok := partitionAccounts(nextUsers)
	if !ok || len(previousOther) != len(nextOther) {
		return accountSwap{}, false
	}
	for index := range previousOther {
		if !proto.Equal(previousOther[index], nextOther[index]) {
			return accountSwap{}, false
		}
	}
	var swap accountSwap
	for _, user := range previousUsers {
		if !NodeAccountHandle(user.Email) {
			continue
		}
		kept, ok := nextNode[strings.ToLower(user.Email)]
		if ok && !proto.Equal(kept, user) {
			// The same handle with another credential: the key of that
			// epoch was replaced (11 §10.5 rule 6). The data plane can
			// tell the two keys apart only by when a connection was
			// admitted, so the listener must stop before the new
			// principal table is published, which only a rebuild does: an
			// in-place swap would admit the losing key's connections
			// under the new table until the swap lands.
			return accountSwap{}, false
		}
		if !ok {
			swap.remove = append(swap.remove, user.Email)
		}
	}
	for _, user := range nextUsers {
		if !NodeAccountHandle(user.Email) {
			continue
		}
		if held, ok := previousNode[strings.ToLower(user.Email)]; !ok || !proto.Equal(held, user) {
			swap.add = append(swap.add, proto.Clone(user).(*protocol.User))
		}
	}
	if len(swap.remove) == 0 && len(swap.add) == 0 {
		return accountSwap{}, false
	}
	return swap, true
}

// partitionAccounts splits accounts into the non-node ones, in order, and
// the node ones by email. Emails are compared case-insensitively, as VLESS
// does; a repeated node email makes the list unswappable.
func partitionAccounts(users []*protocol.User) ([]*protocol.User, map[string]*protocol.User, bool) {
	var other []*protocol.User
	node := make(map[string]*protocol.User)
	for _, user := range users {
		if user == nil {
			return nil, nil, false
		}
		if !NodeAccountHandle(user.Email) {
			other = append(other, user)
			continue
		}
		key := strings.ToLower(user.Email)
		if _, duplicate := node[key]; duplicate {
			return nil, nil, false
		}
		node[key] = user
	}
	return other, node, true
}

// swapAccounts applies swap to the live handler of tag through Xray's
// proxy.UserManager, the way Xray's own AddUserOperation does: superseded
// accounts are removed first, so a failure part-way never leaves an old
// account accepted beside a new one, then the new ones are added. The result
// is read back. An error means the listener is in an unknown state and must
// be rebuilt from its new config.
func (r *Runtime) swapAccounts(ctx context.Context, tag string, swap accountSwap) error {
	handler, err := r.inbound.GetHandler(ctx, tag)
	if err != nil {
		return fmt.Errorf("xrayrt: inbound %q is not installed", tag)
	}
	getter, ok := handler.(proxy.GetInbound)
	if !ok {
		return fmt.Errorf("xrayrt: inbound %q has no proxy", tag)
	}
	manager, ok := getter.GetInbound().(proxy.UserManager)
	if !ok {
		return fmt.Errorf("xrayrt: inbound %q cannot change accounts in place", tag)
	}
	for _, email := range swap.remove {
		if err := manager.RemoveUser(ctx, email); err != nil {
			return fmt.Errorf("xrayrt: remove a node account of inbound %q", tag)
		}
	}
	added := make([]*protocol.MemoryUser, 0, len(swap.add))
	for _, user := range swap.add {
		memory, err := user.ToMemoryUser()
		if err != nil {
			return fmt.Errorf("xrayrt: decode a node account of inbound %q", tag)
		}
		if err := manager.AddUser(ctx, memory); err != nil {
			return fmt.Errorf("xrayrt: add a node account of inbound %q", tag)
		}
		added = append(added, memory)
	}
	for _, email := range swap.remove {
		if held := manager.GetUser(ctx, email); held != nil && !addedEmail(added, email) {
			return fmt.Errorf("xrayrt: inbound %q still holds a removed node account", tag)
		}
	}
	for _, memory := range added {
		held := manager.GetUser(ctx, memory.Email)
		if held == nil || held.Account == nil || !held.Account.Equals(memory.Account) {
			return fmt.Errorf("xrayrt: inbound %q lacks an added node account", tag)
		}
	}
	return nil
}

func addedEmail(added []*protocol.MemoryUser, email string) bool {
	for _, memory := range added {
		if strings.EqualFold(memory.Email, email) {
			return true
		}
	}
	return false
}

// rebuildInbound replaces the handler of one listener with a fresh one built
// from config. It is the fallback when an in-place swap fails.
func (r *Runtime) rebuildInbound(ctx context.Context, config *core.InboundHandlerConfig, instanceTags map[string]bool) error {
	candidates, err := r.createInboundHandlers([]*core.InboundHandlerConfig{config}, instanceTags)
	if err != nil {
		return err
	}
	if err := r.inbound.RemoveHandler(ctx, config.Tag); err != nil {
		return errors.Join(fmt.Errorf("xrayrt: remove inbound %q: %w", config.Tag, err), closeInboundHandlers(candidates))
	}
	if err := r.inbound.AddHandler(ctx, candidates[0]); err != nil {
		if current, getErr := r.inbound.GetHandler(ctx, config.Tag); getErr == nil && current == candidates[0] {
			return fmt.Errorf("xrayrt: install inbound %q: %w", config.Tag, err)
		}
		return errors.Join(fmt.Errorf("xrayrt: install inbound %q: %w", config.Tag, err), closeInboundHandlers(candidates))
	}
	return nil
}
