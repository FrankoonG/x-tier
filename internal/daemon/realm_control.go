package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmsync"
)

// The daemon is the control server's status provider, and the control
// surface (14 WP2.7) runs realm operations through whatever of it
// implements configops.RealmRuntime. These methods hand each operation to
// the realm service and translate its errors into the ones configops names.
// While the service is not running every operation reports
// configops.ErrRealmUnavailable and RealmState is nil.

var _ configops.RealmRuntime = (*Daemon)(nil)

// principalPlane is a runtime plane that reports its applied node accounts
// (dataplane.Plane).
type principalPlane interface {
	NodePrincipals() []dataplane.PrincipalStatus
}

// realmService returns the running realm service or the unavailable error.
func (d *Daemon) realmService() (*realmsync.Service, error) {
	service := d.Realms()
	if service == nil {
		return nil, configops.ErrRealmUnavailable
	}
	return service, nil
}

// realmServiceError maps a realm service error onto the errors configops
// classifies. unreachable replaces realmsync.ErrUnreachable, whose meaning
// depends on the operation.
func realmServiceError(err, unreachable error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, realmsync.ErrClosed):
		return configops.ErrRealmUnavailable
	case errors.Is(err, realmsync.ErrUnknownRealm):
		return realmstate.ErrUnknownRealm
	case errors.Is(err, realmsync.ErrNoSeedInbound):
		return configops.ErrNoSeedInbound
	case errors.Is(err, realmsync.ErrSyncBusy):
		// The wait is diagnostic text only; the public code's message
		// names the bound (publicerr, realm.sync_busy).
		return fmt.Errorf("%w: %w", configops.ErrSyncBusy, err)
	case errors.Is(err, realmsync.ErrUnreachable) && unreachable != nil:
		return unreachable
	}
	return err
}

// RealmState is the realm state machine, or nil while the service is not
// running. It must be an untyped nil then: configops checks for nil.
func (d *Daemon) RealmState() configops.RealmState {
	service := d.Realms()
	if service == nil {
		return nil
	}
	return service.Store()
}

// RealmDirectory returns the directory view of a tree in which this node is
// a current member.
func (d *Daemon) RealmDirectory(tree realm.TreeID) (realmdir.View, bool) {
	service := d.Realms()
	if service == nil {
		return realmdir.View{}, false
	}
	member := false
	for _, info := range service.Store().Realms() {
		if info.Tree == tree && info.Role == realmstate.RoleMember && info.Status == realmstate.StatusCurrent && !info.Leaving {
			member = true
			break
		}
	}
	if !member {
		return realmdir.View{}, false
	}
	view, err := service.View(tree)
	if err != nil {
		return realmdir.View{}, false
	}
	return view, true
}

// nodeAccountsInPlace lists the node protocols whose Xray inbound has an
// editable account list (xrayrt.AccountsInPlace): a rotation swaps their
// accounts without restarting the listener (12 §12.3).
var nodeAccountsInPlace = []string{"vless", "vmess", "trojan", "hysteria", "hysteria2"}

// NodeAccounts lists the node accounts of this node's node and both
// inbounds: the ones the data plane applied are active; the account of a
// current realm epoch the plane has not applied yet is pending. No
// credential is read.
func (d *Daemon) NodeAccounts() []configops.NodeAccount {
	service := d.Realms()
	if service == nil {
		return nil
	}
	cfg, err := d.loadConfig()
	if err != nil {
		return nil
	}
	type inbound struct{ id, protocol string }
	inbounds := map[string]inbound{}
	var order []string
	for _, in := range cfg.Inbounds {
		if !in.Enabled || (in.Purpose != "node" && in.Purpose != "both") {
			continue
		}
		tag := configstore.InboundRuntimeTag(in)
		inbounds[tag] = inbound{id: configstore.EffectiveInboundID(in), protocol: configstore.EffectiveInboundProtocol(in)}
		order = append(order, tag)
	}
	account := func(tag string, principal realm.Principal, state string) configops.NodeAccount {
		in := inbounds[tag]
		return configops.NodeAccount{InboundID: in.id, Protocol: in.protocol, Class: principal.Class, Realm: principal.Realm,
			Epoch: principal.Epoch, Grantee: principal.Grantee, GranteeEpoch: principal.GranteeEpoch, State: state,
			RestartsOnRotation: !slices.Contains(nodeAccountsInPlace, in.protocol)}
	}
	var out []configops.NodeAccount
	type applied struct {
		tag   string
		realm realm.RealmID
		epoch realm.Epoch
	}
	have := map[applied]bool{}
	if plane, ok := d.plane.(principalPlane); ok {
		for _, status := range plane.NodePrincipals() {
			if _, known := inbounds[status.InboundTag]; !known {
				continue
			}
			out = append(out, account(status.InboundTag, status.Principal, configops.AccountActive))
			if status.Principal.Class == realm.ClassRealm {
				have[applied{status.InboundTag, status.Principal.Realm, status.Principal.Epoch}] = true
			}
		}
	}
	for _, id := range service.NodeRealms().Realms {
		info, ok := service.Store().Realm(id)
		if !ok {
			continue
		}
		for _, tag := range order {
			if have[applied{tag, id, info.Epoch}] {
				continue
			}
			out = append(out, account(tag, realm.Principal{Class: realm.ClassRealm, Tree: info.Tree, Realm: id, Epoch: info.Epoch},
				configops.AccountPending))
		}
	}
	return out
}

func (d *Daemon) CreateRealm(_ context.Context, name string) (realmstate.RealmInfo, error) {
	service, err := d.realmService()
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	info, err := service.Create(name)
	return info, realmServiceError(err, nil)
}

func (d *Daemon) RenameRealm(_ context.Context, id realm.RealmID, name string) error {
	service, err := d.realmService()
	if err != nil {
		return err
	}
	_, err = service.Rename(id, name)
	return realmServiceError(err, nil)
}

func (d *Daemon) ExportToken(_ context.Context, id realm.RealmID) (realmkey.TokenText, error) {
	service, err := d.realmService()
	if err != nil {
		return realmkey.TokenText{}, err
	}
	text, err := service.Token(id)
	return text, realmServiceError(err, nil)
}

func (d *Daemon) PreviewJoin(ctx context.Context, token realmkey.JoinToken) (realmstate.JoinPreview, error) {
	service, err := d.realmService()
	if err != nil {
		return realmstate.JoinPreview{}, err
	}
	result, err := service.Join(ctx, token, true)
	if err != nil {
		return realmstate.JoinPreview{}, realmServiceError(err, configops.ErrSeedUnreachable)
	}
	return result.Preview, nil
}

func (d *Daemon) JoinRealm(ctx context.Context, token realmkey.JoinToken) (realmstate.RealmInfo, error) {
	service, err := d.realmService()
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	result, err := service.Join(ctx, token, false)
	if err != nil {
		return realmstate.RealmInfo{}, realmServiceError(err, configops.ErrSeedUnreachable)
	}
	if result.Info == nil {
		// The service joined nothing yet reported no error.
		return realmstate.RealmInfo{}, configops.ErrRealmOutcomeUnknown
	}
	return *result.Info, nil
}

func (d *Daemon) LeaveRealm(ctx context.Context, id realm.RealmID, force bool) (configops.LeaveOutcome, error) {
	service, err := d.realmService()
	if err != nil {
		return configops.LeaveOutcome{}, err
	}
	result, err := service.Leave(ctx, id, force)
	if err != nil {
		return configops.LeaveOutcome{}, realmServiceError(err, configops.ErrNoMemberReachable)
	}
	return configops.LeaveOutcome{Removed: result.Removed, RequestDelivered: result.Requested}, nil
}

func (d *Daemon) KickMembers(_ context.Context, id realm.RealmID, nodes []identity.NodeID) (configops.RotationOutcome, error) {
	service, err := d.realmService()
	if err != nil {
		return configops.RotationOutcome{}, err
	}
	before, _ := service.Store().Realm(id)
	info, err := service.Kick(id, nodes)
	if err != nil {
		return configops.RotationOutcome{}, realmServiceError(err, nil)
	}
	return rotationOutcome(before, info), nil
}

func (d *Daemon) RotateRealm(_ context.Context, id realm.RealmID) (configops.RotationOutcome, error) {
	service, err := d.realmService()
	if err != nil {
		return configops.RotationOutcome{}, err
	}
	before, _ := service.Store().Realm(id)
	info, err := service.Rotate(id)
	if err != nil {
		return configops.RotationOutcome{}, realmServiceError(err, nil)
	}
	return rotationOutcome(before, info), nil
}

// rotationOutcome reports a rotation the service wrote. The service pushes
// the record to every reachable key holder in the background (11 §10), so
// at return no delivery is confirmed: every other remaining member counts
// as pending until the push or its own pull brings it the record.
func rotationOutcome(before, after realmstate.RealmInfo) configops.RotationOutcome {
	outcome := configops.RotationOutcome{FromEpoch: before.Epoch, ToEpoch: after.Epoch}
	if after.Members > 1 {
		outcome.Pending = after.Members - 1
	}
	return outcome
}
