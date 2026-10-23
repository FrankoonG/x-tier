package daemon

import (
	"context"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// The tree operations of the control surface (14 WP3.5) and the ways the
// map shows (16 §4.7), handed to the realm service and the transit planner
// like the other realm operations in realm_control.go.

var (
	_ configops.RealmTreeRuntime  = (*Daemon)(nil)
	_ configops.RealmLinkObserver = (*Daemon)(nil)
	_ configops.RealmWayObserver  = (*Daemon)(nil)
)

func (d *Daemon) PreviewAdopt(ctx context.Context, parent realm.RealmID, token realmkey.JoinToken) (realmstate.AdoptPreview, error) {
	service, err := d.realmService()
	if err != nil {
		return realmstate.AdoptPreview{}, err
	}
	result, err := service.Adopt(ctx, parent, token, true)
	if err != nil {
		return realmstate.AdoptPreview{}, realmServiceError(err, configops.ErrSeedUnreachable)
	}
	return result.Preview, nil
}

func (d *Daemon) AdoptRealm(ctx context.Context, parent realm.RealmID, token realmkey.JoinToken) (realmstate.RealmInfo, error) {
	service, err := d.realmService()
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	result, err := service.Adopt(ctx, parent, token, false)
	if err != nil {
		return realmstate.RealmInfo{}, realmServiceError(err, configops.ErrSeedUnreachable)
	}
	if result.Info == nil {
		// The service adopted nothing yet reported no error.
		return realmstate.RealmInfo{}, configops.ErrRealmOutcomeUnknown
	}
	return *result.Info, nil
}

func (d *Daemon) ReleaseRealm(ctx context.Context, parent, child realm.RealmID) error {
	service, err := d.realmService()
	if err != nil {
		return err
	}
	_, err = service.Release(ctx, parent, child)
	return realmServiceError(err, configops.ErrNoMemberReachable)
}

func (d *Daemon) DetachRealm(ctx context.Context, id realm.RealmID) (configops.RotationOutcome, error) {
	service, err := d.realmService()
	if err != nil {
		return configops.RotationOutcome{}, err
	}
	before, _ := service.Store().Realm(id)
	info, err := service.Detach(ctx, id)
	if err != nil {
		return configops.RotationOutcome{}, realmServiceError(err, nil)
	}
	return rotationOutcome(before, info), nil
}

func (d *Daemon) SetLastLayer(ctx context.Context, parent realm.RealmID, children []realm.RealmID, lastLayer bool) error {
	service, err := d.realmService()
	if err != nil {
		return err
	}
	_, err = service.SetLastLayer(ctx, parent, children, lastLayer)
	return realmServiceError(err, nil)
}

// RealmWays reports, per tree, how this node reaches each node the transit
// planner decided a way to (13 §4): the targets of its routes. The others
// keep their direct samples (RealmLinks); nil while no planner runs.
func (d *Daemon) RealmWays() map[realm.TreeID]map[identity.NodeID]configops.LinkView {
	status, ok := d.TransitPlanStatus()
	if !ok {
		return nil
	}
	out := map[realm.TreeID]map[identity.NodeID]configops.LinkView{}
	for _, target := range status.Targets {
		if !target.Decided {
			continue
		}
		way := target.Realisation
		link, ok := configops.PlannedLink(string(way.Shape), identity.NodeID(way.Relay), way.Listen, target.Since)
		if !ok {
			continue
		}
		if out[target.Tree] == nil {
			out[target.Tree] = map[identity.NodeID]configops.LinkView{}
		}
		out[target.Tree][identity.NodeID(target.Node)] = link
	}
	return out
}
