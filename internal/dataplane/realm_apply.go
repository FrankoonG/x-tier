package dataplane

import (
	"context"
	"errors"
	"net"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// realmInputs is the realm state one compile reads (12 §9.1, 13 §3): the
// node accounts of node and both inbounds and the paths of routes. It holds
// the realm store's live keyring by reference and never a derived secret.
type realmInputs struct {
	node       *xrayconfig.NodeRealms
	routes     *xrayconfig.RouteRealms
	generation uint64
}

// generationDiffers reports whether candidate is a realm generation other
// than the applied one r. A nil candidate keeps the applied input.
func (r *realmInputs) generationDiffers(candidate *realmInputs) bool {
	if candidate == nil {
		return false
	}
	return r == nil || r.generation != candidate.generation
}

// routeRealms returns the directory views of r, nil for a nil r.
func (r *realmInputs) routeRealms() *xrayconfig.RouteRealms {
	if r == nil {
		return nil
	}
	return r.routes
}

// compileOptions are the compile inputs for r; a nil r compiles without any
// realm, so node inbounds wait for one and routes wait for a realm. The
// node accounts take their trees from the route views of the same
// generation when the realm service did not hand them over itself: the
// trees decide which descendants get grant accounts (12 §9.1).
func (r *realmInputs) compileOptions(certificates xrayconfig.CertificateSource) xrayconfig.CompileOptions {
	options := xrayconfig.CompileOptions{Certificates: certificates}
	if r != nil {
		options.Realms, options.Routes = r.node.WithTreesFrom(r.routes), r.routes
	}
	return options
}

// ApplyRealms reconciles cfg with the realm inputs of realm generation
// generation: node and both inbounds bind with the accounts derived for this
// node, and routes plan over the realm directories. It runs on the same path
// as Apply (apply gate, revision checks, quiesce, rollback and fail-stop);
// a generation other than the applied one recompiles even when cfg's
// revision is already applied (12 §12.2), and the same generation with an
// applied revision is a no-op like a repeated Apply. Later Apply calls keep
// these inputs until the next ApplyRealms.
//
// node may be nil (this node is in no realm); routes may be nil (no realm
// tree). Derived credentials stay in the compiled Xray inbounds in memory;
// errors name inbounds and handles only.
func (p *Plane) ApplyRealms(ctx context.Context, cfg configstore.Config, node *xrayconfig.NodeRealms, routes *xrayconfig.RouteRealms, generation uint64) error {
	if p == nil {
		return errors.New("dataplane: nil plane")
	}
	if ctx == nil {
		return errors.New("dataplane: nil apply context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.beginOperation() {
		return net.ErrClosed
	}
	defer p.operationWG.Done()
	if err := p.lockApplyGate(ctx); err != nil {
		return err
	}
	defer p.unlockApplyGate()
	return p.applyGated(ctx, cfg, &realmInputs{node: node, routes: routes, generation: generation})
}
