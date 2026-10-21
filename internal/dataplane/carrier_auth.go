package dataplane

import (
	"context"

	"github.com/FrankoonG/x-tier/internal/carrierauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// Materialization owns only short protected-book reads before compilation.
// The compiler consumes detached credentials and never acquires ConfigLock.
func compileAuthenticated(ctx context.Context, cfg configstore.Config, certificates xrayconfig.CertificateSource) (xrayconfig.Compiled, error) {
	store, _ := certificates.(*statestore.Store)
	credentials, err := carrierauth.Prepare(ctx, cfg, store)
	if err != nil {
		return xrayconfig.Compiled{}, err
	}
	defer credentials.Close()
	return xrayconfig.CompileWithAuthentication(cfg, certificates, credentials)
}
