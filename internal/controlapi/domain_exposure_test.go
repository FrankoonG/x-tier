package controlapi

import (
	"errors"
	"net/http"
	"testing"
)

func TestEveryDomainRouteDeclaresItsExposure(t *testing.T) {
	for _, route := range DomainRoutes() {
		if err := ValidateDomainRoute(route); err != nil {
			t.Fatalf("%s %s: %v", route.Method, route.Path, err)
		}
		if route.CarriesSecret() {
			if route.RemoteCallable() || route.Method != http.MethodPost || !route.NeedsReauth(false) {
				t.Fatalf("%s %s carries a secret but is remote=%v method=%s reauth=%v", route.Method, route.Path, route.RemoteCallable(), route.Method, route.NeedsReauth(false))
			}
		}
	}
}

// Remote full control never reaches identity, the seed or a restore (11
// §14.2); the rest of the pre-realm surface stays remote.
func TestDomainRouteRemoteExceptions(t *testing.T) {
	denied := map[string]bool{
		"GET " + DomainIdentityPath:       true,
		"PATCH " + DomainIdentityPath:     true,
		"POST " + DomainIdentityInitPath:  true,
		"POST " + DomainConfigRestorePath: true,
	}
	for _, route := range DomainRoutes() {
		key := route.Method + " " + route.Path
		if denied[key] == route.RemoteCallable() {
			t.Errorf("%s remote=%v, want %v", key, route.RemoteCallable(), !denied[key])
		}
	}
}

func TestUndeclaredDomainRoutesCannotRegister(t *testing.T) {
	before := len(DomainRoutes())
	declared := DomainRoute{Path: "/v1/domain/test-exposure", Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed}
	for name, route := range map[string]DomainRoute{
		"no fields":           {Path: "/v1/domain/test-exposure", Method: http.MethodPost, Mutating: true},
		"no secret":           withExposure(declared, secretUndeclared, ReauthNone, RemoteAllowed),
		"no reauth":           withExposure(declared, SecretNone, reauthUndeclared, RemoteAllowed),
		"no remote":           withExposure(declared, SecretNone, ReauthNone, remoteUndeclared),
		"unknown secret":      withExposure(declared, SecretResponse+1, ReauthNone, RemoteAllowed),
		"secret remote":       withExposure(declared, SecretResponse, ReauthRecentPassword, RemoteAllowed),
		"secret no reauth":    withExposure(declared, SecretRequest, ReauthNone, RemoteDenied),
		"secret not POST":     {Path: "/v1/domain/test-exposure", Method: http.MethodPut, Secret: SecretRequest, Reauth: ReauthRecentPassword, Remote: RemoteDenied},
		"reauth on GET":       {Path: "/v1/domain/test-exposure", Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthRecentPassword, Remote: RemoteDenied},
		"secret response GET": {Path: "/v1/domain/test-exposure", Method: http.MethodGet, Secret: SecretResponse, Reauth: ReauthNone, Remote: RemoteDenied},
	} {
		if err := ValidateDomainRoute(route); !errors.Is(err, ErrDomainRouteInvalid) {
			t.Errorf("%s: validate=%v", name, err)
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: registration did not panic", name)
				}
			}()
			registerDomainRoutes(route)
		}()
	}
	if len(DomainRoutes()) != before || IsDomainPath("/v1/domain/test-exposure") {
		t.Fatal("a refused declaration reached the route table")
	}
}

func TestReauthExemptsOnlyTheDryRunOfARequestSecret(t *testing.T) {
	join := DomainRoute{Method: http.MethodPost, Secret: SecretRequest, Reauth: ReauthRecentPassword, Remote: RemoteDenied}
	token := DomainRoute{Method: http.MethodPost, Secret: SecretResponse, Reauth: ReauthRecentPassword, Remote: RemoteDenied}
	plain := DomainRoute{Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed}
	if !join.NeedsReauth(false) || join.NeedsReauth(true) {
		t.Fatal("a join needs a password to apply and none to preview")
	}
	if !token.NeedsReauth(false) || !token.NeedsReauth(true) {
		t.Fatal("a token export needs a password even when it claims to be a dry run")
	}
	if plain.NeedsReauth(false) || plain.NeedsReauth(true) {
		t.Fatal("a plain route asked for a password")
	}
}

func withExposure(route DomainRoute, secret SecretClass, reauth ReauthPolicy, remote RemotePolicy) DomainRoute {
	route.Secret, route.Reauth, route.Remote = secret, reauth, remote
	return route
}
