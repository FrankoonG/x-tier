package controlapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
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
		"GET " + DomainIdentityPath:          true,
		"PATCH " + DomainIdentityPath:        true,
		"POST " + DomainIdentityInitPath:     true,
		"POST " + DomainConfigRestorePath:    true,
		"GET " + DomainRealmsPath:            true,
		"POST " + DomainRealmShowPath:        true,
		"POST " + DomainRealmMembersPath:     true,
		"POST " + DomainRealmEventsPath:      true,
		"POST " + DomainRealmCredentialsPath: true,
		"POST " + DomainRealmTreePath:        true,
		"POST " + DomainRealmCreatePath:      true,
		"POST " + DomainRealmRenamePath:      true,
		"POST " + DomainRealmTokenPath:       true,
		"POST " + DomainRealmJoinPath:        true,
		"POST " + DomainRealmLeavePath:       true,
		"POST " + DomainRealmKickPath:        true,
		"POST " + DomainRealmRotatePath:      true,
		"POST " + DomainRealmAdoptPath:       true,
		"POST " + DomainRealmReleasePath:     true,
		"POST " + DomainRealmDetachPath:      true,
		"POST " + DomainRealmLastLayerPath:   true,
	}
	for _, route := range DomainRoutes() {
		key := route.Method + " " + route.Path
		if denied[key] == route.RemoteCallable() {
			t.Errorf("%s remote=%v, want %v", key, route.RemoteCallable(), !denied[key])
		}
	}
}

// The planned exposure of 14 §11.1: only the token leaves (after a password)
// and only the join and the adoption bring one in (after a password, except
// their previews).
func TestRealmRouteExposure(t *testing.T) {
	for _, route := range DomainRoutes() {
		if !strings.HasPrefix(route.Path, DomainRealmsPath) {
			continue
		}
		wantSecret, wantReauth := SecretNone, ReauthNone
		switch route.Path {
		case DomainRealmTokenPath:
			wantSecret, wantReauth = SecretResponse, ReauthRecentPassword
		case DomainRealmJoinPath, DomainRealmAdoptPath:
			wantSecret, wantReauth = SecretRequest, ReauthRecentPassword
		}
		if route.Secret != wantSecret || route.Reauth != wantReauth || route.Remote != RemoteDenied {
			t.Errorf("%s %s: secret=%s reauth=%d remote=%d", route.Method, route.Path, route.Secret, route.Reauth, route.Remote)
		}
	}
}

func TestSecretTextNeverPrints(t *testing.T) {
	secret := SecretText("XTJ1-SECRETSECRETSECRET")
	request := RealmJoinRequest{Token: secret}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if out := fmt.Sprintf(format, request); strings.Contains(out, "SECRET") {
			t.Fatalf("%s printed the token: %s", format, out)
		}
	}
	raw, err := json.Marshal(request)
	if err != nil || !strings.Contains(string(raw), `"token":"XTJ1-SECRETSECRETSECRET"`) {
		t.Fatalf("the request lost its token: %s %v", raw, err)
	}
	var decoded RealmJoinRequest
	if err := json.Unmarshal(raw, &decoded); err != nil || string(decoded.Token) != string(secret) {
		t.Fatalf("decode=%v", err)
	}
	if json.Unmarshal([]byte(`{"token":7}`), &decoded) == nil {
		t.Fatal("a non-string token decoded")
	}
	decoded.Token.Clear()
	if strings.Contains(string(decoded.Token), "SECRET") {
		t.Fatal("Clear left the token")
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
