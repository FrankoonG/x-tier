package controlserver

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// adoptToken is the join token of realm P, exported by p1.
func (f realmFixture) adoptToken(t *testing.T) controlapi.SecretText {
	t.Helper()
	text, _, err := configops.ExportToken(context.Background(), f.host, f.p.ID)
	if err != nil {
		t.Fatal(err)
	}
	return controlapi.SecretText(bytes.Clone(text.Bytes()))
}

// The adoption carries the realm key in: its preview lists the checks, the
// apply adopts, and neither the token nor a key comes back. Like the join it
// is never cached, so a replay runs again and finds the realm held.
func TestRealmAdoptRoutePreviewsAndApplies(t *testing.T) {
	f := newRealmFixture(t)
	token := f.adoptToken(t)
	adopt := controlapi.RealmAdoptRequest{DomainMutationRequest: realmMutationRequest("97100000000000000000000000000001", true), Parent: string(f.j.ID), Token: token}
	status, body := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmAdoptPath, adopt)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"dry_run":true`)) || !bytes.Contains(body, []byte(`{"check":"one_realm_per_node","state":"pass"}`)) ||
		bytes.Contains(body, []byte(`"blocked"`)) || len(f.local.Calls()) != 0 {
		t.Fatalf("preview=%d %s calls=%v", status, body, f.local.Calls())
	}
	if bytes.Contains(body, token[5:25]) {
		t.Fatalf("the preview echoed the token: %s", body)
	}
	expectNoRealmSecret(t, "adopt preview", body, f.local, f.host)

	adopt.DryRun = false
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmAdoptPath, adopt)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"outcome":"applied"`)) || !bytes.Contains(body, []byte(`"role":"ancestor"`)) ||
		!slices.Equal(f.local.Calls(), []string{"adopt"}) || bytes.Contains(body, token[5:25]) {
		t.Fatalf("adopt=%d %s calls=%v", status, body, f.local.Calls())
	}
	expectNoRealmSecret(t, "adopt", body, f.local, f.host)
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmAdoptPath, adopt)
	expectDomainError(t, "adopt replay", status, body, http.StatusConflict, "realm.already_member")
	if !slices.Equal(f.local.Calls(), []string{"adopt"}) {
		t.Fatalf("calls=%v", f.local.Calls())
	}

	adopt.DryRun = true
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmAdoptPath, adopt)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"blocked":true`)) ||
		!bytes.Contains(body, []byte(`{"check":"not_held","error_code":"realm.already_member","state":"blocked"}`)) {
		t.Fatalf("preview of a held realm=%d %s", status, body)
	}
	broken := controlapi.RealmAdoptRequest{DomainMutationRequest: realmMutationRequest("97100000000000000000000000000002", true), Parent: string(f.j.ID), Token: controlapi.SecretText("XTJ1-NOTATOKEN")}
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmAdoptPath, broken)
	expectDomainError(t, "broken token", status, body, http.StatusBadRequest, "realm.token_invalid")
	if bytes.Contains(body, []byte("NOTATOKEN")) {
		t.Fatalf("the error echoed the token: %s", body)
	}
}

// Once P is J's child, J's member marks it, releases it, and cannot detach
// J itself, which has no parent.
func TestRealmTreeRoutesMarkReleaseAndDetach(t *testing.T) {
	f := newRealmFixture(t)
	adopt := controlapi.RealmAdoptRequest{DomainMutationRequest: realmMutationRequest("97100000000000000000000000000011", false), Parent: string(f.j.ID), Token: f.adoptToken(t)}
	if status, body := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmAdoptPath, adopt); status != http.StatusOK {
		t.Fatalf("adopt=%d %s", status, body)
	}

	unset := controlapi.RealmLastLayerRequest{DomainMutationRequest: realmMutationRequest("97100000000000000000000000000012", true), Parent: string(f.j.ID), Children: []string{string(f.p.ID)}}
	status, body := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmLastLayerPath, unset)
	expectDomainError(t, "last_layer missing", status, body, http.StatusBadRequest, "realm.request_invalid")
	mark := true
	set := unset
	set.LastLayer = &mark
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmLastLayerPath, set)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"action":"realm-mark-last-layer"`)) || !bytes.Contains(body, []byte(`"children":["`+string(f.p.ID)+`"]`)) {
		t.Fatalf("mark preview=%d %s", status, body)
	}
	set.DryRun, set.RequestID = false, "97100000000000000000000000000013"
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmLastLayerPath, set)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"outcome":"applied"`)) {
		t.Fatalf("mark=%d %s", status, body)
	}
	status, replay := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmLastLayerPath, set)
	if status != http.StatusOK || !bytes.Equal(body, replay) || !slices.Equal(f.local.Calls(), []string{"adopt", "last-layer"}) {
		t.Fatalf("mark replay=%d %s calls=%v", status, replay, f.local.Calls())
	}

	release := controlapi.RealmReleaseRequest{DomainMutationRequest: realmMutationRequest("97100000000000000000000000000014", true), Parent: string(f.j.ID), Child: string(f.p.ID)}
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmReleasePath, release)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"deletes":["`+string(f.p.ID)+`"]`)) || !bytes.Contains(body, []byte(`"cut":["`+string(f.j.ID)+`"]`)) {
		t.Fatalf("release preview=%d %s", status, body)
	}
	release.DryRun = false
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmReleasePath, release)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"outcome":"applied"`)) || !slices.Equal(f.local.Calls(), []string{"adopt", "last-layer", "release"}) {
		t.Fatalf("release=%d %s calls=%v", status, body, f.local.Calls())
	}
	release.RequestID = "97100000000000000000000000000015"
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmReleasePath, release)
	expectDomainError(t, "release again", status, body, http.StatusConflict, "realm.not_child")

	detach := controlapi.RealmDetachRequest{DomainMutationRequest: realmMutationRequest("97100000000000000000000000000016", true), Realm: string(f.j.ID)}
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmDetachPath, detach)
	expectDomainError(t, "detach a top-level realm", status, body, http.StatusConflict, "realm.no_parent")
}
