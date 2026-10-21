package legacyimport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

const simpleSource = `users:
  - id: alice
    username: alice
    password: synthetic-legacy-password
    enabled: true
    traffic_limit: 9000
    traffic_used: 1234
    expiry_date: "2030-01-02"
proxies:
  - id: socks-entry
    protocol: socks5
    listen: "127.0.0.1:19480"
    enabled: true
dns_resolver:
  enabled: false
`

func previewFixture(t *testing.T, raw string) (*Plan, Report, configstore.Config, Options) {
	t.Helper()
	base := configstore.DefaultConfig()
	options := Options{TargetConfigPath: filepath.Join(t.TempDir(), "xtier.json")}
	plan, report, err := Preview([]byte(raw), base, options)
	if err != nil {
		t.Fatal(err)
	}
	return plan, report, base, options
}

func TestStrictSourceRejectsUnknownNestedDuplicateAliasesAndTypes(t *testing.T) {
	for _, raw := range []string{
		"unknown: secret-never-log\n", "users: [{id: a, password: first, password: secret-never-log}]\n",
		"users: [{id: a, nested_unknown: secret-never-log}]\n", "wireguard: {peers: [{name: p, unknown: secret-never-log}]}\n",
		"users: [{id: a, proxy_passwords: {future: secret-never-log}}]\n", "users: [{id: a, traffic_used: 1.5}]\n",
		"users: &users []\nproxies: *users\n", "users: []\n---\nusers: []\n", `{"users":[],"users":[]}`,
	} {
		if source, err := Parse([]byte(raw), MaxSourceBytes); err == nil || source != nil || strings.Contains(err.Error(), "secret-never-log") {
			t.Fatal("invalid schema was accepted or exposed source content")
		}
	}
	if _, err := Parse([]byte(simpleSource), 8); err == nil {
		t.Fatal("size bound was ignored")
	}
}

func TestLegacyUsageExpiryAndCredentialsArePreservedWithoutApply(t *testing.T) {
	plan, report, base, _ := previewFixture(t, simpleSource)
	candidate, err := plan.ExportCandidate()
	if err != nil {
		t.Fatal(err)
	}
	user := candidate.Users["alice"]
	expiry, _ := time.Parse("2006-01-02", "2030-01-02")
	if user.Credentials["socks"].Secret != "synthetic-legacy-password" || !user.Enabled || user.TrafficLimitBytes != 9000 || user.ExpiresAt != uint64(expiry.Unix()) {
		t.Fatal("user semantics changed during preview")
	}
	usage, err := plan.UsageSeed()
	if err != nil || usage["alice"] != 1234 {
		t.Fatal("traffic usage was reset or guessed", err)
	}
	if report.Status != "blocked" || !errors.Is(plan.RequireApplicable(), ErrUsageAdoption) || plan.RequireConfigApplicable() != nil {
		t.Fatal("usage adoption was not kept separate from valid config conversion")
	}
	if len(base.Users) != 0 || len(base.NodeInbound) != 0 {
		t.Fatal("preview mutated its base")
	}
	usage["alice"] = 0
	candidate.Users = nil
	readback, _ := plan.UsageSeed()
	if readback["alice"] != 1234 {
		t.Fatal("private accessor was not detached")
	}
	public, _ := json.Marshal(report)
	if bytes.Contains(public, []byte("synthetic-legacy-password")) || bytes.Contains(public, []byte("127.0.0.1")) || strings.Contains(fmt.Sprint(plan), "synthetic-legacy-password") {
		t.Fatal("public report exposed source values")
	}
}

func TestExactPlanRejectsSourceTargetDraftAndApprovalChanges(t *testing.T) {
	plan, report, base, _ := previewFixture(t, simpleSource)
	encoded, err := EncodePrivate(plan)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	if _, _, err := ValidateExactPlan([]byte(simpleSource), base, encoded, report.PlanSHA256); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ValidateExactPlan([]byte(simpleSource+"# changed\n"), base, encoded, report.PlanSHA256); !errors.Is(err, ErrMismatch) {
		t.Fatal("source replacement was accepted")
	}
	changed := base
	changed.Revision++
	if _, _, err := ValidateExactPlan([]byte(simpleSource), changed, encoded, report.PlanSHA256); !errors.Is(err, ErrMismatch) {
		t.Fatal("target CAS change was accepted")
	}
	var document planDocument
	if json.Unmarshal(encoded, &document) != nil {
		t.Fatal("test plan is invalid")
	}
	document.Candidate.Users = map[string]configstore.User{}
	document.Report.PlanSHA256 = planHash(document)
	if _, _, err := ValidateExactPlan([]byte(simpleSource), base, encode(document), report.PlanSHA256); !errors.Is(err, ErrMismatch) {
		t.Fatal("rewritten draft replaced independently approved plan")
	}
	if _, _, err := ValidateExactPlan([]byte(simpleSource), base, encoded, strings.Repeat("0", 64)); !errors.Is(err, ErrMismatch) {
		t.Fatal("wrong plan approval was accepted")
	}
}

func TestPasswordsFollowActualLegacyProtocolAuthAndSwitches(t *testing.T) {
	raw := `users:
  - id: alice
    username: alice
    password: main-synthetic
    proxy_passwords: {ss: ss-synthetic, socks5: not-used-by-legacy}
    proxy_disabled: [http]
    enabled: true
proxies:
  - {id: socks, protocol: socks5, listen: "127.0.0.1:19481", enabled: true}
  - {id: http, protocol: http, listen: "127.0.0.1:19482", enabled: true}
  - {id: ss, protocol: shadowsocks, listen: "127.0.0.1:19483", enabled: true}
dns_resolver: {enabled: false}
`
	plan, _, _, _ := previewFixture(t, raw)
	cfg, _ := plan.ExportCandidate()
	user := cfg.Users["alice"]
	if user.Credentials["socks"].Secret != "main-synthetic" || user.Credentials["http"].Enabled || user.Credentials["shadowsocks"].Secret != "ss-synthetic" || user.Credentials["shadowsocks"].Method != "aes-256-gcm" {
		t.Fatal("password fallback, disable switch, or per-proxy SS default changed")
	}
}

func TestEnabledUnsupportedFeaturesAndTopologyBlockInsteadOfDisappearing(t *testing.T) {
	raw := simpleSource + `clients:
  - {name: B, addr: "peer.example:443", password: peer-private-value}
peers:
  B: {nested: true}
l2tp: {enabled: true, psk: vpn-private-value}
relay_admin_passthrough: true
rules:
  - {id: route-a, name: route-a, type: ip, targets: ["10.99.1.0/24"], exit_via: A/B, exit_paths: [C/B], exit_mode: aggregate, enabled: true, use_tun: true}
`
	plan, report, _, _ := previewFixture(t, raw)
	if len(report.Blockers) < 5 || !errors.Is(plan.RequireConfigApplicable(), ErrNotSupported) {
		t.Fatal("unsupported enabled behavior was presented as migrated")
	}
	private, err := EncodePrivate(plan)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	var doc planDocument
	if json.Unmarshal(private, &doc) != nil || !bytes.Equal(doc.Source, []byte(raw)) {
		t.Fatal("unsupported source values were discarded")
	}
	public, _ := json.Marshal(report)
	if bytes.Contains(public, []byte("peer-private-value")) || bytes.Contains(public, []byte("vpn-private-value")) {
		t.Fatal("blockers exposed credentials")
	}
}

func TestExplicitExclusionsCannotBypassUsageOrInvalidTarget(t *testing.T) {
	base := configstore.DefaultConfig()
	options := Options{TargetConfigPath: filepath.Join(t.TempDir(), "xtier.json"), Exclusions: map[string]string{"l2tp": "Administrator intentionally retires the old VPN"}}
	raw := []byte(simpleSource + "l2tp: {enabled: true, psk: private-test-psk}\n")
	plan, _, err := Preview(raw, base, options)
	if err != nil {
		t.Fatal(err)
	}
	if plan.RequireConfigApplicable() != nil || !errors.Is(plan.RequireApplicable(), ErrUsageAdoption) {
		t.Fatal("explicit VPN retirement incorrectly waived required usage adoption")
	}
	options.Exclusions["users[0].traffic_used"] = "This must not reset existing usage"
	plan, _, err = Preview(raw, base, options)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(plan.RequireConfigApplicable(), ErrNotSupported) {
		t.Fatal("unconsumed/bypass resolution was accepted")
	}
}
