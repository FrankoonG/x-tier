package legacyimport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

const PlanVersion = 1

var ErrUsageAdoption = errors.New("legacyimport: exact legacy usage requires an atomic usage-ledger adoption")

// Options is PRIVATE review input. Keys name source field paths, not opaque
// source values. Exclusions require explicit administrator reasons and cannot
// bypass invalid data, target validation, or usage-ledger adoption.
type Options struct {
	TargetConfigPath    string            `json:"target_config_path"`
	IDs                 map[string]string `json:"ids,omitempty"`
	CertificateBindings map[string]string `json:"certificate_bindings,omitempty"`
	RouteBindings       map[string]string `json:"route_bindings,omitempty"`
	Exclusions          map[string]string `json:"exclusions,omitempty"`
}

type FieldChange struct {
	Field  string `json:"field"`
	Target string `json:"target,omitempty"`
	State  string `json:"state"`
	Code   string `json:"code"`
}
type Issue struct {
	Field string `json:"field"`
	Code  string `json:"code"`
}
type Counts struct {
	Users         int `json:"users"`
	Inbounds      int `json:"inbounds"`
	Rules         int `json:"rules"`
	RouteBindings int `json:"route_bindings"`
	UsageEntries  int `json:"usage_entries"`
}

// Report deliberately contains no source values, usernames, addresses, keys,
// certificate paths, raw errors or operator resolution text.
type Report struct {
	Version        int           `json:"version"`
	Status         string        `json:"status"`
	SourceSHA256   string        `json:"source_sha256"`
	PlanSHA256     string        `json:"plan_sha256"`
	TargetRevision int64         `json:"target_revision"`
	Counts         Counts        `json:"counts"`
	Fields         []FieldChange `json:"fields"`
	Warnings       []Issue       `json:"warnings"`
	Blockers       []Issue       `json:"blockers"`
}

type planDocument struct {
	Version        int                `json:"version"`
	SourceSchema   string             `json:"source_schema"`
	Source         []byte             `json:"source"`
	SourceSHA256   string             `json:"source_sha256"`
	TargetRevision int64              `json:"target_revision"`
	TargetSHA256   string             `json:"target_sha256"`
	Options        Options            `json:"options"`
	Candidate      configstore.Config `json:"candidate"`
	ImportUsage    map[string]int64   `json:"import_usage"`
	Report         Report             `json:"report"`
}
type Plan struct{ document planDocument }

func (*Plan) String() string               { return "[REDACTED private migration plan]" }
func (*Plan) GoString() string             { return "[REDACTED private migration plan]" }
func (*Plan) MarshalJSON() ([]byte, error) { return nil, ErrPlan }

type NotSupportedError struct{ Issues []Issue }

func (NotSupportedError) Error() string { return ErrNotSupported.Error() }
func (NotSupportedError) Unwrap() error { return ErrNotSupported }

func hash(raw []byte) string  { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func encode(value any) []byte { raw, _ := json.Marshal(value); return raw }

func cloneConfig(cfg configstore.Config) (configstore.Config, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return configstore.Config{}, ErrPlan
	}
	defer clear(raw)
	var cloned configstore.Config
	if json.Unmarshal(raw, &cloned) != nil {
		return configstore.Config{}, ErrPlan
	}
	return cloned, nil
}

func (p *Plan) ExportCandidate() (configstore.Config, error) {
	if p == nil {
		return configstore.Config{}, ErrPlan
	}
	return cloneConfig(p.document.Candidate)
}
func (p *Plan) UsageSeed() (map[string]uint64, error) {
	if p == nil {
		return nil, ErrPlan
	}
	result := make(map[string]uint64, len(p.document.ImportUsage))
	for id, value := range p.document.ImportUsage {
		if value < 0 || uint64(value) > configstore.MaxUserNumeric {
			return nil, ErrNotSupported
		}
		result[id] = uint64(value)
	}
	return result, nil
}
func (p *Plan) TargetConfigPath() string {
	if p == nil {
		return ""
	}
	return p.document.Options.TargetConfigPath
}
func (p *Plan) PublicReport() Report {
	if p == nil {
		return Report{Status: "blocked"}
	}
	report := p.document.Report
	report.Fields = slices.Clone(report.Fields)
	report.Warnings = slices.Clone(report.Warnings)
	report.Blockers = slices.Clone(report.Blockers)
	return report
}

// RequireConfigApplicable separates unsupported conversions from the parent
// transaction's mandatory ledger-adoption step. It does not authorize Apply.
func (p *Plan) RequireConfigApplicable() error {
	if p == nil {
		return ErrPlan
	}
	var unsupported []Issue
	for _, issue := range p.document.Report.Blockers {
		if issue.Code != "usage_adoption_required" {
			unsupported = append(unsupported, issue)
		}
	}
	if len(unsupported) != 0 {
		return NotSupportedError{Issues: unsupported}
	}
	if configstore.Validate(p.document.Candidate) != nil {
		return ErrPlan
	}
	return nil
}
func (p *Plan) RequireApplicable() error {
	if err := p.RequireConfigApplicable(); err != nil {
		return err
	}
	for _, issue := range p.document.Report.Blockers {
		if issue.Code == "usage_adoption_required" {
			return errors.Join(ErrNotSupported, ErrUsageAdoption)
		}
	}
	return nil
}

func EncodePrivate(plan *Plan) ([]byte, error) {
	if plan == nil {
		return nil, ErrPlan
	}
	raw, err := json.Marshal(plan.document)
	if err != nil || len(raw) > MaxPlanBytes {
		return nil, ErrPlan
	}
	return append(raw, '\n'), nil
}

func planHash(document planDocument) string {
	document.Report.PlanSHA256 = ""
	raw := encode(document)
	defer clear(raw)
	return hash(raw)
}

// ValidateExactPlan requires the independently approved preview hash. Merely
// editing a private draft and recomputing a checksum cannot replace that value.
// The caller must reread source and current target under its Apply transaction,
// compare TargetConfigPath with the pinned store, back up, then commit via CAS.
func ValidateExactPlan(source []byte, current configstore.Config, encoded []byte, approvedPlanSHA256 string) (*Plan, Report, error) {
	if len(encoded) == 0 || len(encoded) > MaxPlanBytes || len(approvedPlanSHA256) != 64 || strings.ToLower(approvedPlanSHA256) != approvedPlanSHA256 || configstore.ValidateJSONObject(encoded) != nil {
		return nil, Report{}, ErrPlan
	}
	if _, err := hex.DecodeString(approvedPlanSHA256); err != nil {
		return nil, Report{}, ErrPlan
	}
	var document planDocument
	if strictJSON(encoded, &document) != nil || document.Version != PlanVersion || document.SourceSchema != "hy2scale-persisted-app-v1" {
		return nil, Report{}, ErrPlan
	}
	target, err := configstore.ContentDigest(current)
	if err != nil || document.SourceSHA256 != hash(source) || !bytes.Equal(document.Source, source) || document.TargetRevision != current.Revision || document.TargetSHA256 != hex.EncodeToString(target[:]) || document.Report.PlanSHA256 != approvedPlanSHA256 || planHash(document) != approvedPlanSHA256 {
		return nil, Report{}, ErrMismatch
	}
	rebuilt, report, err := Preview(source, current, document.Options)
	if err != nil {
		return nil, Report{}, err
	}
	if report.PlanSHA256 != approvedPlanSHA256 {
		return nil, Report{}, ErrMismatch
	}
	return rebuilt, report, nil
}

func validateOptions(options Options) error {
	if !filepath.IsAbs(options.TargetConfigPath) || filepath.Clean(options.TargetConfigPath) != options.TargetConfigPath {
		return ErrPlan
	}
	for _, mapping := range []map[string]string{options.IDs, options.CertificateBindings, options.RouteBindings} {
		for key, value := range mapping {
			if key == "" || !configstore.ValidInboundID(value) {
				return ErrPlan
			}
		}
	}
	for key, reason := range options.Exclusions {
		if key == "" || reason == "" || len(reason) > 1024 || strings.TrimSpace(reason) != reason || strings.ContainsAny(reason, "\x00\r\n") {
			return ErrPlan
		}
	}
	return nil
}
