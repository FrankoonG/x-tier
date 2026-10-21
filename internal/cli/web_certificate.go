package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/maintenancelease"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func isWebCertificateCommand(args []string) bool {
	return len(args) >= 2 && args[0] == "web" && args[1] == "certificate"
}

type webCertificateOptions struct {
	action, id, name, certificateFile, privateKeyFile string
	hosts                                             []string
	days                                              int
	panel, explicitHosts, replace                     bool
}

var errWebCertificateReferences = errors.New("certificate references are unavailable")

func parseWebCertificateOptions(args []string) (webCertificateOptions, error) {
	var options webCertificateOptions
	if !isWebCertificateCommand(args) || len(args) < 3 {
		return options, statestore.ErrTLSInvalid
	}
	options.action = args[2]
	flags := flag.NewFlagSet("web certificate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var hosts string
	switch options.action {
	case "generate", "import":
		flags.StringVar(&options.id, "id", "", "")
		flags.StringVar(&options.name, "name", "", "")
		flags.StringVar(&hosts, "hosts", "", "")
		flags.BoolVar(&options.panel, "panel", false, "")
		flags.BoolVar(&options.replace, "replace", false, "")
		if options.action == "generate" {
			flags.IntVar(&options.days, "days", 365, "")
		} else {
			flags.StringVar(&options.certificateFile, "certificate-file", "", "")
			flags.StringVar(&options.privateKeyFile, "private-key-file", "", "")
		}
	case "bind":
		flags.StringVar(&options.id, "id", "", "")
		flags.StringVar(&hosts, "hosts", "", "")
		options.panel = true
	case "list":
	default:
		return options, statestore.ErrTLSInvalid
	}
	if flags.Parse(args[3:]) != nil || flags.NArg() != 0 {
		return options, statestore.ErrTLSInvalid
	}
	flags.Visit(func(value *flag.Flag) {
		if value.Name == "hosts" {
			options.explicitHosts = true
		}
	})
	if options.action == "list" {
		return options, nil
	}
	if !statestore.ValidTLSID(options.id) {
		return options, statestore.ErrTLSInvalid
	}
	if options.action == "generate" || options.action == "import" {
		if options.name == "" || len(options.name) > 128 {
			return options, statestore.ErrTLSInvalid
		}
	}
	if options.action == "generate" && (!options.explicitHosts || options.days < 1 || options.days > 825) {
		return options, statestore.ErrTLSInvalid
	}
	if options.action == "import" && (options.certificateFile == "" || (options.explicitHosts && !options.panel)) {
		return options, statestore.ErrTLSInvalid
	}
	if options.explicitHosts {
		raw := strings.Split(hosts, ",")
		for index := range raw {
			raw[index] = strings.TrimSpace(raw[index])
		}
		var err error
		options.hosts, err = statestore.NormalizeTLSHosts(raw)
		if err != nil {
			return options, statestore.ErrTLSInvalid
		}
	}
	return options, nil
}

func runWebCertificateCommand(g globals, args []string, stdout, stderr io.Writer) int {
	fail := func(code, message string) int {
		return writeCommandError(g, stdout, stderr, commandError{code, errors.New(message)})
	}
	if g.daemon {
		return fail("web.certificate_local_only", "certificate recovery is only available to the local CLI")
	}
	if !g.offline {
		return fail("web.certificate_requires_offline", "certificate recovery requires --offline and a stopped daemon")
	}
	if g.dryRun || g.revision >= 0 {
		return fail("web.certificate_flags_invalid", "offline certificate commands do not accept --dry-run or --revision")
	}
	options, err := parseWebCertificateOptions(args)
	if err != nil {
		// Unknown flags and parser errors may contain mistaken PEM/secret input.
		return fail("web.certificate_flags_invalid", "use web certificate generate, import, bind or list with their documented options")
	}
	lease, err := maintenancelease.Acquire(g.configPath)
	if err != nil {
		return fail("web.certificate_lease_unavailable", "stop the daemon before changing its certificates locally")
	}
	defer lease.Close()

	var record statestore.TLSCertificateRecord
	switch options.action {
	case "generate":
		record, err = statestore.GenerateTLSCertificate(options.id, options.name, options.hosts, options.days)
	case "import":
		var certificate, key []byte
		certificate, err = readWebCertificateFile(options.certificateFile, 64<<10)
		if err == nil && options.privateKeyFile != "" {
			key, err = readWebCertificateFile(options.privateKeyFile, 16<<10)
		}
		if err == nil {
			record = statestore.TLSCertificateRecord{
				ID: options.id, Name: options.name, CertificatePEM: string(certificate), PrivateKeyPEM: string(key),
			}
			err = statestore.ValidateTLSCertificate(record)
		}
		clear(certificate)
		clear(key)
	}
	defer func() { record.PrivateKeyPEM = "" }()
	if err != nil {
		return fail("web.certificate_invalid", "check the certificate, matching private key, host names and validity")
	}

	var inventory *statestore.TLSInventory
	var current, lastGood configstore.Config
	bootstrapCreated := false
	err = configstore.WithStoreLock(lease.Store(), func() error {
		// Preserve ConfigLock -> TLS inventory mutex ordering. No TLS helper may
		// acquire the config lock from inside the inventory mutation callback.
		var readErr error
		current, readErr = configstore.LoadStoreExisting(lease.Store())
		if readErr != nil {
			return errWebCertificateReferences
		}
		lastGood, readErr = configstore.LoadStoreLastKnownGood(lease.Store())
		if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
			return errWebCertificateReferences
		}
		inventory, readErr = lease.Store().ReadTLSInventory()
		if readErr != nil {
			return readErr // An enrolled but missing/corrupt inventory is never recreated.
		}
		references, readErr := webCertificateReferences(current, lastGood, inventory)
		if readErr != nil {
			return readErr
		}
		if inventory == nil {
			if options.action == "bind" || options.action == "list" || options.replace {
				return statestore.ErrTLSUnknown
			}
			if options.id == "panel-default" {
				return statestore.ErrTLSExists
			}
			hosts := []string{"localhost", "127.0.0.1", "::1"}
			if options.panel && options.explicitHosts {
				hosts = options.hosts
			}
			// Validate the requested first binding before creating bootstrap state.
			if options.panel {
				if _, readErr = statestore.TLSRecordForServer(record, hosts); readErr != nil {
					return readErr
				}
			}
			if readErr = lease.Store().EnsurePanelTLS(hosts, hosts); readErr != nil {
				return readErr
			}
			bootstrapCreated = true
			inventory, readErr = lease.Store().ReadTLSInventory()
			if readErr != nil || inventory == nil {
				return statestore.ErrTLSUnavailable
			}
		}
		if options.action == "list" {
			return nil
		}
		inventory, readErr = lease.Store().UpdateTLSInventory(inventory.Revision, false, func(next *statestore.TLSInventory) error {
			if options.panel && options.explicitHosts {
				next.PanelHosts = append([]string(nil), options.hosts...)
			}
			if options.action == "generate" || options.action == "import" {
				if options.replace {
					if _, exists := next.Certificates[record.ID]; !exists {
						return statestore.ErrTLSUnknown
					}
					if err := validateWebCertificateReplacement(record, current, lastGood, next); err != nil {
						return err
					}
					next.Certificates[record.ID] = record
				} else if err := next.AddCertificate(record); err != nil {
					return err
				}
			}
			if options.panel {
				if err := next.BindPanel(options.id); err != nil {
					return err
				}
			}
			// Only an explicitly replaced ID may change. Offline renewal validates
			// its new record against every current and last-known-good usage first.
			for id, original := range references {
				if options.replace && id == options.id {
					continue
				}
				if next.Certificates[id] != original {
					return errWebCertificateReferences
				}
			}
			return nil
		})
		return readErr
	})
	if err != nil {
		return writeWebCertificateError(g, stdout, stderr, err, bootstrapCreated)
	}
	view, err := webCertificateOutput(inventory, current, lastGood)
	if err != nil {
		return fail("web.certificate_output_failed", "certificate state is saved, but public metadata could not be read; inspect it before retrying")
	}
	if g.json {
		err = json.NewEncoder(stdout).Encode(map[string]any{
			"ok": true, "revision": inventory.Revision, "certificates": view,
			"panel_certificate_id": inventory.Bindings["panel"], "panel_hosts": inventory.PanelHosts,
			"bootstrap_created": bootstrapCreated,
			"replaced":          options.replace,
		})
	} else {
		_, err = fmt.Fprintf(stdout, "Certificate inventory revision %d. Panel: %s.\n", inventory.Revision, inventory.Bindings["panel"])
		for _, certificate := range view {
			if err != nil {
				break
			}
			_, err = fmt.Fprintf(stdout, "%s\t%s\texpires %s\n", certificate.ID, strings.Join(certificate.Domains, ","), certificate.NotAfter.Format(time.RFC3339))
		}
	}
	if err != nil {
		return fail("web.certificate_output_failed", "certificate state is saved, but confirmation output failed; do not repeat the change")
	}
	return 0
}

// Replacement is an explicit offline recovery capability, never an inventory
// upsert. The maintenance lease excludes the daemon, and ConfigLock is held
// while both configuration snapshots and the inventory are validated.
func validateWebCertificateReplacement(record statestore.TLSCertificateRecord, current, lastGood configstore.Config, inventory *statestore.TLSInventory) error {
	if err := statestore.ValidateTLSCertificate(record); err != nil {
		return err
	}
	if inventory.Bindings["panel"] == record.ID {
		if _, err := statestore.TLSRecordForServer(record, inventory.PanelHosts); err != nil {
			return statestore.ErrTLSInvalid
		}
	}
	certificate, key := []byte(record.CertificatePEM), []byte(record.PrivateKeyPEM)
	defer clear(key)
	for _, cfg := range []configstore.Config{current, lastGood} {
		for _, inbound := range cfg.NodeInbound {
			if inbound.CertificateID == record.ID {
				if err := configstore.ValidateServerCertificate(certificate, key, time.Now()); err != nil {
					return statestore.ErrTLSInvalid
				}
			}
		}
		for _, profile := range cfg.XrayProfiles {
			if profile.VLESS != nil && profile.VLESS.CACertificateID == record.ID {
				if err := configstore.ValidateTrustCertificates(certificate, time.Now()); err != nil {
					return statestore.ErrTLSInvalid
				}
			}
		}
	}
	return nil
}

func readWebCertificateFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, statestore.ErrTLSInvalid
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, statestore.ErrTLSInvalid
	}
	payload, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(payload) == 0 || int64(len(payload)) > limit {
		clear(payload)
		return nil, statestore.ErrTLSInvalid
	}
	return payload, nil
}

// Capture only references that must survive this add/rebind operation. Do not
// revalidate their wall-clock validity: an expired protocol record may itself
// be why the operator first needs to add a replacement while the daemon is off.
func webCertificateReferences(current, lastGood configstore.Config, inventory *statestore.TLSInventory) (map[string]statestore.TLSCertificateRecord, error) {
	result := map[string]statestore.TLSCertificateRecord{}
	for _, cfg := range []configstore.Config{current, lastGood} {
		ids := []string{}
		for _, inbound := range cfg.NodeInbound {
			if inbound.CertificateID != "" {
				ids = append(ids, inbound.CertificateID)
			}
		}
		for _, profile := range cfg.XrayProfiles {
			if profile.VLESS != nil && profile.VLESS.CACertificateID != "" {
				ids = append(ids, profile.VLESS.CACertificateID)
			}
		}
		for _, id := range ids {
			if inventory == nil || !statestore.ValidTLSID(id) {
				return nil, errWebCertificateReferences
			}
			record, exists := inventory.Certificates[id]
			if !exists {
				return nil, errWebCertificateReferences
			}
			result[id] = record
		}
	}
	return result, nil
}

// Deliberately no PEM fields: even PublicTLSCertificate includes certificate
// PEM, whereas terminal recovery only needs names, identity and expiry.
type webCertificatePublic struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Domains           []string  `json:"domains"`
	Issuer            string    `json:"issuer"`
	NotAfter          time.Time `json:"not_after"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	HasPrivateKey     bool      `json:"has_private_key"`
	InUseBy           []string  `json:"in_use_by"`
}

func webCertificateOutput(inventory *statestore.TLSInventory, current, lastGood configstore.Config) ([]webCertificatePublic, error) {
	result := make([]webCertificatePublic, 0, len(inventory.Certificates))
	for id, record := range inventory.Certificates {
		metadata, err := statestore.TLSCertificateMetadata(record)
		if err != nil {
			return nil, err
		}
		usages := configstore.CertificateReferences(current, id)
		if inventory.Bindings["panel"] == id {
			usages = append(usages, "panel")
		}
		for _, reference := range configstore.CertificateReferences(lastGood, id) {
			usages = append(usages, "last-known-good:"+reference)
		}
		sort.Strings(usages)
		result = append(result, webCertificatePublic{ID: id, Name: metadata.Name, Domains: metadata.Domains,
			Issuer: metadata.Issuer, NotAfter: metadata.NotAfter, FingerprintSHA256: metadata.FingerprintSHA256,
			HasPrivateKey: metadata.HasPrivateKey, InUseBy: usages})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func writeWebCertificateError(g globals, stdout, stderr io.Writer, err error, bootstrapCreated bool) int {
	code, message := "web.certificate_unavailable", "certificate inventory is unavailable; preserve existing state for diagnosis"
	switch {
	case errors.Is(err, statestore.ErrCommitOutcomeUnknown):
		code, message = "web.certificate_commit_uncertain", "the certificate inventory may have changed; list and verify it before retrying; do not automatically repeat the operation"
	case errors.Is(err, errWebCertificateReferences):
		code, message = "web.certificate_references_unavailable", "current or last-known-good certificate references could not be verified"
	case errors.Is(err, statestore.ErrTLSExists):
		code, message = "web.certificate_exists", "that certificate ID already exists or is reserved for bootstrap; choose a new ID or use --replace for explicit offline renewal of an existing ID"
	case errors.Is(err, statestore.ErrTLSUnknown):
		code, message = "web.certificate_unknown", "the certificate inventory or requested ID does not exist; generate or import a certificate first"
	case errors.Is(err, statestore.ErrTLSInvalid):
		code, message = "web.certificate_invalid", "the certificate must be current and satisfy every current and last-known-good usage, including a matching server key and all panel hosts when required"
	case errors.Is(err, statestore.ErrTLSRevisionConflict):
		code, message = "web.certificate_revision_conflict", "certificate inventory changed; list and verify it before retrying"
	}
	if bootstrapCreated {
		message += "; bootstrap inventory was initialized before this failure"
	}
	return writeCommandError(g, stdout, stderr, commandError{code, errors.New(message)})
}
