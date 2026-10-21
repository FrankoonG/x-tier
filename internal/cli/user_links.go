package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"path/filepath"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/userlinks"
)

// Called by localUser's "share" branch with args beginning at the user ID.
func localUserShare(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"user.share_arguments", errors.New("use user share <id> --inbound <id> --server <host> --port <port> --format url|client-json --output-file <absolute-private-file>")}
	}
	if len(args) < 2 {
		return invalid()
	}
	flags := flag.NewFlagSet("user share", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	inbound := flags.String("inbound", "", "")
	host := flags.String("server", "", "")
	port := flags.Uint("port", 0, "")
	format := flags.String("format", "url", "")
	output := flags.String("output-file", "", "")
	mixed := flags.String("mixed-client", "", "")
	name := flags.String("name", "", "")
	serverName := flags.String("server-name", "", "")
	fingerprint := flags.String("fingerprint", "", "")
	publicKey := flags.String("reality-public-key", "", "")
	shortID := flags.String("reality-short-id", "", "")
	certificate := flags.String("trust-certificate-file", "", "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *inbound == "" || *host == "" || *port == 0 || *port > 65535 || !secretExportPath(*output) {
		return invalid()
	}
	cfg, err := loadConfig(g)
	if err != nil {
		return err
	}
	endpoint := userlinks.Endpoint{Host: *host, Port: uint16(*port), MixedClient: *mixed, Name: *name, ServerName: *serverName, Fingerprint: *fingerprint, RealityPublicKey: *publicKey, RealityShortID: *shortID}
	if *certificate != "" {
		endpoint.RootCertificatePEM, err = configstore.ReadProtectedFile(*certificate, 64<<10)
		if err != nil {
			return commandError{"user.share_file", errors.New("cannot read protected public trust certificate")}
		}
		defer clear(endpoint.RootCertificatePEM)
	}
	payload, err := userlinks.Export(cfg, args[0], *inbound, endpoint, userlinks.Format(*format))
	if err != nil {
		return userLinkError(err)
	}
	defer clear(payload)
	return writeUserSecretExport(g, out, *output, payload, map[string]any{"user_id": args[0], "inbound_id": *inbound, "format": *format, "kind": "user-share"})
}

// Import produces a disabled User JSON draft. Applying it is a separate,
// revision-checked user put operation; this helper never calls mutate.
func localUserImport(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"user.import_arguments", errors.New("use user import <new-id> --file <private-link-file> --inbound <id> --protocol <protocol> --username <name> --output-file <absolute-private-draft>")}
	}
	if len(args) < 2 {
		return invalid()
	}
	flags := flag.NewFlagSet("user import", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	source := flags.String("file", "", "")
	inbound := flags.String("inbound", "", "")
	protocol := flags.String("protocol", "", "")
	username := flags.String("username", "", "")
	output := flags.String("output-file", "", "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *source == "" || *inbound == "" || *protocol == "" || !secretExportPath(*output) {
		return invalid()
	}
	raw, err := configstore.ReadProtectedFile(*source, userlinks.MaxBytes)
	if err != nil {
		return commandError{"user.import_file", errors.New("cannot read protected share document")}
	}
	defer clear(raw)
	draft, err := userlinks.Parse(raw, userlinks.MaxBytes)
	if err != nil {
		return userLinkError(err)
	}
	cfg, err := loadConfig(g)
	if err != nil {
		return err
	}
	user, err := userlinks.Import(cfg, draft, userlinks.ImportOptions{UserID: args[0], InboundID: *inbound, ExpectedProtocol: *protocol, Username: *username})
	if err != nil {
		return userLinkError(err)
	}
	payload, err := json.MarshalIndent(user, "", "  ")
	if err != nil {
		return userLinkError(userlinks.ErrInvalid)
	}
	payload = append(payload, '\n')
	defer clear(payload)
	return writeUserSecretExport(g, out, *output, payload, map[string]any{"user_id": args[0], "inbound_id": *inbound, "protocol": *protocol, "kind": "user-import-draft", "enabled": false, "applied": false})
}

func secretExportPath(path string) bool {
	return path != "" && filepath.IsAbs(path) && filepath.Clean(path) == path
}

func writeUserSecretExport(g globals, out io.Writer, path string, payload []byte, metadata map[string]any) error {
	if !secretExportPath(path) {
		return userLinkError(userlinks.ErrInvalid)
	}
	if !g.dryRun {
		if err := statestore.WriteSecretExportExclusive(path, payload); err != nil {
			return commandError{"user.export_file", errors.New("cannot exclusively create a private export; choose an absent file in a protected directory")}
		}
	}
	digest := sha256.Sum256(payload)
	metadata["ok"], metadata["dry_run"] = true, g.dryRun
	metadata["path"], metadata["bytes"], metadata["sha256"] = path, len(payload), hex.EncodeToString(digest[:])
	metadata["file_configured"] = !g.dryRun
	return writeOutput(g, out, metadata)
}

func userLinkError(err error) error {
	switch {
	case errors.Is(err, userlinks.ErrUnavailable):
		return commandError{"user.share_unavailable", errors.New("user, inbound assignment or protocol credential is unavailable")}
	case errors.Is(err, userlinks.ErrUnsupported):
		return commandError{"user.share_unsupported", errors.New("selected format cannot represent these parameters; use client-json where supported or keep the original native configuration")}
	case errors.Is(err, userlinks.ErrMismatch):
		return commandError{"user.import_mismatch", errors.New("share credentials or transport do not match the selected managed inbound")}
	case errors.Is(err, userlinks.ErrExists):
		return commandError{"user.import_exists", errors.New("import requires a new user ID")}
	default:
		return commandError{"user.share_invalid", errors.New("share document or export arguments are invalid")}
	}
}
