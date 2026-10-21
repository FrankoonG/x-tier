package cli

import (
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
)

func localBookAuth(g globals, manager *bookstore.Manager, args []string, now time.Time, out io.Writer) error {
	invalid := func() error {
		return commandError{"book.auth_arguments", errors.New("use local book auth show <book-id> [--node <node-id>] [--inbound <id>], publish <book-id> --file <public-inbound.json> --lifetime <duration>, or rotate <book-id> --inbound <id> --lifetime <duration>")}
	}
	if len(args) < 2 {
		return invalid()
	}
	action, book := args[0], args[1]
	flags := flag.NewFlagSet("book auth "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file, lifetime, inbound, node string
	switch action {
	case "show":
		flags.StringVar(&node, "node", "", "")
		flags.StringVar(&inbound, "inbound", "", "")
	case "publish":
		flags.StringVar(&file, "file", "", "")
		flags.StringVar(&lifetime, "lifetime", "", "")
	case "rotate":
		flags.StringVar(&inbound, "inbound", "", "")
		flags.StringVar(&lifetime, "lifetime", "", "")
	default:
		return invalid()
	}
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 {
		return invalid()
	}
	if action == "show" {
		if node != "" {
			if _, err := identity.ParseNodeID(node); err != nil {
				return invalid()
			}
		}
		if inbound != "" && !configstore.ValidInboundID(inbound) {
			return invalid()
		}
		view, err := manager.Directory(g.ctx, book, now)
		if err != nil {
			return directoryCommandError(err)
		}
		records := []bookstore.DirectoryRecordView{}
		for _, record := range view.Records {
			if record.Head.Kind != addressbook.InboundAdvertisement || node != "" && record.NodeID.String() != node {
				continue
			}
			if inbound != "" && (record.Advertisement == nil || record.Advertisement.ResourceID != inbound) {
				continue
			}
			records = append(records, record)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "revision": view.InventoryRevision, "inbounds": records})
	}
	if g.revision < 0 {
		return commandError{"book.revision_required", errors.New("use --revision with the current books revision")}
	}
	seconds, err := bookDuration(lifetime)
	if err != nil || seconds < 1 || seconds > bookstore.MaxPresenceLifetimeSeconds {
		return invalid()
	}
	var result bookstore.DirectoryResult
	if action == "rotate" {
		if inbound == "" {
			return invalid()
		}
		result, err = manager.RotateInboundAuth(g.ctx, g.revision, book, inbound, seconds, now, g.dryRun)
	} else {
		if file == "" {
			return invalid()
		}
		raw, readErr := configstore.ReadProtectedFile(file, 16<<10)
		if readErr != nil {
			return commandError{"book.auth_file", errors.New("cannot read protected public inbound input")}
		}
		defer clear(raw)
		var publication bookstore.InboundPublication
		if bookstore.DecodeGovernanceJSON(raw, &publication) != nil {
			return commandError{"book.auth_invalid", errors.New("input must contain only supported public inbound properties")}
		}
		result, err = manager.PublishInbound(g.ctx, g.revision, book, publication, seconds, now, g.dryRun)
	}
	if err != nil {
		return directoryCommandError(err)
	}
	return writeDirectoryResult(g, out, result)
}
