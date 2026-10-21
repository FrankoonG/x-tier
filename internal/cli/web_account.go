package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/FrankoonG/x-tier/internal/maintenancelease"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func isWebAccountSet(args []string) bool {
	return len(args) >= 3 && args[0] == "web" && args[1] == "account" && args[2] == "set"
}

func runWebAccountSet(g globals, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(code, message string) int {
		return writeCommandError(g, stdout, stderr, commandError{code, errors.New(message)})
	}
	if g.daemon {
		return fail("web.account_local_only", "account recovery is only available to the local CLI")
	}
	if !g.offline {
		return fail("web.account_requires_offline", "account setup or recovery requires --offline and a stopped daemon")
	}
	if g.dryRun || g.revision >= 0 {
		return fail("web.account_flags_invalid", "account setup does not accept --dry-run or --revision")
	}
	flags := flag.NewFlagSet("web account set", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	username := flags.String("username", "", "")
	passwordStdin := flags.Bool("password-stdin", false, "")
	if err := flags.Parse(args[3:]); err != nil || flags.NArg() != 0 || !*passwordStdin {
		// Never echo an unknown flag: it may be a mistaken --password=<secret>.
		return fail("web.account_flags_invalid", "use --username NAME --password-stdin")
	}
	lease, err := maintenancelease.Acquire(g.configPath)
	if err != nil {
		return fail("web.account_lease_unavailable", "stop the daemon before changing its account locally")
	}
	defer lease.Close()
	payload, err := io.ReadAll(io.LimitReader(stdin, 75))
	if err != nil {
		return fail("web.account_password_unavailable", "could not read the password from standard input")
	}
	defer clear(payload)
	// Accept a single trailing line ending from a pipe, preserve all spaces.
	payload = bytes.TrimSuffix(payload, []byte("\n"))
	payload = bytes.TrimSuffix(payload, []byte("\r"))
	if statestore.ValidateWebAccountInput(*username, string(payload)) != nil {
		return fail("web.account_invalid", "use a valid username and a password of 12–72 UTF-8 bytes")
	}
	account, err := statestore.NewWebAccount(*username, string(payload))
	if err != nil {
		return fail("web.account_unavailable", "could not prepare the account")
	}
	if err = lease.Store().ReplaceWebAccount(account); err != nil {
		if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
			return fail("web.account_commit_uncertain", "the account may have changed; verify it before retrying recovery")
		}
		return fail("web.account_unavailable", "could not save the account")
	}
	if g.json {
		err = json.NewEncoder(stdout).Encode(map[string]any{"ok": true, "username": *username})
	} else {
		_, err = fmt.Fprintln(stdout, "Web account saved. Start the daemon and sign in.")
	}
	if err != nil {
		return fail("web.account_output_failed", "the account was saved, but confirmation output failed")
	}
	return 0
}
