package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
)

func acceptBookEnrollment(g globals, manager *bookstore.Manager, args []string, now time.Time, out io.Writer) error {
	invalid := func() error {
		return commandError{"book.enrollment_arguments", errors.New("use local book enrollment accept <request-id> --result-file <saved-admission-result>; dry-run is not supported")}
	}
	if len(args) < 1 || g.dryRun {
		return invalid()
	}
	if g.revision < 0 {
		return commandError{"book.revision_required", errors.New("use --revision with the current books inventory revision")}
	}
	flags := flag.NewFlagSet("book enrollment accept", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	resultFile := flags.String("result-file", "", "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *resultFile == "" {
		return invalid()
	}
	raw, err := configstore.ReadProtectedFile(*resultFile, 192<<10)
	if err != nil {
		return commandError{"book.enrollment_result_file", errors.New("cannot read protected admission result")}
	}
	var saved bookstore.AdmissionReadback
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&saved) != nil || decoder.Decode(new(any)) != io.EOF || saved.RequestID != args[0] {
		return invalid()
	}
	decode := func(wire string, max int) ([]byte, error) {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(wire)
		if err != nil || len(raw) == 0 || len(raw) > max || base64.RawURLEncoding.EncodeToString(raw) != wire {
			return nil, invalid()
		}
		return raw, nil
	}
	invite, err := decode(saved.InviteWireBase64URL, bookstore.MaxDirectBootstrapInviteBytes)
	if err != nil {
		return err
	}
	member, err := decode(saved.MembershipWireBase64URL, bootstrapauth.MaxMembershipArtifactBytes)
	if err != nil {
		return err
	}
	proof, err := decode(saved.ProofWireBase64URL, bootstrapauth.MaxAdmissionProofBytes)
	if err != nil {
		return err
	}
	result, err := manager.AcceptJoinResultAtRevision(g.ctx, g.revision, args[0], invite, member, proof, now)
	if err != nil {
		return enrollmentCommandError(err)
	}
	if err = writeOutput(g, out, map[string]any{"ok": true, "book_installed": true, "result": result}); err != nil {
		return appliedCommandError{err: err}
	}
	return nil
}
