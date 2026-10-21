package cli

import (
	"errors"
	"flag"
	"io"

	"github.com/FrankoonG/x-tier/internal/statebackup"
)

func isStateBackupCommand(args []string) bool {
	return len(args) >= 2 && args[0] == "local" && args[1] == "backup"
}
func runStateBackup(g globals, args []string, stdout, stderr io.Writer) int {
	invalid := func() int {
		return writeCommandError(g, stdout, stderr, commandError{"backup.arguments", errors.New("use --offline local backup export --password-file <file> --output <archive.age>; inspect/verify/restore --password-file <file> --file <archive.age> [--target-config <new-directory/config.json>]")})
	}
	if g.daemon || !g.offline {
		return writeCommandError(g, stdout, stderr, commandError{"backup.offline_required", errors.New("complete state backups require a local offline CLI; export and restore acquire exclusive daemon ownership")})
	}
	if len(args) < 3 || g.dryRun || g.revision >= 0 {
		return invalid()
	}
	action := args[2]
	flags := flag.NewFlagSet("backup "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	password := flags.String("password-file", "", "")
	output := flags.String("output", "", "")
	file := flags.String("file", "", "")
	target := flags.String("target-config", "", "")
	if flags.Parse(args[3:]) != nil || flags.NArg() != 0 || *password == "" {
		return invalid()
	}
	var result any
	var err error
	switch action {
	case "export":
		if *output == "" || *file != "" || *target != "" {
			return invalid()
		}
		result, err = statebackup.Export(g.ctx, g.configPath, *password, *output)
	case "inspect":
		if *file == "" || *output != "" || *target != "" {
			return invalid()
		}
		result, err = statebackup.Inspect(g.ctx, *file, *password)
	case "verify":
		if *file == "" || *output != "" || *target != "" {
			return invalid()
		}
		result, err = statebackup.Verify(g.ctx, *file, *password)
	case "restore":
		if *file == "" || *target == "" || *output != "" {
			return invalid()
		}
		result, err = statebackup.Restore(g.ctx, *file, *password, *target)
	default:
		return invalid()
	}
	if err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"backup.failed", err})
	}
	if err = writeOutput(g, stdout, map[string]any{"ok": true, "action": action, "backup": result}); err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"backup.output_failed", err})
	}
	return 0
}
