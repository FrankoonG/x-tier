package forwarding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

type NFTOptions struct{ NFTPath, ConntrackPath string }
type commandResult struct {
	output []byte
	err    error
}
type commandRunner func(context.Context, string, []string, []byte) commandResult
type nftDriver struct {
	nft, conntrack string
	run            commandRunner
	hostCheck      func(context.Context, KernelLease) error
}

// NewNFTDriver only constructs an adapter. No command executes until Check or
// a lease mutation. Unsupported platforms return an explicit capability error.
func NewNFTDriver(options NFTOptions) (KernelDriver, error) {
	if err := nativeKernelPlatform(); err != nil {
		return nil, err
	}
	resolve := func(name, path string) (string, error) {
		if path == "" {
			return exec.LookPath(name)
		}
		if !filepath.IsAbs(path) {
			return "", ErrInvalid
		}
		return path, nil
	}
	nft, err := resolve("nft", options.NFTPath)
	if err != nil {
		return nil, &UnsupportedError{"nft_binary"}
	}
	conntrack, err := resolve("conntrack", options.ConntrackPath)
	if err != nil {
		return nil, &UnsupportedError{"conntrack_binary"}
	}
	return &nftDriver{nft: nft, conntrack: conntrack, run: runBoundedCommand, hostCheck: nativeKernelHostCheck}, nil
}

type boundedOutput struct {
	mu       sync.Mutex
	buffer   bytes.Buffer
	max      int
	cancel   context.CancelFunc
	overflow bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(p) > w.max-w.buffer.Len() {
		w.overflow = true
		w.cancel()
		return 0, ErrCapacity
	}
	return w.buffer.Write(p)
}
func runBoundedCommand(ctx context.Context, binary string, args []string, input []byte) commandResult {
	operation, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	output := &boundedOutput{max: 2 << 20, cancel: cancel}
	diagnostics := &boundedOutput{max: 16 << 10, cancel: cancel}
	command := exec.CommandContext(operation, binary, args...)
	command.Stdin = bytes.NewReader(input)
	command.Stdout = output
	command.Stderr = diagnostics
	command.Env = append(os.Environ(), "LC_ALL=C")
	command.WaitDelay = OperationTimeout
	err := command.Run()
	if output.overflow || diagnostics.overflow {
		return commandResult{err: ErrCapacity}
	}
	if err != nil {
		return commandResult{output: output.buffer.Bytes(), err: errors.Join(ErrUnsupported, operation.Err())}
	}
	return commandResult{output: output.buffer.Bytes()}
}

type nftEnvelope struct {
	Objects []map[string]json.RawMessage `json:"nftables"`
}
type nftTable struct {
	Family  string `json:"family"`
	Name    string `json:"name"`
	Handle  uint64 `json:"handle"`
	Comment string `json:"comment"`
}

func parseNFT(raw []byte) (nftEnvelope, error) {
	var envelope nftEnvelope
	d := json.NewDecoder(bytes.NewReader(raw))
	if len(raw) > 2<<20 || d.Decode(&envelope) != nil || d.Decode(new(any)) != io.EOF || envelope.Objects == nil {
		return envelope, ErrOwnership
	}
	return envelope, nil
}
func (d *nftDriver) inspect(ctx context.Context, k KernelLease) (nftTable, bool, error) {
	table, exists, err := d.findTable(ctx, k.Family, k.Table)
	if err != nil || !exists {
		return table, exists, err
	}
	if table.Comment != k.Ownership || table.Handle == 0 {
		return table, true, ErrOwnership
	}
	return table, true, nil
}

// findTable looks a table up by family and name, with its comment.
func (d *nftDriver) findTable(ctx context.Context, family, name string) (nftTable, bool, error) {
	result := d.run(ctx, d.nft, []string{"--json", "list", "tables"}, nil)
	if result.err != nil {
		return nftTable{}, false, result.err
	}
	envelope, err := parseNFT(result.output)
	if err != nil {
		return nftTable{}, false, err
	}
	for _, object := range envelope.Objects {
		if raw, ok := object["table"]; ok {
			var table nftTable
			if json.Unmarshal(raw, &table) != nil {
				return table, false, ErrOwnership
			}
			if table.Family == family && table.Name == name {
				if table.Comment == "" {
					// nftables before 1.0.6 leaves table comments out of
					// its JSON; read the one of this table from its text.
					table.Comment = d.textComment(ctx, family, name)
				}
				return table, true, nil
			}
		}
	}
	return nftTable{}, false, nil
}

// textComment returns a table's own comment from `nft list table`, or ""
// when there is none or the listing fails. The table comment is the line
// that holds only the comment statement, one level inside the table; rule
// comments trail their rules and never match. Family and name are
// validated before any lease reaches the driver, and the comment this owner
// writes is plain hex, so no quoting is involved.
func (d *nftDriver) textComment(ctx context.Context, family, name string) string {
	result := d.run(ctx, d.nft, []string{"list", "table", family, name}, nil)
	if result.err != nil {
		return ""
	}
	header := "table " + family + " " + name + " {"
	lines := strings.Split(strings.ReplaceAll(string(result.output), "\r\n", "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != header {
		return ""
	}
	for _, line := range lines[1:] {
		comment, ok := strings.CutPrefix(line, "\tcomment \"")
		if !ok {
			continue
		}
		if value, ok := strings.CutSuffix(comment, "\""); ok && !strings.ContainsAny(value, "\"\\") {
			return value
		}
		return ""
	}
	return ""
}
func (d *nftDriver) Check(ctx context.Context, k KernelLease) error {
	if err := validateKernelLease(k); err != nil {
		return err
	}
	if int(k.Spec.Kernel.EgressPorts.Last)-int(k.Spec.Kernel.EgressPorts.First)+1 < k.Spec.Limits.MaxFlows {
		return &UnsupportedError{"kernel_snat_port_capacity"}
	}
	if err := d.hostCheck(ctx, k); err != nil {
		return err
	}
	result := d.run(ctx, d.nft, []string{"--json", "list", "ruleset"}, nil)
	if result.err != nil {
		return &UnsupportedError{"nft_permission_or_ruleset"}
	}
	envelope, err := parseNFT(result.output)
	if err != nil {
		return err
	}
	for _, object := range envelope.Objects {
		if _, present := object["flowtable"]; present {
			return &UnsupportedError{"flowtable_offload_bypasses_lease_gate"}
		}
		if raw, ok := object["table"]; ok {
			var table nftTable
			if json.Unmarshal(raw, &table) != nil {
				return ErrOwnership
			}
			if table.Family == k.Family && table.Name == k.Table {
				return ErrOwnership
			}
		}
	}
	rules, err := buildNFTInstall(k)
	if err != nil {
		return err
	}
	if result := d.run(ctx, d.nft, []string{"--json", "--check", "--file", "-"}, rules); result.err != nil {
		return &UnsupportedError{"nft_required_expressions"}
	}
	return nil
}

// Install creates the lease's table with its ownership comment in the text
// syntax, since nftables before 1.0.6 drops a table comment given in JSON,
// and then fills it with one JSON batch. Until that batch the table has no
// chain and forwards nothing; if the batch fails, the caller removes the
// table, which the comment proves this owner's.
func (d *nftDriver) Install(ctx context.Context, k KernelLease) error {
	rules, err := buildNFTBody(k)
	if err != nil {
		return err
	}
	create := "create table " + k.Family + " " + k.Table + " { comment \"" + k.Ownership + "\"; }\n"
	if result := d.run(ctx, d.nft, []string{"--file", "-"}, []byte(create)); result.err != nil {
		return errors.Join(ErrUncertain, result.err)
	}
	if result := d.run(ctx, d.nft, []string{"--json", "--file", "-"}, rules); result.err != nil {
		return errors.Join(ErrUncertain, result.err)
	}
	_, exists, err := d.inspect(ctx, k)
	if err != nil || !exists {
		return errors.Join(ErrUncertain, err)
	}
	return nil
}
func (d *nftDriver) Renew(ctx context.Context, k KernelLease) error {
	if err := validateKernelLease(k); err != nil {
		return err
	}
	_, exists, err := d.inspect(ctx, k)
	if err != nil {
		return err
	}
	if !exists {
		return ErrStale
	}
	rules, err := buildNFTRenew(k)
	if err != nil {
		return err
	}
	if result := d.run(ctx, d.nft, []string{"--json", "--file", "-"}, rules); result.err != nil {
		return errors.Join(ErrUncertain, result.err)
	}
	return nil
}
func (d *nftDriver) Remove(ctx context.Context, k KernelLease) error {
	if err := validateKernelLease(k); err != nil {
		return err
	}
	table, exists, err := d.inspect(ctx, k)
	if err != nil {
		return err
	}
	if exists {
		drop, _ := json.Marshal(nftObject{"nftables": []any{nftObject{"flush": nftObject{"set": nftObject{"family": k.Family, "table": k.Table, "name": "active"}}}}})
		if result := d.run(ctx, d.nft, []string{"--json", "--file", "-"}, drop); result.err != nil {
			return errors.Join(ErrUncertain, result.err)
		}
	}
	// Only this lease's original/reply tuple, protocol, zone and mark. Never
	// conntrack --flush. A read-back proves absence even if delete raced expiry.
	_ = d.run(ctx, d.conntrack, conntrackArguments(k, "--delete"), nil)
	remaining := d.run(ctx, d.conntrack, conntrackArguments(k, "--dump"), nil)
	if remaining.err != nil || len(bytes.TrimSpace(remaining.output)) != 0 {
		return errors.Join(ErrUncertain, remaining.err)
	}
	if !exists {
		return nil
	}
	current, present, err := d.inspect(ctx, k)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	if current.Handle != table.Handle {
		return ErrOwnership
	}
	remove, _ := json.Marshal(nftObject{"nftables": []any{nftObject{"delete": nftObject{"table": nftObject{"family": k.Family, "handle": table.Handle}}}}})
	if result := d.run(ctx, d.nft, []string{"--json", "--file", "-"}, remove); result.err != nil {
		return errors.Join(ErrUncertain, result.err)
	}
	_, present, err = d.inspect(ctx, k)
	if err != nil || present {
		return errors.Join(ErrUncertain, err)
	}
	return nil
}

// RemoveLegacyTable implements LegacyKernelRemover: it flushes the table's
// activation set, deletes the conntrack entries of the lease's zone and mark
// (operator-reserved to this owner; never a global flush), deletes the table
// by handle when its ownership comment matches, and reads back that neither
// the table nor such an entry remains.
func (d *nftDriver) RemoveLegacyTable(ctx context.Context, t LegacyKernelTable) error {
	probe := KernelLease{Family: t.Family, Table: t.Table, Ownership: t.Ownership}
	table, exists, err := d.findTable(ctx, t.Family, t.Table)
	if err != nil {
		return err
	}
	// A version 1 install on nftables before 1.0.6 created its table
	// without the comment, which that version drops from JSON input. Such
	// a table is still this owner's: its name carries 128 random bits the
	// private journal recorded. A table with another comment is not.
	if exists && (table.Comment != t.Ownership && table.Comment != "" || table.Handle == 0) {
		return ErrOwnership
	}
	if exists {
		drop, _ := json.Marshal(nftObject{"nftables": []any{nftObject{"flush": nftObject{"set": nftObject{"family": t.Family, "table": t.Table, "name": "active"}}}}})
		// A table that never got its set (an interrupted install) cannot
		// be flushed; deleting the table below still removes it.
		_ = d.run(ctx, d.nft, []string{"--json", "--file", "-"}, drop)
	}
	_ = d.run(ctx, d.conntrack, legacyConntrackArguments(t, "--delete"), nil)
	if exists {
		remove, _ := json.Marshal(nftObject{"nftables": []any{nftObject{"delete": nftObject{"table": nftObject{"family": t.Family, "handle": table.Handle}}}}})
		if result := d.run(ctx, d.nft, []string{"--json", "--file", "-"}, remove); result.err != nil {
			return errors.Join(ErrUncertain, result.err)
		}
		if _, present, err := d.findTable(ctx, probe.Family, probe.Table); err != nil || present {
			return errors.Join(ErrUncertain, err)
		}
		_ = d.run(ctx, d.conntrack, legacyConntrackArguments(t, "--delete"), nil)
	}
	remaining := d.run(ctx, d.conntrack, legacyConntrackArguments(t, "--dump"), nil)
	if remaining.err != nil || len(bytes.TrimSpace(remaining.output)) != 0 {
		return errors.Join(ErrUncertain, remaining.err)
	}
	return nil
}

func (d *nftDriver) Counters(ctx context.Context, k KernelLease) (Statistics, error) {
	if err := validateKernelLease(k); err != nil {
		return Statistics{}, err
	}
	_, exists, err := d.inspect(ctx, k)
	if err != nil {
		return Statistics{}, err
	}
	if !exists {
		return Statistics{}, ErrClosed
	}
	result := d.run(ctx, d.nft, []string{"--json", "list", "table", k.Family, k.Table}, nil)
	if result.err != nil {
		return Statistics{}, result.err
	}
	envelope, err := parseNFT(result.output)
	if err != nil {
		return Statistics{}, err
	}
	stats := Statistics{ActiveFlows: -1}
	found := false
	for _, object := range envelope.Objects {
		if raw := object["counter"]; raw != nil {
			var counter struct {
				Name    string `json:"name"`
				Bytes   uint64 `json:"bytes"`
				Packets uint64 `json:"packets"`
			}
			if json.Unmarshal(raw, &counter) != nil {
				return Statistics{}, ErrOwnership
			}
			switch counter.Name {
			case "forwarded":
				stats.Bytes, stats.Packets = counter.Bytes, counter.Packets
				found = true
			case "dropped":
				stats.Dropped = counter.Packets
			}
		}
	}
	if !found {
		return Statistics{}, ErrUnsupported
	}
	stats.Available = true
	return stats, nil
}
