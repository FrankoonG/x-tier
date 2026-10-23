package forwarding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
)

// Version 1 lease journals (13 §5.7). Their leases were authorised by relay
// circuit manifests, which are gone, so nothing in them is resumed. A kernel
// lease may still have left its nftables table behind after a crash, and that
// table would forward without any owner, so before the journal is retired its
// tables are removed. The decoder below is frozen: it reads only what the
// sweep needs, from the version 1 shape, and must not follow later changes
// of Spec or KernelLease.

// LegacyKernelTable is one kernel table a version 1 journal owned, with the
// conntrack reservation its entries were tagged with.
type LegacyKernelTable struct {
	Family        string   `json:"family"`
	Table         string   `json:"table"`
	Ownership     string   `json:"ownership"`
	Protocol      Protocol `json:"protocol"`
	ConntrackZone uint16   `json:"conntrack_zone"`
	FlowMark      uint32   `json:"flow_mark"`
}

// LegacyKernelRemover removes a version 1 table: the table this owner
// created (its ownership comment must match) and the conntrack entries of
// its zone and mark. A table already absent is not an error.
type LegacyKernelRemover interface {
	RemoveLegacyTable(ctx context.Context, table LegacyKernelTable) error
}

// frozenJournalV1 is the version 1 journal, reduced to the kernel fields.
type frozenJournalV1 struct {
	Version uint32 `json:"version"`
	Records []struct {
		Kernel *struct {
			Spec struct {
				Protocol Protocol `json:"protocol"`
				Kernel   *struct {
					ConntrackZone uint16 `json:"conntrack_zone"`
					FlowMark      uint32 `json:"flow_mark"`
				} `json:"kernel"`
			} `json:"spec"`
			Family    string `json:"family"`
			Table     string `json:"table"`
			Ownership string `json:"ownership"`
		} `json:"kernel"`
	} `json:"records"`
}

// LegacyKernelTables lists the kernel tables a version 1 journal names. Any
// other version, or a kernel record that does not name an owned table in the
// version 1 form, is an error: tables this owner cannot prove it made are
// never touched.
func LegacyKernelTables(raw []byte) ([]LegacyKernelTable, error) {
	if len(raw) == 0 || len(raw) > MaxJournalBytes {
		return nil, ErrJournal
	}
	var journal frozenJournalV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&journal) != nil || decoder.Decode(new(any)) != io.EOF || journal.Version != 1 || len(journal.Records) > MaxLeases {
		return nil, ErrJournal
	}
	var out []LegacyKernelTable
	seen := map[string]bool{}
	for _, record := range journal.Records {
		k := record.Kernel
		if k == nil {
			continue
		}
		if len(k.Table) != 42 || k.Table[:10] != "xtier_fwd_" || !validHex(k.Table[10:], 16) || k.Ownership != "xtier-forward-"+k.Table[10:] ||
			k.Family != "ip" && k.Family != "ip6" || k.Spec.Protocol != TCP && k.Spec.Protocol != UDP ||
			k.Spec.Kernel == nil || k.Spec.Kernel.ConntrackZone == 0 || k.Spec.Kernel.FlowMark == 0 || seen[k.Family+" "+k.Table] {
			return nil, ErrJournal
		}
		seen[k.Family+" "+k.Table] = true
		out = append(out, LegacyKernelTable{Family: k.Family, Table: k.Table, Ownership: k.Ownership, Protocol: k.Spec.Protocol,
			ConntrackZone: k.Spec.Kernel.ConntrackZone, FlowMark: k.Spec.Kernel.FlowMark})
	}
	return out, nil
}

// ErrLegacySweep reports version 1 kernel tables that could not be proved
// removed. The caller must not retire the journal that names them.
var ErrLegacySweep = errors.New("forwarding: version 1 kernel tables could not be removed")

// SweepLegacyKernel removes every kernel table a version 1 journal names and
// returns the tables it handled. With no tables there is nothing to do and
// remover may be nil; with tables, a nil remover (no nftables on this host)
// is an error, never a silent skip.
func SweepLegacyKernel(ctx context.Context, raw []byte, remover LegacyKernelRemover) ([]LegacyKernelTable, error) {
	tables, err := LegacyKernelTables(raw)
	if err != nil || len(tables) == 0 {
		return nil, err
	}
	if remover == nil {
		return nil, errors.Join(ErrLegacySweep, &UnsupportedError{"kernel_cleanup_driver"})
	}
	var failed error
	for _, table := range tables {
		operation, cancel := context.WithTimeout(ctx, OperationTimeout)
		if err := remover.RemoveLegacyTable(operation, table); err != nil {
			failed = errors.Join(failed, err)
		}
		cancel()
	}
	if failed != nil {
		return tables, errors.Join(ErrLegacySweep, failed)
	}
	return tables, nil
}
