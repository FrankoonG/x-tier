import { Table, type TableColumn } from '@stratum/ui';
import type { DomainMutation } from '../api/control';
import { mutationChangePreview, type ChangeRow } from './mutationPreview';

const columns: TableColumn<ChangeRow>[] = [
  { key: 'field', header: 'Field', width: '40%', cell: (row) => row.label },
  { key: 'proposed', header: 'Proposed', cell: (row) => <strong>{row.proposed}</strong> },
];

/** Typed public values from the daemon's dry run, using the lab's plain Table. */
export function ChangeSummary({ operation, preview }: { operation: DomainMutation; preview: unknown }) {
  const summary = mutationChangePreview(operation, preview);
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-5)', overflowWrap: 'anywhere' }}>
      {summary.rows.length > 0 && (
        <Table
          data={summary.rows}
          columns={columns}
          rowKey={(row) => row.label}
          layout="fixed"
          aria-label="Proposed changes"
          style={{ fontSize: 'var(--stratum-text-md)', color: 'var(--stratum-text)' }}
        />
      )}
      {summary.note && (
        <p style={{ margin: 0, color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>
          {summary.note}
        </p>
      )}
    </div>
  );
}
