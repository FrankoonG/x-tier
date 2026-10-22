import { useMemo } from 'react';
import { Table, type TableColumn } from '@stratum/ui';
import type { DomainMutation } from '../api/control';
import { useT } from '../i18n';
import { mutationChangePreview, type ChangeRow } from './mutationPreview';

/** Typed public values from the daemon's dry run, using the lab's plain Table. */
export function ChangeSummary({ operation, preview }: { operation: DomainMutation; preview: unknown }) {
  const { t } = useT();
  const summary = mutationChangePreview(operation, preview, t);
  const columns = useMemo<TableColumn<ChangeRow>[]>(() => [
    { key: 'field', header: t('chg.col.field'), width: '40%', cell: (row) => row.label },
    { key: 'proposed', header: t('chg.col.proposed'), cell: (row) => <strong>{row.proposed}</strong> },
  ], [t]);
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-5)', overflowWrap: 'anywhere' }}>
      {summary.rows.length > 0 && (
        <Table
          data={summary.rows}
          columns={columns}
          // A batch repeats its labels (one 'Delete inbound' per row), so the position keys the row.
          rowKey={(row, index) => `${index}:${row.label}`}
          layout="fixed"
          aria-label={t('chg.aria')}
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
