import {
  Badge, Button, ByteSize, Card, CardBody, CardHeader, Code, CopyButton, Count, EmptyState, IconRefresh, InlineMessage, Row, Table, Tag, Tooltip,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import type { GeodataBinding, GeodataResponse } from '../../api/geodata';
import type { DomainRead } from '../../state/useDomainRead';
import { FailureNotice } from '../../components/FailureNotice';
import { Muted } from '../rules/Facts';

interface Props {
  read: DomainRead<GeodataResponse>;
  current: boolean;
  onUnbind: (binding: GeodataBinding) => void;
}

/** One entry per rule, however many of its targets read the file. */
function byRule(binding: GeodataBinding): { rule: string; enabled: boolean; targets: string[] }[] {
  const out = new Map<string, { rule: string; enabled: boolean; targets: string[] }>();
  for (const ref of binding.references) {
    const entry = out.get(ref.rule_id) ?? { rule: ref.rule_id, enabled: ref.enabled, targets: [] };
    entry.targets.push(ref.target);
    out.set(ref.rule_id, entry);
  }
  return [...out.values()];
}

function shortDigest(digest: string): string {
  const hex = digest.replace(/^sha256:/, '');
  return hex.length > 12 ? hex.slice(0, 12) : hex;
}

export function GeodataCard({ read, current, onUnbind }: Props) {
  const data = read.data;
  const bindings = data?.bindings ?? null;
  const unbound = data ? data.blobs.filter((blob) => !blob.bound_names.length).length : 0;

  const columns: TableColumn<GeodataBinding>[] = [
    { key: 'name', header: 'Name', cell: (binding) => <Code variant="plain"><strong>{binding.name}</strong></Code> },
    { key: 'kind', header: 'Kind', width: 90, cell: (binding) => binding.kind ? <Badge size="xs" variant="neutral" outline>{binding.kind}</Badge> : <Muted>—</Muted> },
    { key: 'entries', header: 'Entries', width: 100, align: 'end', cell: (binding) => binding.available ? <Count value={binding.entries ?? 0} size="sm" /> : <Muted>—</Muted> },
    { key: 'size', header: 'Size', width: 100, align: 'end', cell: (binding) => binding.available ? <ByteSize bytes={binding.bytes ?? 0} size="sm" /> : <Muted>—</Muted> },
    { key: 'digest', header: 'Digest', width: 170, cell: (binding) => (
      <Row gap="var(--stratum-space-2)" wrap={false} align="center">
        <Code variant="subtle" title={binding.digest}>{shortDigest(binding.digest)}</Code>
        <CopyButton value={binding.digest} size="xs" variant="ghost" label={`Copy digest of ${binding.name}`} />
      </Row>
    ) },
    { key: 'available', header: 'Content', width: 110, cell: (binding) => binding.available
      ? <Badge size="sm" variant="success" dot>Available</Badge>
      : data?.inventory_available === false
        ? <Badge size="sm" variant="unknown">Not observed</Badge>
        : <Badge size="sm" variant="danger" dot>Missing</Badge> },
    { key: 'refs', header: 'Used by', cell: (binding) => binding.references.length
      ? <Row gap="var(--stratum-space-2)">{byRule(binding).map(({ rule, enabled, targets }) => (
          <Tooltip key={rule} trigger={<span tabIndex={0} style={{ display: 'inline-flex' }}>
            <Tag size="sm" variant={enabled ? 'neutral' : 'unknown'}>{rule}</Tag></span>}>
            <div style={{ display: 'grid', gap: 2 }}>
              {targets.map((target) => <code key={target}>{target}</code>)}
              {enabled ? null : <span>Rule disabled</span>}
            </div>
          </Tooltip>
        ))}</Row>
      : <Muted>No rules</Muted> },
    { key: 'actions', header: '', headerLabel: 'Binding actions', width: 96, align: 'end', cell: (binding) => {
      const blocked = binding.references.length > 0;
      const button = <Button size="xs" variant="ghost" disabled={!current || blocked} onClick={() => onUnbind(binding)}>Unbind</Button>;
      return blocked
        ? <Tooltip trigger={<span tabIndex={0} style={{ display: 'inline-flex' }}>{button}</span>}>
            Used by {byRule(binding).length} {byRule(binding).length === 1 ? 'rule' : 'rules'}. Remove those targets first.
          </Tooltip>
        : button;
    } },
  ];

  return (
    <Card variant="outlined" padding="none">
      <CardHeader title="Geodata" headingLevel={2} padding="sm"
        description={<>Files that geoip:, geosite: and ext: targets read. Import is CLI-only for now.</>}
        actions={<Button variant="ghost" size="sm" icon={<IconRefresh />} loading={read.loading} onClick={() => void read.reload()}>Refresh</Button>} />
      {read.failure && data && <div style={{ padding: 'var(--stratum-space-5) var(--stratum-space-6) 0' }}>
        <FailureNotice failure={read.failure} variant="inline" />
      </div>}
      {data && !data.inventory_available && <div style={{ padding: 'var(--stratum-space-5) var(--stratum-space-6) 0' }}>
        <InlineMessage variant="warning" size="sm">The geodata inventory is not readable here; content is not observed.</InlineMessage>
      </div>}
      {bindings?.length || (read.pristine && read.loading)
        ? <CardBody padding="none" scrollOrientation="both">
            <Table data={bindings ?? []} columns={columns} rowKey={(binding) => binding.name} density="compact"
              loading={read.pristine && read.loading} aria-label="Geodata bindings" />
          </CardBody>
        : <CardBody padding="sm">
            <EmptyState headingLevel={3} size="sm"
              title={bindings === null ? 'Geodata not read' : 'No geodata bound'}
              description={bindings === null ? (read.failure?.title ?? 'The bindings are unknown.') : 'Literal domains and IPs need no geodata.'} />
          </CardBody>}
      {data && unbound > 0 && (
        <div style={{ padding: 'var(--stratum-space-4) var(--stratum-space-6)', borderBlockStart: '1px solid var(--stratum-border-subtle)', fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>
          {unbound} stored {unbound === 1 ? 'file is' : 'files are'} not bound to a name.
        </div>
      )}
    </Card>
  );
}
