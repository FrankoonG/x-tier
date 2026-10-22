import {
  Badge, Button, ByteSize, Card, CardBody, CardHeader, Code, CopyButton, Count, EmptyState, InlineMessage, Row, Table, Tag, Tooltip,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import type { GeodataBinding, GeodataResponse } from '../../api/geodata';
import type { DomainRead } from '../../state/useDomainRead';
import { FailureNotice } from '../../components/FailureNotice';
import { Muted } from '../rules/Facts';
import { useT } from '../../i18n';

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
  const { t } = useT();
  const data = read.data;
  const bindings = data?.bindings ?? null;
  const unbound = data ? data.blobs.filter((blob) => !blob.bound_names.length).length : 0;

  const columns: TableColumn<GeodataBinding>[] = [
    { key: 'name', header: t('geodata.col.name'), cell: (binding) => <Code variant="plain"><strong>{binding.name}</strong></Code> },
    { key: 'kind', header: t('geodata.col.kind'), width: 90, cell: (binding) => binding.kind ? <Badge size="xs" variant="neutral" outline>{binding.kind}</Badge> : <Muted>—</Muted> },
    { key: 'entries', header: t('geodata.col.entries'), width: 100, align: 'end', cell: (binding) => binding.available ? <Count value={binding.entries ?? 0} size="sm" /> : <Muted>—</Muted> },
    { key: 'size', header: t('geodata.col.size'), width: 100, align: 'end', cell: (binding) => binding.available ? <ByteSize bytes={binding.bytes ?? 0} size="sm" /> : <Muted>—</Muted> },
    { key: 'digest', header: t('geodata.col.digest'), width: 170, cell: (binding) => (
      <Row gap="var(--stratum-space-2)" wrap={false} align="center">
        <Code variant="subtle" title={binding.digest}>{shortDigest(binding.digest)}</Code>
        <CopyButton value={binding.digest} size="xs" variant="ghost" label={t('geodata.copyDigest', { name: binding.name })} />
      </Row>
    ) },
    { key: 'available', header: t('geodata.col.content'), width: 110, cell: (binding) => binding.available
      ? <Badge size="sm" variant="success" dot>{t('geodata.available')}</Badge>
      : data?.inventory_available === false
        ? <Badge size="sm" variant="unknown">{t('geodata.notObserved')}</Badge>
        : <Badge size="sm" variant="danger" dot>{t('geodata.missing')}</Badge> },
    { key: 'refs', header: t('geodata.col.usedBy'), cell: (binding) => binding.references.length
      ? <Row gap="var(--stratum-space-2)">{byRule(binding).map(({ rule, enabled, targets }) => (
          <Tooltip key={rule} trigger={<span tabIndex={0} style={{ display: 'inline-flex' }}>
            <Tag size="sm" variant={enabled ? 'neutral' : 'unknown'}>{rule}</Tag></span>}>
            <div style={{ display: 'grid', gap: 2 }}>
              {targets.map((target) => <code key={target}>{target}</code>)}
              {enabled ? null : <span>{t('geodata.ruleDisabled')}</span>}
            </div>
          </Tooltip>
        ))}</Row>
      : <Muted>{t('geodata.noRules')}</Muted> },
    { key: 'actions', header: '', headerLabel: t('geodata.col.actions'), width: 96, align: 'end', cell: (binding) => {
      const blocked = binding.references.length > 0;
      const button = <Button size="xs" variant="ghost" disabled={!current || blocked} onClick={() => onUnbind(binding)}>{t('geodata.unbind')}</Button>;
      return blocked
        ? <Tooltip trigger={<span tabIndex={0} style={{ display: 'inline-flex' }}>{button}</span>}>
            {t('geodata.inUse', { count: byRule(binding).length })}
          </Tooltip>
        : button;
    } },
  ];

  const retry = <Button variant="default" size="sm" loading={read.loading} onClick={() => void read.reload()}>{t('dns.tryAgain')}</Button>;

  return (
    <Card variant="outlined" padding="none">
      <CardHeader title={t('geodata.title')} headingLevel={2} padding="sm"
        description={t('geodata.description')} />
      {/* No refresh button: the inventory is read again whenever the revision moves. A failed read offers a retry. */}
      {read.failure && data && <div style={{ padding: 'var(--stratum-space-5) var(--stratum-space-6) 0' }}>
        <FailureNotice failure={read.failure} variant="inline" actions={retry} />
      </div>}
      {data && !data.inventory_available && <div style={{ padding: 'var(--stratum-space-5) var(--stratum-space-6) 0' }}>
        <InlineMessage variant="warning" size="sm">{t('geodata.inventoryUnreadable')}</InlineMessage>
      </div>}
      {bindings?.length || (read.pristine && read.loading)
        ? <CardBody padding="none" scroll scrollOrientation="both">
            <Table data={bindings ?? []} columns={columns} rowKey={(binding) => binding.name} density="compact"
              loading={read.pristine && read.loading} aria-label={t('geodata.table')} />
          </CardBody>
        : <CardBody padding="sm">
            <EmptyState headingLevel={3} size="sm"
              title={t(bindings === null ? 'geodata.empty.notRead' : 'geodata.empty.none')}
              description={bindings === null ? (read.failure?.title ?? t('geodata.empty.unknown')) : t('geodata.empty.literal')}
              actions={read.failure && !data ? retry : undefined} />
          </CardBody>}
      {data && unbound > 0 && (
        <div style={{ padding: 'var(--stratum-space-4) var(--stratum-space-6)', borderBlockStart: '1px solid var(--stratum-border-subtle)', fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>
          {unbound === 1 ? t('geodata.unboundOne') : t('geodata.unboundMany', { count: unbound })}
        </div>
      )}
    </Card>
  );
}
