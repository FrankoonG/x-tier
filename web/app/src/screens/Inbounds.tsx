import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, Code, DataTable, Drawer, EmptyState, FacetMenu, Field, FormActions, IconPlus, InlineMessage, PageHeader,
  Row, Screen, SearchInput, SelectionActions, Switch, Tag, Tooltip,
} from '@stratum/ui';
import type { DataTableColumn } from '@stratum/ui';
import type { InboundConfig, InboundProtocolsResponse, InboundsResponse } from '../api/types';
import { getInboundProtocols, getInbounds, mutations } from '../api/control';
import { getCertificates, type CertificateInventory } from '../api/certificates';
import { getRealmCredentials, getRealms, type AccountView } from '../api/realms';
import { isActiveMember } from './realms/realmView';
import { Absent } from '../components/Absent';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { reviewBulk } from '../components/bulkReview';
import { useTablePrefs } from '../state/useTablePrefs';
import { InboundEditor } from './inbounds/InboundEditor';
import {
  buildInboundInput, inboundID, inboundProtocol, legacyInbound, newInboundDraft, type InboundDraft,
} from './inbounds/inboundDraft';
import { useT } from '../i18n';

interface Editing {
  existing: InboundConfig | null;
  revision: number;
  draft: InboundDraft;
}

export function Inbounds() {
  const { revision, revisionRead, epoch, refresh, daemon, daemonError } = useControl();
  const { t, stateWord } = useT();
  const read = useDomainRead<InboundsResponse>('inbounds', getInbounds, [revision, epoch]);
  const catalog = useDomainRead<InboundProtocolsResponse>('inbound-protocols', getInboundProtocols);
  const certificates = useDomainRead<CertificateInventory>('certificates', getCertificates, [epoch]);
  // Node accounts derived from each realm key, per inbound (16 §6.3, 14 WP2.9):
  // the inbound shows which realms it serves; the realm's credentials tab has
  // the detail. A node without a realm service simply has none.
  const served = useDomainRead<Map<string, ServedRealm[]>>('inbound-realms', loadServedRealms, [revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [statusFacets, setStatusFacets] = useState<Set<'enabled' | 'disabled'>>(new Set());
  const [protocolFacets, setProtocolFacets] = useState<Set<string>>(new Set());
  // Rows checked for an action on several at once.
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const prefs = useTablePrefs('inbounds');
  const rows = read.data ? read.data.inbounds ?? [] : null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const protocolReady = catalog.data !== null && catalog.failure === null;
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || rows?.some((row) => inboundID(row) === inboundID(editing.existing!)));
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (rows ?? []).filter((row) => {
      if (statusFacets.size && !statusFacets.has(row.enabled ? 'enabled' : 'disabled')) return false;
      if (protocolFacets.size && !protocolFacets.has(inboundProtocol(row))) return false;
      return !search || [inboundID(row), row.name, inboundProtocol(row), row.listen]
        .some((value) => value?.toLowerCase().includes(search));
    });
  }, [rows, query, statusFacets, protocolFacets]);
  const label = (row: InboundConfig) => row.name || inboundID(row);
  const protocolLabel = (name: string) => catalog.data?.protocols.find((item) => item.name === name)?.label ?? name;

  const openEditor = (existing: InboundConfig | null) => {
    if (!current || !protocolReady) return;
    const descriptor = catalog.data!.protocols.find((item) => item.name === (existing ? inboundProtocol(existing) : 'socks'));
    setEditing({ existing, revision: read.data!.revision, draft: newInboundDraft(existing, descriptor) });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };

  const reviewState = (row: InboundConfig, enabled: boolean) => {
    if (!current) return;
    mutation.open({
      operation: mutations.inboundState(inboundID(row), enabled), expectedRevision: read.data!.revision,
      title: t(enabled ? 'inbounds.enableNamed' : 'inbounds.disableNamed', { name: row.name || inboundID(row) }),
      confirmLabel: enabled ? t('inbounds.enable') : t('inbounds.disable'),
      description: enabled ? t('inbounds.enableHelp') : t('inbounds.disableHelp'),
    });
  };
  const reviewRemove = (row: InboundConfig) => {
    if (!current) return;
    mutation.open({
      operation: mutations.inboundRemove(inboundID(row)), expectedRevision: read.data!.revision,
      title: t('inbounds.deleteNamed', { name: row.name || inboundID(row) }), confirmLabel: t('inbounds.delete'), destructive: true,
      description: t('inbounds.deleteHelp'),
    });
  };

  type Bulk = 'enable' | 'disable' | 'delete';
  const checkedRows = (rows ?? []).filter((row) => checked.has(inboundID(row)));
  const bulkTargets = (kind: Bulk) => kind === 'enable' ? checkedRows.filter((row) => !row.enabled)
    : kind === 'disable' ? checkedRows.filter((row) => row.enabled) : checkedRows;
  const bulk = (kind: Bulk) => {
    if (!current) return;
    reviewBulk({
      targets: bulkTargets(kind), label, expectedRevision: read.data?.revision, destructive: kind === 'delete',
      operation: (row) => kind === 'delete' ? mutations.inboundRemove(inboundID(row)) : mutations.inboundState(inboundID(row), kind === 'enable'),
      single: (row) => kind === 'delete' ? reviewRemove(row) : reviewState(row, kind === 'enable'),
      title: (count) => t(`inbounds.bulk.${kind}`, { count }),
      confirmLabel: t(kind === 'enable' ? 'inbounds.enable' : kind === 'disable' ? 'inbounds.disable' : 'inbounds.delete'),
      help: t(kind === 'enable' ? 'inbounds.enableHelp' : kind === 'disable' ? 'inbounds.disableHelp' : 'inbounds.deleteHelp'),
    }, mutation.open, t);
  };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !protocolReady) return;
    try {
      const descriptor = catalog.data!.protocols.find((item) => item.name === editing.draft.protocol);
      if (!descriptor) throw new Error(t('inbounds.err.protocolUnavailable'));
      const input = buildInboundInput(editing.draft, editing.existing, descriptor, t);
      if (!editing.existing && rows?.some((row) => inboundID(row) === input.id)) throw new Error(t('inbounds.err.idExists'));
      if (input.certificateId && (certificates.failure || !certificates.data?.certificates.some((cert) => cert.id === input.certificateId && cert.has_private_key))) {
        throw new Error(t('inbounds.err.certificateUnavailable'));
      }
      mutation.open({
        operation: editing.existing ? mutations.inboundUpdate(input) : mutations.inboundCreate(input),
        expectedRevision: editing.revision,
        title: t(editing.existing ? 'inbounds.updateNamed' : 'inbounds.addNamed', { name: editing.draft.name.trim() || input.id }),
        description: editing.existing ? t('inbounds.updateHelp') : t('inbounds.addHelp'),
        confirmLabel: editing.existing ? t('inbounds.applyChanges') : t('inbounds.add'),
      });
      setFormError(null);
    } catch (error) {
      // Draft parsing throws local generic messages, never JSON fragments or credentials.
      setFormError(error instanceof Error ? error.message : t('inbounds.checkFields'));
    }
  };

  const columns: DataTableColumn<InboundConfig>[] = [
    { key: 'identity', header: t('inbounds.col.inbound'), value: label, hideable: false, cell: (row) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{row.name || inboundID(row)}</strong>
      {row.name && row.name !== inboundID(row) && <Code variant="plain">{inboundID(row)}</Code>}
    </div> },
    { key: 'protocol', header: t('inbounds.col.protocol'), width: 155, value: (row) => protocolLabel(inboundProtocol(row)),
      cell: (row) => <Tag size="sm">{protocolLabel(inboundProtocol(row))}</Tag> },
    { key: 'listen', header: t('inbounds.col.listen'), value: (row) => row.listen ?? null, cell: (row) => row.listen ? <Code variant="plain">{row.listen}</Code>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>{inboundProtocol(row) === 'tun' ? t('inbounds.hostInterface') : t('inbounds.notSet')}</span> },
    { key: 'purpose', header: t('inbounds.col.purpose'), width: 200, value: (row) => row.purpose === 'node' ? 'node' : 'user', cell: (row) => <div style={{ display: 'grid', gap: 2 }}>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-3)' }}>
        {row.purpose === 'node' ? t('inbounds.purpose.node') : t('inbounds.purpose.user')}
        {row.managed_users && <Badge size="xs" variant="accent">{t('nav.users')}</Badge>}
      </span>
      {row.purpose !== 'node' && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
        {row.route_intent_id ? t('inbounds.exit.route', { id: row.route_intent_id }) : t('inbounds.exit.direct')}
      </span>}
    </div> },
    { key: 'realms', header: t('inbounds.col.realms'), width: 190, cell: (row) => {
      if (row.purpose !== 'node' && row.purpose !== 'both') return <Absent />;
      const realms = served.data?.get(inboundID(row));
      if (!served.data) return <Absent />;
      if (!realms?.length) return <span style={{ color: 'var(--stratum-text-muted)' }}>{t('inbounds.realms.none')}</span>;
      return <ServedRealmTags realms={realms} />;
    } },
    { key: 'runtime', header: t('inbounds.col.runtime'), width: 135, cell: (row) => {
      if (!row.enabled) return <Badge size="sm" variant="neutral">{t('inbounds.disabled')}</Badge>;
      if (!daemon || daemonError) return <Badge size="sm" variant="unknown">{t('inbounds.notObserved')}</Badge>;
      const tag = row.runtime_tag ?? (row.kind === 'node-vless' ? 'xtier-node-vless' : row.kind === 'socks' ? 'xtier-user-socks' : null);
      const observed = tag ? daemon.xray.inbounds.find((item) => item.tag === tag) : null;
      if (!observed) return <Badge size="sm" variant="unknown">{t('inbounds.notReported')}</Badge>;
      return <Badge size="sm" variant={observed.state === 'bound' ? 'success' : observed.state === 'missing' ? 'danger' : observed.state === 'waiting_for_realm' ? 'neutral' : 'warning'}>
        {stateWord(observed.state)}
      </Badge>;
    } },
    { key: 'enabled', header: t('inbounds.col.enabled'), width: 90, hideable: false, cell: (row) => <Switch checked={row.enabled}
      aria-label={t('inbounds.enableNamed', { name: row.name || inboundID(row) })} disabled={!current} onCheckedChange={(enabled) => reviewState(row, enabled)} /> },
  ];

  const enabledCount = (rows ?? []).filter((row) => row.enabled).length;
  const protocolOptions = [...new Set((rows ?? []).map(inboundProtocol))].map((name) => ({
    value: name, label: protocolLabel(name), count: (rows ?? []).filter((row) => inboundProtocol(row) === name).length,
  }));
  const filtering = statusFacets.size > 0 || protocolFacets.size > 0 || query.trim() !== '';
  const toolbar = (
    <>
      <SearchInput size="sm" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
        aria-label={t('inbounds.filter')} placeholder={t('inbounds.filterPlaceholder')} />
      <FacetMenu label={t('console.facet.status')} value={[...statusFacets]} onChange={(next) => setStatusFacets(new Set(next))} options={[
        { value: 'enabled', label: t('inbounds.col.enabled'), count: rows ? enabledCount : null },
        { value: 'disabled', label: t('inbounds.disabled'), count: rows ? rows.length - enabledCount : null },
      ]} />
      {protocolOptions.length > 1 && (
        <FacetMenu label={t('inbounds.col.protocol')} value={[...protocolFacets]} onChange={(next) => setProtocolFacets(new Set(next))} options={protocolOptions} />
      )}
      {filtering && (
        <Button size="sm" variant="ghost" onClick={() => {
          setStatusFacets(new Set()); setProtocolFacets(new Set()); setQuery('');
        }}>{t('console.clearFilters')}</Button>
      )}
    </>
  );

  return (
    <Screen header={<PageHeader title={t('nav.inbounds')} description={t('inbounds.description')}
      meta={rows ? <Badge size="sm">{rows.length === 1 ? t('inbounds.count.one') : t('inbounds.count.other', { count: rows.length })}</Badge> : <Badge variant="unknown" size="sm">{t('inbounds.notRead')}</Badge>}
      actions={<>
        <SelectionActions count={checked.size} onClear={() => setChecked(new Set())}>
          <Button size="sm" disabled={!current || !bulkTargets('enable').length} onClick={() => bulk('enable')}>{t('inbounds.enable')}</Button>
          <Button size="sm" disabled={!current || !bulkTargets('disable').length} onClick={() => bulk('disable')}>{t('inbounds.disable')}</Button>
          <Button size="sm" variant="danger-subtle" disabled={!current} onClick={() => bulk('delete')}>{t('inbounds.delete')}</Button>
        </SelectionActions>
        <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current || !protocolReady} onClick={() => openEditor(null)}>{t('inbounds.add')}</Button>
      </>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('inbounds.tryAgain')}</Button>} />}
      {catalog.failure && <FailureNotice failure={catalog.failure} actions={<Button variant="default" size="sm" onClick={() => void catalog.reload()}>{t('inbounds.retryProtocols')}</Button>} />}
      <DataTable data={visible} columns={columns} rowKey={inboundID} {...prefs} stackBelow={720} toolbar={toolbar}
        selected={checked} onSelectedChange={setChecked} labelSelectRow={(row) => t('inbounds.selectNamed', { name: label(row) })}
        resetPageKey={`${query}|${[...statusFacets].join()}|${[...protocolFacets].join()}`}
        onRowClick={(row) => openEditor(row)}
        activeRowKey={editing?.existing ? inboundID(editing.existing) : null}
        loading={read.pristine && read.loading} aria-label={t('inbounds.caption')}
        emptyState={<EmptyState headingLevel={2} title={rows === null ? t('inbounds.empty.notRead') : rows.length ? t('inbounds.empty.noMatch') : t('inbounds.empty.none')}
          description={rows === null ? t('inbounds.empty.notReadHelp') : rows.length ? t('inbounds.empty.noMatchHelp') : t('inbounds.empty.noneHelp')} />} />
      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? t('inbounds.editNamed', { name: editing.existing.name || inboundID(editing.existing) }) : t('inbounds.add')}
        footer={<FormActions><Button type="button" variant="subtle" onClick={closeEditor}>{t('inbounds.cancel')}</Button>
          <Button type="submit" form="inbound-editor" variant="primary" disabled={!editorCurrent || !protocolReady}>{t('inbounds.review')}</Button></FormActions>}>
        {editing && <form id="inbound-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            {t('inbounds.stale')}
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => {
              const existing = editing.existing ? rows?.find((row) => inboundID(row) === inboundID(editing.existing!)) ?? null : null;
              openEditor(existing);
            }}>{t('inbounds.reload')}</Button>
          </InlineMessage>}
          {certificates.failure && <InlineMessage variant="warning">{t('inbounds.certsUnavailable')} <Button type="button" size="xs" variant="ghost" onClick={() => void certificates.reload()}>{t('inbounds.retry')}</Button></InlineMessage>}
          {editing.existing && (editing.existing.purpose === 'node' || editing.existing.purpose === 'both') && (
            <ServedRealmsField realms={served.data?.get(inboundID(editing.existing)) ?? null} />
          )}
          <InboundEditor existing={editing.existing} draft={editing.draft} onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }}
            protocols={catalog.data?.protocols ?? []} certificates={certificates.data?.certificates ?? null} />
          {formError && <InlineMessage variant="danger">{formError}</InlineMessage>}
        </form>}
      </Drawer>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); setChecked(new Set()); void refresh(); }} />
    </Screen>
  );
}

interface ServedRealm {
  name: string;
  state: AccountView['state'];
  restarts: boolean;
}

/** Realm accounts per inbound, from each realm this node is a current member of. */
async function loadServedRealms(): Promise<Map<string, ServedRealm[]>> {
  const out = new Map<string, ServedRealm[]>();
  const { realms } = await getRealms();
  for (const realm of realms.filter(isActiveMember)) {
    const { accounts } = await getRealmCredentials(realm.realm_id);
    for (const account of accounts) {
      if (account.class !== 'realm') continue;
      const list = out.get(account.inbound_id) ?? [];
      if (!list.some((item) => item.name === realm.name)) list.push({ name: realm.name, state: account.state, restarts: account.restarts_on_rotation });
      out.set(account.inbound_id, list);
    }
  }
  return out;
}

function ServedRealmTags({ realms }: { realms: ServedRealm[] }) {
  const { t } = useT();
  return (
    <Row gap="var(--stratum-space-3)">
      {realms.map((realm) => realm.state === 'active'
        ? <Tag key={realm.name} size="sm">{realm.name}</Tag>
        : <Tooltip key={realm.name} trigger={<Tag size="sm" variant={realm.state === 'pending' ? 'warning' : 'danger'}>{realm.name}</Tag>}>
          {t(realm.state === 'pending' ? 'inbounds.realms.pending' : 'inbounds.realms.failed', { name: realm.name })}
        </Tooltip>)}
    </Row>
  );
}

/** Read-only in the editor: which realms the inbound serves (16 §6.3). */
function ServedRealmsField({ realms }: { realms: ServedRealm[] | null }) {
  const { t } = useT();
  return (
    <Field label={t('inbounds.realms.served')} description={t('inbounds.realms.servedHelp')}>
      <div style={{ display: 'grid', gap: 'var(--stratum-space-3)' }}>
        {realms === null ? <Absent /> : realms.length ? <ServedRealmTags realms={realms} /> : <span style={{ color: 'var(--stratum-text-muted)' }}>{t('inbounds.realms.none')}</span>}
        {realms?.some((realm) => realm.restarts) && <InlineMessage variant="info">{t('inbounds.realms.restarts')}</InlineMessage>}
      </div>
    </Field>
  );
}
