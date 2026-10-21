import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, Drawer, EmptyState, FormActions,
  IconMore, IconPlus, IconRefresh, InlineMessage, Menu, MenuItem, MenuSeparator,
  PageHeader, Row, Screen, SearchInput, Switch, Table, Tag,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import type { InboundConfig, InboundProtocolsResponse, InboundsResponse, PeersResponse, XrayProfilesResponse } from '../api/types';
import { getInboundProtocols, getInbounds, getPeers, getXrayProfiles, mutations } from '../api/control';
import { getCertificates, type CertificateInventory } from '../api/certificates';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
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
  const peers = useDomainRead<PeersResponse>('peers', getPeers, [revision, epoch]);
  const profiles = useDomainRead<XrayProfilesResponse>('xray-profiles', getXrayProfiles, [revision, epoch]);
  const certificates = useDomainRead<CertificateInventory>('certificates', getCertificates, [epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const rows = read.data ? read.data.inbounds ?? [] : null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const protocolReady = catalog.data !== null && catalog.failure === null;
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || rows?.some((row) => inboundID(row) === inboundID(editing.existing!)));
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (rows ?? []).filter((row) => !search || [inboundID(row), row.name, inboundProtocol(row), row.listen]
      .some((value) => value?.toLowerCase().includes(search)));
  }, [rows, query]);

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
      if (editing.draft.exitPeer && (peers.failure || profiles.failure
        || !isVersionedReadCurrent(revisionRead, revision, peers) || !isVersionedReadCurrent(revisionRead, revision, profiles))) {
        throw new Error(t('inbounds.err.refreshExits'));
      }
      if (legacyInbound(editing.existing) && editing.existing?.purpose !== 'node' && !input.exitPeer) {
        throw new Error(t('inbounds.err.legacyExit'));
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

  const columns: TableColumn<InboundConfig>[] = [
    { key: 'identity', header: t('inbounds.col.inbound'), cell: (row) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{row.name || inboundID(row)}</strong>
      {row.name && row.name !== inboundID(row) && <Code variant="plain">{inboundID(row)}</Code>}
    </div> },
    { key: 'protocol', header: t('inbounds.col.protocol'), width: 155, cell: (row) => <Tag size="sm">
      {catalog.data?.protocols.find((item) => item.name === inboundProtocol(row))?.label ?? inboundProtocol(row)}
    </Tag> },
    { key: 'listen', header: t('inbounds.col.listen'), cell: (row) => row.listen ? <Code variant="plain">{row.listen}</Code>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>{inboundProtocol(row) === 'tun' ? t('inbounds.hostInterface') : t('inbounds.notSet')}</span> },
    { key: 'purpose', header: t('inbounds.col.purpose'), width: 200, cell: (row) => <div style={{ display: 'grid', gap: 2 }}>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-3)' }}>
        {row.purpose === 'node' ? t('inbounds.purpose.node') : t('inbounds.purpose.user')}
        {row.managed_users && <Badge size="xs" variant="accent">{t('nav.users')}</Badge>}
      </span>
      {row.purpose !== 'node' && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
        {row.route_intent_id ? t('inbounds.exit.route', { id: row.route_intent_id })
          : row.exit_peer ? t('inbounds.exit.peer', { name: row.exit_peer }) : t('inbounds.exit.direct')}
      </span>}
    </div> },
    { key: 'runtime', header: t('inbounds.col.runtime'), width: 135, cell: (row) => {
      if (!row.enabled) return <Badge size="sm" variant="neutral">{t('inbounds.disabled')}</Badge>;
      if (!daemon || daemonError) return <Badge size="sm" variant="unknown">{t('inbounds.notObserved')}</Badge>;
      const tag = row.runtime_tag ?? (row.kind === 'node-vless' ? 'xtier-node-vless' : row.kind === 'socks' ? 'xtier-user-socks' : null);
      const observed = tag ? daemon.xray.inbounds.find((item) => item.tag === tag) : null;
      if (!observed) return <Badge size="sm" variant="unknown">{t('inbounds.notReported')}</Badge>;
      return <Badge size="sm" variant={observed.state === 'bound' ? 'success' : observed.state === 'missing' ? 'danger' : 'warning'}>
        {stateWord(observed.state)}
      </Badge>;
    } },
    { key: 'enabled', header: t('inbounds.col.enabled'), width: 90, cell: (row) => <Switch checked={row.enabled}
      aria-label={t('inbounds.enableNamed', { name: row.name || inboundID(row) })} disabled={!current} onCheckedChange={(enabled) => reviewState(row, enabled)} /> },
    { key: 'actions', header: '', headerLabel: t('inbounds.col.actions'), width: 58, align: 'end', cell: (row) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('inbounds.actionsFor', { name: row.name || inboundID(row) })} />}>
        <MenuItem disabled={!current || !protocolReady} onSelect={() => openEditor(row)}>{t('inbounds.edit')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(row)}>{t('inbounds.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  return (
    <Screen fill header={<PageHeader title={t('nav.inbounds')} description={t('inbounds.description')}
      meta={rows ? <Badge size="sm">{rows.length === 1 ? t('inbounds.count.one') : t('inbounds.count.other', { count: rows.length })}</Badge> : <Badge variant="unknown" size="sm">{t('inbounds.notRead')}</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current || !protocolReady} onClick={() => openEditor(null)}>{t('inbounds.add')}</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('inbounds.tryAgain')}</Button>} />}
      {catalog.failure && <FailureNotice failure={catalog.failure} actions={<Button variant="default" size="sm" onClick={() => void catalog.reload()}>{t('inbounds.retryProtocols')}</Button>} />}
      <Card variant="outlined" padding="none" fill style={{ flex: 1 }}>
        <CardHeader title={t('inbounds.listeners')} headingLevel={2} padding="sm" actions={<Button variant="ghost" size="sm" icon={<IconRefresh />}
          onClick={() => { void read.reload(); void refresh(); }} loading={read.loading}>{t('inbounds.refresh')}</Button>} />
        <div style={{ padding: 'var(--stratum-space-5) var(--stratum-space-6)', borderBlockEnd: '1px solid var(--stratum-border-subtle)' }}>
          <SearchInput value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
            aria-label={t('inbounds.filter')} placeholder={t('inbounds.filterPlaceholder')} size="sm" style={{ inlineSize: 'min(100%, 24rem)' }} />
        </div>
        <CardBody padding="none" scroll scrollOrientation="both">
          <Table data={visible} columns={columns} rowKey={inboundID} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption={t('inbounds.caption')}
            emptyState={<EmptyState headingLevel={3} title={rows === null ? t('inbounds.empty.notRead') : rows.length ? t('inbounds.empty.noMatch') : t('inbounds.empty.none')}
              description={rows === null ? t('inbounds.empty.notReadHelp') : rows.length ? t('inbounds.empty.noMatchHelp') : t('inbounds.empty.noneHelp')}
              actions={rows !== null && !rows.length ? <Button variant="primary" disabled={!current || !protocolReady} onClick={() => openEditor(null)}>{t('inbounds.add')}</Button> : undefined} />} />
        </CardBody>
      </Card>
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
          {(peers.failure || profiles.failure) && <InlineMessage variant="warning">{t('inbounds.exitsUnavailable')} <Button type="button" size="xs" variant="ghost" onClick={() => { void peers.reload(); void profiles.reload(); }}>{t('inbounds.retry')}</Button></InlineMessage>}
          <InboundEditor existing={editing.existing} draft={editing.draft} onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }}
            protocols={catalog.data?.protocols ?? []} certificates={certificates.data?.certificates ?? null}
            peers={peers.data?.peers ?? null} profiles={profiles.data ? Object.values(profiles.data.xray_profiles ?? {}) : null} />
          {formError && <InlineMessage variant="danger">{formError}</InlineMessage>}
        </form>}
      </Drawer>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); void refresh(); }} />
    </Screen>
  );
}
