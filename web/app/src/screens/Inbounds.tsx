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

interface Editing {
  existing: InboundConfig | null;
  revision: number;
  draft: InboundDraft;
}

export function Inbounds() {
  const { revision, revisionRead, epoch, refresh, daemon, daemonError } = useControl();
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
      title: (enabled ? 'Enable ' : 'Disable ') + (row.name || inboundID(row)), confirmLabel: enabled ? 'Enable' : 'Disable',
      description: enabled ? 'Start accepting connections on this listener.' : 'Stop accepting connections on this listener.',
    });
  };
  const reviewRemove = (row: InboundConfig) => {
    if (!current) return;
    mutation.open({
      operation: mutations.inboundRemove(inboundID(row)), expectedRevision: read.data!.revision,
      title: 'Delete ' + (row.name || inboundID(row)), confirmLabel: 'Delete inbound', destructive: true,
      description: 'This removes the listener and its saved native settings. Other listeners are kept.',
    });
  };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !protocolReady) return;
    try {
      const descriptor = catalog.data!.protocols.find((item) => item.name === editing.draft.protocol);
      if (!descriptor) throw new Error('This protocol is unavailable in the current build.');
      const input = buildInboundInput(editing.draft, editing.existing, descriptor);
      if (!editing.existing && rows?.some((row) => inboundID(row) === input.id)) throw new Error('That inbound ID already exists. Choose another ID.');
      if (input.certificateId && (certificates.failure || !certificates.data?.certificates.some((cert) => cert.id === input.certificateId && cert.has_private_key))) {
        throw new Error('Select an available certificate with a private key, or refresh the certificate list.');
      }
      if (editing.draft.exitPeer && (peers.failure || profiles.failure
        || !isVersionedReadCurrent(revisionRead, revision, peers) || !isVersionedReadCurrent(revisionRead, revision, profiles))) {
        throw new Error('Refresh peers and profiles before choosing a mesh exit.');
      }
      if (legacyInbound(editing.existing) && editing.existing?.purpose !== 'node' && !input.exitPeer) {
        throw new Error('This managed SOCKS listener requires its existing mesh exit.');
      }
      mutation.open({
        operation: editing.existing ? mutations.inboundUpdate(input) : mutations.inboundCreate(input),
        expectedRevision: editing.revision,
        title: (editing.existing ? 'Update ' : 'Add ') + (editing.draft.name.trim() || input.id),
        description: editing.existing ? 'Listener changes may briefly interrupt connections.' : 'Create and enable this listener.',
        confirmLabel: editing.existing ? 'Apply changes' : 'Add inbound',
      });
      setFormError(null);
    } catch (error) {
      // Draft parsing throws local generic messages, never JSON fragments or credentials.
      setFormError(error instanceof Error ? error.message : 'Check the inbound fields.');
    }
  };

  const columns: TableColumn<InboundConfig>[] = [
    { key: 'identity', header: 'Inbound', cell: (row) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{row.name || inboundID(row)}</strong>
      {row.name && row.name !== inboundID(row) && <Code variant="plain">{inboundID(row)}</Code>}
    </div> },
    { key: 'protocol', header: 'Protocol', width: 155, cell: (row) => <Tag size="sm">
      {catalog.data?.protocols.find((item) => item.name === inboundProtocol(row))?.label ?? inboundProtocol(row)}
    </Tag> },
    { key: 'listen', header: 'Listen address', cell: (row) => row.listen ? <Code variant="plain">{row.listen}</Code>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>{inboundProtocol(row) === 'tun' ? 'Host interface' : 'Not set'}</span> },
    { key: 'purpose', header: 'Purpose / exit', width: 200, cell: (row) => <div style={{ display: 'grid', gap: 2 }}>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-3)' }}>
        {row.purpose === 'node' ? 'Node interconnect' : 'Client proxy'}
        {row.managed_users && <Badge size="xs" variant="accent">Users</Badge>}
      </span>
      {row.purpose !== 'node' && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
        {row.route_intent_id ? `Route ${row.route_intent_id}` : row.exit_peer ? `Peer ${row.exit_peer}` : 'Direct'}
      </span>}
    </div> },
    { key: 'runtime', header: 'Runtime', width: 135, cell: (row) => {
      if (!row.enabled) return <Badge size="sm" variant="neutral">Disabled</Badge>;
      if (!daemon || daemonError) return <Badge size="sm" variant="unknown">Not observed</Badge>;
      const tag = row.runtime_tag ?? (row.kind === 'node-vless' ? 'xtier-node-vless' : row.kind === 'socks' ? 'xtier-user-socks' : null);
      const observed = tag ? daemon.xray.inbounds.find((item) => item.tag === tag) : null;
      if (!observed) return <Badge size="sm" variant="unknown">Not reported</Badge>;
      return <Badge size="sm" variant={observed.state === 'bound' ? 'success' : observed.state === 'missing' ? 'danger' : 'warning'}>
        {observed.state}
      </Badge>;
    } },
    { key: 'enabled', header: 'Enabled', width: 90, cell: (row) => <Switch checked={row.enabled}
      aria-label={'Enable ' + (row.name || inboundID(row))} disabled={!current} onCheckedChange={(enabled) => reviewState(row, enabled)} /> },
    { key: 'actions', header: '', headerLabel: 'Inbound actions', width: 58, align: 'end', cell: (row) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={'Actions for ' + (row.name || inboundID(row))} />}>
        <MenuItem disabled={!current || !protocolReady} onSelect={() => openEditor(row)}>Edit inbound</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(row)}>Delete inbound</MenuItem>
      </Menu>
    ) },
  ];

  return (
    <Screen fill header={<PageHeader title="Inbounds" description="Listeners for client traffic and node interconnects."
      meta={rows ? <Badge size="sm">{rows.length} {rows.length === 1 ? 'inbound' : 'inbounds'}</Badge> : <Badge variant="unknown" size="sm">Not read</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current || !protocolReady} onClick={() => openEditor(null)}>Add inbound</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}
      {catalog.failure && <FailureNotice failure={catalog.failure} actions={<Button variant="default" size="sm" onClick={() => void catalog.reload()}>Retry protocols</Button>} />}
      <Card variant="outlined" padding="none" fill style={{ flex: 1 }}>
        <CardHeader title="Listeners" headingLevel={2} padding="sm" actions={<Button variant="ghost" size="sm" icon={<IconRefresh />}
          onClick={() => { void read.reload(); void refresh(); }} loading={read.loading}>Refresh</Button>} />
        <div style={{ padding: 'var(--stratum-space-5) var(--stratum-space-6)', borderBlockEnd: '1px solid var(--stratum-border-subtle)' }}>
          <SearchInput value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
            aria-label="Filter inbounds" placeholder="Name, ID, protocol or address…" size="sm" style={{ inlineSize: 'min(100%, 24rem)' }} />
        </div>
        <CardBody padding="none" scrollOrientation="both">
          <Table data={visible} columns={columns} rowKey={inboundID} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption="Configured inbound instances"
            emptyState={<EmptyState headingLevel={3} title={rows === null ? 'Inbounds not read' : rows.length ? 'No matching inbounds' : 'No inbounds configured'}
              description={rows === null ? 'Listener contents are unknown.' : rows.length ? 'Try another name, ID or protocol.' : 'Add a listener for client traffic or node connections.'}
              actions={rows !== null && !rows.length ? <Button variant="primary" disabled={!current || !protocolReady} onClick={() => openEditor(null)}>Add inbound</Button> : undefined} />} />
        </CardBody>
      </Card>
      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? 'Edit ' + (editing.existing.name || inboundID(editing.existing)) : 'Add inbound'}
        footer={<FormActions><Button type="button" variant="subtle" onClick={closeEditor}>Cancel</Button>
          <Button type="submit" form="inbound-editor" variant="primary" disabled={!editorCurrent || !protocolReady}>Review change</Button></FormActions>}>
        {editing && <form id="inbound-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            The inbound configuration changed. Reopen the editor to use the latest settings.
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => {
              const existing = editing.existing ? rows?.find((row) => inboundID(row) === inboundID(editing.existing!)) ?? null : null;
              openEditor(existing);
            }}>Reload editor</Button>
          </InlineMessage>}
          {certificates.failure && <InlineMessage variant="warning">Certificates are unavailable. <Button type="button" size="xs" variant="ghost" onClick={() => void certificates.reload()}>Retry</Button></InlineMessage>}
          {(peers.failure || profiles.failure) && <InlineMessage variant="warning">Mesh exits are unavailable. <Button type="button" size="xs" variant="ghost" onClick={() => { void peers.reload(); void profiles.reload(); }}>Retry</Button></InlineMessage>}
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
