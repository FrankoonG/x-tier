import { useState, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, Disclosure, Drawer, EmptyState, Field, FormActions, IconMore, IconPlus, IconRefresh,
  InlineMessage, Input, Menu, MenuItem, MenuSeparator, PageHeader, Row, Screen, Select, StateMatrix, Table, Tag, Timestamp, Tooltip, toast,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import {
  connectivityMutations, getConnectivity, getInterfaces, getMappings, probe, type ConnectivityProfile, type ConnectivityResponse,
  type InterfaceSource, type InterfacesResponse, type MappingLease, type MappingStatusResponse, type ProbeResponse,
} from '../api/connectivity';
import { getInbounds } from '../api/control';
import type { InboundsResponse } from '../api/types';
import { describeFailure, type FailureView } from '../api/errors';
import { useShows } from '../shell/view';
import { useT, type MessageKey } from '../i18n';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import { ProfileEditor, sourceOption } from './connectivity/ProfileEditor';
import {
  PROTOCOL_LABEL, buildProbe, buildProfileInput, leaseProfileId, mappingBlocker, newProfileDraft, usableSources, type ProbeDraft,
  type ProfileDraft,
} from './connectivity/connectivityDraft';
import { ID_PATTERN } from './network/address';
import { LiveSwitch, Muted, NotObserved, Observed, PreviewRows, Small, StateBadge, Stack, field, goTime, useLive } from './network/common';

interface Editing { existingId: string | null; revision: number; draft: ProfileDraft }

/** Probe refusals that are facts about the network, not panel errors. */
const PROBE_FAILURE: Partial<Record<string, MessageKey>> = {
  'connectivity.timeout': 'connectivity.probeTimeout',
  'connectivity.source_bind': 'connectivity.probeBind',
  'connectivity.gateway_response_invalid': 'connectivity.probeMalformed',
};
interface Adding { revision: number; id: string; profileId: string }
type Row2 = { id: string; profile: ConnectivityProfile };

export function Connectivity() {
  const { t } = useT();
  const { revision, revisionRead, epoch, refresh, daemon, daemonError } = useControl();
  const shows = useShows();
  const read = useDomainRead<ConnectivityResponse>('connectivity', getConnectivity, [revision, epoch]);
  const interfaces = useDomainRead<InterfacesResponse>('connectivity-interfaces', getInterfaces, [epoch]);
  const inbounds = useDomainRead<InboundsResponse>('connectivity-inbounds', getInbounds, [revision, epoch]);
  const mappings = useDomainRead<MappingStatusResponse>('connectivity-mappings', getMappings, [revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [adding, setAdding] = useState<Adding | null>(null);
  const [addError, setAddError] = useState<string | null>(null);
  const [live, setLive] = useState(false);
  useLive(live, mappings.reload);
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision;
  const profiles = read.data ? Object.entries(read.data.profiles).sort(([a], [b]) => a.localeCompare(b)).map(([id, profile]): Row2 => ({ id, profile })) : null;
  const sources = interfaces.data?.inventory.sources ?? [];
  const inboundList = inbounds.data?.inbounds ?? [];
  const sourceLabel = (selection: ConnectivityProfile['source']) =>
    sources.find((item) => item.interface_index === selection.interface_index && item.address === selection.address)?.interface_name;
  const runtimeObserved = mappings.data !== null && mappings.failure === null;

  const openEditor = (row: Row2 | null) => {
    if (!current || !read.data) return;
    setEditing({ existingId: row?.id ?? null, revision: read.data.revision, draft: newProfileDraft(row?.id ?? '', row?.profile ?? null, sources) });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };
  const review = (spec: MutationSpec) => { if (current) mutation.open(spec); };
  const catalog = { sources, inboundIds: inboundList.map((inbound) => inbound.id).filter((id): id is string => !!id) };
  const yesNo = (value: unknown) => (typeof value === 'boolean' ? t(value ? 'net.yes' : 'net.no') : undefined);
  const text = (value: unknown) => (typeof value === 'string' || typeof value === 'number' ? String(value) : undefined);
  const profileRows = (profile: unknown) => {
    const protocol = text(field(profile, 'protocol')) as keyof typeof PROTOCOL_LABEL | undefined;
    return [
      [t('connectivity.f.protocol'), protocol ? PROTOCOL_LABEL[protocol] ?? protocol : undefined],
      [t('connectivity.f.transport'), text(field(profile, 'transport'))?.toUpperCase()],
      [t('connectivity.col.gateway'), text(field(profile, 'gateway'))],
      [t('connectivity.source'), text(field(profile, 'internal'))],
      [t('connectivity.f.externalPort'), text(field(profile, 'external_port'))],
      [t('net.inbound'), text(field(profile, 'inbound_id'))],
      [t('connectivity.f.lifetime'), typeof field(profile, 'lifetime_seconds') === 'number' ? t('net.seconds', { count: field(profile, 'lifetime_seconds') as number }) : undefined],
      [t('connectivity.f.trusted'), yesNo(field(profile, 'trusted_network'))],
      [t('net.enabled'), yesNo(field(profile, 'enabled'))],
    ] as [string, string | undefined][];
  };
  const leaseRows = (lease: unknown) => [
    [t('connectivity.col.mapping'), text(field(lease, 'handle', 'id'))],
    [t('connectivity.col.external'), text(field(lease, 'external'))],
    [t('net.state'), text(field(lease, 'state'))],
    [t('net.expires'), goTime(text(field(lease, 'expires_at'))) ?? undefined],
  ] as [string, string | undefined][];

  const reviewEnabled = (row: Row2, enabled: boolean) => {
    try {
      const input = buildProfileInput({ ...newProfileDraft(row.id, row.profile, sources), enabled }, row.id, catalog);
      review({ operation: connectivityMutations.put(input, false), expectedRevision: read.data!.revision,
        title: t(enabled ? 'net.enableTitle' : 'net.disableTitle', { name: row.id }), confirmLabel: t(enabled ? 'net.enable' : 'net.disable'),
        description: t(enabled ? 'connectivity.enableDesc' : 'connectivity.disableDesc'),
        summarise: (payload) => <PreviewRows rows={profileRows(field(payload, 'result', 'profile'))} /> });
    } catch (error) {
      toast({ variant: 'warning', title: t('connectivity.cannotChange', { id: row.id }), message: error instanceof Error ? error.message : String(error) });
    }
  };
  const reviewRemove = (row: Row2) => review({
    operation: connectivityMutations.remove(row.id), expectedRevision: read.data!.revision, destructive: true,
    title: t('net.deleteTitle', { name: row.id }), confirmLabel: t('connectivity.delete'), description: t('connectivity.deleteDesc'),
    summarise: (payload) => <PreviewRows rows={[[t('net.removes'), text(field(payload, 'result', 'removed'))]]} />,
  });
  const reviewLease = async (stale: MappingLease, remove: boolean) => {
    let lease = stale;
    try {
      const fresh = await getMappings();
      lease = fresh.leases.find((item) => item.handle.id === stale.handle.id) ?? stale;
    } catch { /* the dialog's own check reports a stale handle */ }
    review({
    operation: remove ? connectivityMutations.removeMapping(lease.handle) : connectivityMutations.renewMapping(lease.handle),
    title: t(remove ? 'connectivity.removeTitle' : 'connectivity.renewTitle', { id: lease.handle.id }),
    confirmLabel: t(remove ? 'connectivity.removeConfirm' : 'connectivity.renew'), destructive: remove,
    description: remove ? t('connectivity.removeDesc', { external: lease.external }) : t('connectivity.renewDesc'),
    summarise: (payload) => <PreviewRows rows={[...leaseRows(field(payload, 'result', 'lease')), [t('connectivity.gatewayContacted'), field(payload, 'dry_run') === true ? t('connectivity.checkOnly') : undefined]]} />,
    });
  };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !read.data) return;
    try {
      const input = buildProfileInput(editing.draft, editing.existingId, catalog);
      if (!editing.existingId && read.data.profiles[input.id]) throw new Error(t('connectivity.idExists'));
      mutation.open({
        operation: connectivityMutations.put(input, !editing.existingId), expectedRevision: editing.revision,
        title: t(editing.existingId ? 'net.updateTitle' : 'net.addTitle', { name: input.id }),
        confirmLabel: t(editing.existingId ? 'net.applyChanges' : 'connectivity.addConfirm'),
        description: t('connectivity.reviewDesc', { protocol: PROTOCOL_LABEL[input.protocol], gateway: input.gateway, transport: input.transport.toUpperCase(),
          external: input.external_port, internal: `${input.source}:${input.internal_port}` }),
        summarise: (payload) => <PreviewRows rows={profileRows(field(payload, 'result', 'profile'))} />,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t('connectivity.checkFields'));
    }
  };

  const openAdd = (profileId = '') => {
    if (!current || !read.data) return;
    setAdding({ revision: read.data.revision, id: profileId ? `${profileId}-map` : '', profileId });
    setAddError(null);
  };
  const submitAdd = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!adding || !read.data) return;
    const profile = read.data.profiles[adding.profileId];
    if (!ID_PATTERN.test(adding.id.trim())) { setAddError(t('connectivity.mappingIdProblem')); return; }
    if (!profile) { setAddError(t('connectivity.chooseProfile')); return; }
    const blocker = mappingBlocker(profile, inboundList);
    if (blocker) { setAddError(blocker); return; }
    mutation.open({
      operation: connectivityMutations.addMapping(adding.id.trim(), adding.profileId), expectedRevision: adding.revision,
      title: t('connectivity.addMappingTitle', { id: adding.id.trim() }), confirmLabel: t('connectivity.addMapping'),
      description: t('connectivity.addMappingDesc', { gateway: profile.gateway, port: profile.external_port }),
      summarise: (payload) => <PreviewRows rows={[
        [t('connectivity.col.mapping'), text(field(payload, 'result', 'id'))],
        [t('connectivity.profile'), text(field(payload, 'result', 'profile_id'))],
        [t('connectivity.col.gateway'), text(field(payload, 'result', 'profile', 'gateway'))],
        [t('connectivity.f.externalPort'), text(field(payload, 'result', 'profile', 'external_port'))],
        [t('connectivity.gatewayContacted'), field(payload, 'result', 'gateway_contacted') === false ? t('connectivity.checkOnly') : undefined],
      ]} />,
    });
    setAddError(null);
  };

  const columns: TableColumn<Row2>[] = [
    { key: 'profile', header: t('connectivity.col.profile'), cell: ({ id, profile }) => <Stack main={<strong>{id}</strong>} detail={PROTOCOL_LABEL[profile.protocol]} /> },
    { key: 'gateway', header: t('connectivity.col.gateway'), cell: ({ profile }) => <Code variant="plain">{profile.gateway}</Code> },
    { key: 'source', header: t('connectivity.col.source'), cell: ({ profile }) => <Stack main={<Code variant="plain">{profile.source.address}</Code>}
      detail={sourceLabel(profile.source) ?? t('net.index', { index: profile.source.interface_index })} /> },
    { key: 'ports', header: t('connectivity.col.ports'), width: 170, cell: ({ profile }) => <Stack main={`${profile.external_port} → ${profile.internal.slice(profile.internal.lastIndexOf(':') + 1)}`}
      detail={t('connectivity.leaseSeconds', { transport: profile.transport.toUpperCase(), count: profile.lifetime_seconds })} /> },
    { key: 'inbound', header: t('net.inbound'), width: 130, cell: ({ profile }) => <Tag size="sm">{profile.inbound_id}</Tag> },
    { key: 'use', header: t('connectivity.col.use'), width: 150, cell: ({ profile }) => {
      const blocker = mappingBlocker(profile, inbounds.data ? inboundList : undefined);
      return blocker
        ? <Tooltip trigger={<Badge size="sm" variant="neutral" tabIndex={0}>{t(!profile.enabled ? 'net.disabled' : !profile.trusted_network ? 'connectivity.untrusted' : profile.transport !== 'tcp' ? 'connectivity.udpOnly' : 'connectivity.cannotMap')}</Badge>}>{blocker}</Tooltip>
        : <Badge size="sm" variant="success">{t('connectivity.canMap')}</Badge>;
    } },
    { key: 'actions', header: '', headerLabel: t('connectivity.actions'), width: 58, align: 'end', cell: (row) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('net.actionsFor', { name: row.id })} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(row)}>{t('connectivity.edit')}</MenuItem>
        <MenuItem disabled={!current} onSelect={() => reviewEnabled(row, !row.profile.enabled)}>{t(row.profile.enabled ? 'net.disable' : 'net.enable')}</MenuItem>
        <MenuItem disabled={!current || !!mappingBlocker(row.profile, inbounds.data ? inboundList : undefined) || !runtimeObserved} onSelect={() => openAdd(row.id)}>{t('connectivity.addMapping')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(row)}>{t('connectivity.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const leases = mappings.data?.leases ?? null;
  const leaseColumns: TableColumn<MappingLease>[] = [
    { key: 'mapping', header: t('connectivity.col.mapping'), cell: (lease) => <Stack main={<strong>{lease.handle.id}</strong>}
      detail={read.data ? leaseProfileId(lease, read.data.profiles) ?? t('connectivity.profileChanged') : undefined} /> },
    { key: 'state', header: t('net.state'), width: 150, cell: (lease) => <StateBadge state={lease.state} note={lease.last_error?.replaceAll('_', ' ')} /> },
    { key: 'external', header: t('connectivity.col.external'), cell: (lease) => <Stack main={<Code variant="plain">{lease.external || '—'}</Code>}
      detail={t(lease.peer_verified ? 'connectivity.peerVerified' : 'connectivity.notVerified')} /> },
    { key: 'expires', header: t('net.expires'), width: 130, cell: (lease) => goTime(lease.expires_at) ? <Timestamp value={goTime(lease.expires_at)} display="relative" size="sm" /> : <Muted>—</Muted> },
    { key: 'renew', header: t('connectivity.col.renewAfter'), width: 130, cell: (lease) => goTime(lease.renew_after) ? <Timestamp value={goTime(lease.renew_after)} display="relative" size="sm" /> : <Muted>—</Muted> },
    { key: 'actions', header: '', headerLabel: t('connectivity.mappingActions'), width: 160, align: 'end', cell: (lease) => <Row gap="var(--stratum-space-3)" wrap={false}>
      <Button size="xs" variant="ghost" disabled={!current} onClick={() => void reviewLease(lease, false)}>{t('connectivity.renew')}</Button>
      <Button size="xs" variant="ghost" disabled={!current} onClick={() => void reviewLease(lease, true)}>{t('connectivity.remove')}</Button>
    </Row> },
  ];

  const total = profiles?.length ?? 0;
  const profileOptions = (profiles ?? []).map(({ id, profile }) => {
    const blocker = mappingBlocker(profile, inbounds.data ? inboundList : undefined);
    return { value: id, label: id, description: blocker ?? `${profile.gateway} · ${t('connectivity.portLine', { port: profile.external_port })}`, disabled: !!blocker };
  });

  return (
    <Screen header={<PageHeader title={t('nav.connectivity')} description={t('connectivity.description')}
      meta={profiles ? <Badge size="sm">{total === 1 ? t('connectivity.countOne') : t('connectivity.count', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('net.notRead')}</Badge>}
      actions={<Row gap="var(--stratum-space-4)">
        <Button variant="default" size="sm" icon={<IconPlus />} disabled={!current || !runtimeObserved || !profileOptions.some((option) => !option.disabled)}
          onClick={() => openAdd()}>{t('connectivity.addMapping')}</Button>
        <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current || !interfaces.data} onClick={() => openEditor(null)}>{t('connectivity.addProfile')}</Button>
      </Row>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('net.tryAgain')}</Button>} />}

      {shows('profiles') && <Card variant="outlined" padding="none">
        <CardHeader title={t('connectivity.profiles')} headingLevel={2} padding="sm" actions={<Button variant="ghost" size="sm" icon={<IconRefresh />}
          loading={read.loading || interfaces.loading} onClick={() => { void read.reload(); void interfaces.reload(); void refresh(); }}>{t('shell.refresh')}</Button>} />
        <CardBody padding="none" scroll scrollOrientation="both">
          <Table data={profiles ?? []} columns={columns} rowKey={(row) => row.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption={t('connectivity.caption')}
            emptyState={<EmptyState headingLevel={3} title={t(profiles === null ? 'connectivity.notReadTitle' : 'connectivity.emptyTitle')}
              description={t(profiles === null ? 'net.listUnknown' : 'connectivity.emptyBody')}
              actions={profiles !== null && !profiles.length ? <Button variant="primary" disabled={!current || !interfaces.data} onClick={() => openEditor(null)}>{t('connectivity.addProfile')}</Button> : undefined} />} />
        </CardBody>
      </Card>}

      {shows('mappings') && <Card variant="outlined" padding="none">
        <CardHeader title={t('connectivity.mappings')} headingLevel={2} padding="sm" description={<Observed at={mappings.data?.observed_at} fallback={t('connectivity.mappingsFallback')} />}
          actions={<Row gap="var(--stratum-space-4)">
            <LiveSwitch live={live} onChange={setLive} disabled={!daemon || !!daemonError} what={t('connectivity.liveWhat')} />
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={mappings.loading} onClick={() => void mappings.reload()}>{t('shell.refresh')}</Button>
          </Row>} />
        <CardBody padding="none" scroll scrollOrientation="both">
          <Table data={leases ?? []} columns={leaseColumns} rowKey={(lease) => lease.handle.id} density="compact" stickyHeader
            loading={mappings.pristine && mappings.loading} captionHidden caption={t('connectivity.leasesCaption')}
            emptyState={<EmptyState headingLevel={3} size="sm" title={t(leases === null ? 'connectivity.mappingsNotObserved' : 'connectivity.noMappings')}
              description={leases === null ? <NotObserved failure={mappings.failure} /> : t('connectivity.noMappingsBody')} />} />
        </CardBody>
      </Card>}

      {shows('probe') && <ProbeCard sources={sources} interfacesFailure={interfaces.failure} />}

      {shows('probe') && <Disclosure title={t('connectivity.interfaces')} headingLevel={2} variant="contained" size="sm"
        meta={interfaces.data ? <Timestamp value={interfaces.data.inventory.observed_at} display="relative" size="sm" /> : undefined}>
        <Table data={sources} rowKey={(source) => source.key} density="compact" captionHidden caption={t('connectivity.interfaces')}
          columns={[
            { key: 'name', header: t('connectivity.col.interface'), cell: (source) => <Stack main={source.interface_name} detail={t('net.index', { index: source.interface_index })} /> },
            { key: 'address', header: t('connectivity.col.address'), cell: (source) => <Code variant="plain">{source.address}/{source.prefix_bits}</Code> },
            { key: 'state', header: t('connectivity.col.use'), width: 210, cell: (source) => source.excluded_reason
              ? <Badge size="sm" variant="neutral">{source.excluded_reason.replaceAll('_', ' ')}</Badge>
              : !source.up ? <Badge size="sm" variant="neutral">{t('connectivity.down')}</Badge>
              : <Badge size="sm" variant="success">{t(source.default_candidate ? 'connectivity.usableDefault' : 'connectivity.usable')}</Badge> },
          ]}
          emptyState={<EmptyState headingLevel={3} size="sm" title={t(interfaces.data ? 'connectivity.noInterfaces' : 'connectivity.interfacesNotRead')}
            description={interfaces.failure?.title ?? t('connectivity.noInterfacesBody')} />} />
      </Disclosure>}

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existingId ? t('net.editTitle', { name: editing.existingId }) : t('connectivity.addProfile')}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>{t('net.cancel')}</Button>
          <Button type="submit" form="profile-editor" variant="primary" disabled={!editorCurrent}>{t('net.reviewChange')}</Button></FormActions>
        </div>}>
        {editing && <form id="profile-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            {t('connectivity.editorChanged')}
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existingId ? profiles?.find((row) => row.id === editing.existingId) ?? null : null)}>{t('net.reloadEditor')}</Button>
          </InlineMessage>}
          <ProfileEditor existingId={editing.existingId} draft={editing.draft} sources={sources} inbounds={inboundList}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>

      <Drawer open={adding !== null && mutation.spec === null} onOpenChange={(open) => !open && setAdding(null)} side="right" size="sm" title={t('connectivity.mappingDrawer')}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {addError && <InlineMessage variant="danger" role="alert">{addError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={() => setAdding(null)}>{t('net.cancel')}</Button>
          <Button type="submit" form="mapping-add" variant="primary" disabled={!current || adding?.revision !== read.data?.revision}>{t('net.reviewChange')}</Button></FormActions>
        </div>}>
        {adding && <form id="mapping-add" onSubmit={submitAdd} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <Field label={t('connectivity.profile')} required>
            <Select options={profileOptions} value={adding.profileId || null} placeholder={t('connectivity.chooseProfilePh')} aria-label={t('connectivity.profile')} fullWidth
              onChange={(value) => setAdding({ ...adding, profileId: value ?? '' })} />
          </Field>
          <Field label={t('connectivity.mappingId')} required description={t('connectivity.mappingIdDesc')}>
            <Input value={adding.id} spellCheck={false} fullWidth onChange={(event) => setAdding({ ...adding, id: event.currentTarget.value })} />
          </Field>
        </form>}
      </Drawer>

      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') { closeEditor(); setAdding(null); }
      }} onApplied={() => { closeEditor(); setAdding(null); void refresh(); void mappings.reload(); }} />
    </Screen>
  );
}

function ProbeCard({ sources, interfacesFailure }: { sources: readonly InterfaceSource[]; interfacesFailure: FailureView | null }) {
  const { t } = useT();
  const usable = usableSources(sources);
  const [draft, setDraft] = useState<ProbeDraft>({ helper: '', sourceKey: '', sourcePort: '' });
  const [problem, setProblem] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<ProbeResponse | null>(null);
  const [failure, setFailure] = useState<FailureView | null>(null);
  const sourceKey = draft.sourceKey || usable.find((source) => source.default_candidate && !source.address.includes(':'))?.key || '';

  const run = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setProblem(null);
    let input;
    try { input = buildProbe({ ...draft, sourceKey }, sources); } catch (error) { setProblem(error instanceof Error ? error.message : String(error)); return; }
    setRunning(true);
    setFailure(null);
    setResult(null);
    try { setResult(await probe(input)); } catch (error) { setFailure(describeFailure(error)); } finally { setRunning(false); }
  };

  const observation = result?.observation;
  return (
    <Card variant="outlined" padding="none">
      <CardHeader title={t('connectivity.probe')} headingLevel={2} padding="sm" description={t('connectivity.probeDesc')} />
      <CardBody padding="sm">
        <form onSubmit={run} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(12rem, 1fr))', gap: 'var(--stratum-space-6)', alignItems: 'end' }}>
            <Field label={t('connectivity.helper')} required error={problem ?? undefined}>
              <Input value={draft.helper} placeholder="198.51.100.7:3478" spellCheck={false} fullWidth onChange={(event) => setDraft({ ...draft, helper: event.currentTarget.value })} />
            </Field>
            <Field label={t('connectivity.source')} required>
              <Select options={sources.map((source) => sourceOption(source, t))} value={sourceKey || null} placeholder={t(interfacesFailure ? 'connectivity.interfacesNotRead' : 'connectivity.chooseSource')}
                aria-label={t('connectivity.source')} fullWidth onChange={(value) => setDraft({ ...draft, sourceKey: value ?? '' })} />
            </Field>
            <Field label={t('connectivity.sourcePort')} optional>
              <Input value={draft.sourcePort} inputMode="numeric" placeholder={t('connectivity.any')} fullWidth onChange={(event) => setDraft({ ...draft, sourcePort: event.currentTarget.value })} />
            </Field>
          </div>
          <Row gap="var(--stratum-space-6)">
            <Button type="submit" variant="default" size="sm" loading={running} disabled={!sources.length}>{t('connectivity.probe')}</Button>
            <Small>{t('connectivity.probeNote')}</Small>
          </Row>
          {failure && (PROBE_FAILURE[failure.code]
            ? <InlineMessage variant="warning">{t(PROBE_FAILURE[failure.code]!)} <Code>{failure.code}</Code></InlineMessage>
            : <FailureNotice failure={failure} variant="inline" />)}
          {observation && (
            <StateMatrix layout="stack" size="sm" label={t('connectivity.probeResult')} dimensions={[
              { key: 'mapped', label: t('connectivity.seenAs'), value: <Code variant="plain">{observation.mapped}</Code>, status: 'ok' },
              { key: 'local', label: t('connectivity.localSocket'), value: <Code variant="plain">{observation.local}</Code> },
              { key: 'observer', label: t('connectivity.helper'), value: <Code variant="plain">{observation.observer}</Code> },
              { key: 'when', label: t('net.observed'), value: <Timestamp value={observation.observed_at} display="relative" size="sm" /> },
              { key: 'valid', label: t('connectivity.validUntil'), value: <Timestamp value={observation.valid_until} size="sm" /> },
              { key: 'peer', label: t('connectivity.peerCheck'), value: <Muted>{t('connectivity.notVerifiedShort')}</Muted>, status: 'unknown' },
            ]} />
          )}
        </form>
      </CardBody>
    </Card>
  );
}
