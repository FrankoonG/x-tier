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
import { LiveSwitch, Muted, NotObserved, Observed, Small, StateBadge, Stack, useLive } from './network/common';

interface Editing { existingId: string | null; revision: number; draft: ProfileDraft }
interface Adding { revision: number; id: string; profileId: string }
type Row2 = { id: string; profile: ConnectivityProfile };

export function Connectivity() {
  const { revision, revisionRead, epoch, refresh, daemon, daemonError } = useControl();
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

  const reviewEnabled = (row: Row2, enabled: boolean) => {
    try {
      const input = buildProfileInput({ ...newProfileDraft(row.id, row.profile, sources), enabled }, row.id, catalog);
      review({ operation: connectivityMutations.put(input, false), expectedRevision: read.data!.revision,
        title: `${enabled ? 'Enable' : 'Disable'} ${row.id}`, confirmLabel: enabled ? 'Enable' : 'Disable',
        description: enabled ? 'Mappings can be added for this profile.' : 'New mappings are refused. Remove existing ones first.' });
    } catch (error) {
      toast({ variant: 'warning', title: `Cannot change ${row.id}`, message: error instanceof Error ? error.message : String(error) });
    }
  };
  const reviewRemove = (row: Row2) => review({
    operation: connectivityMutations.remove(row.id), expectedRevision: read.data!.revision, destructive: true,
    title: `Delete ${row.id}`, confirmLabel: 'Delete profile', description: 'Remove its mappings first; the daemon refuses to delete a profile in use.',
  });
  const reviewLease = (lease: MappingLease, remove: boolean) => review({
    operation: remove ? connectivityMutations.removeMapping(lease.handle) : connectivityMutations.renewMapping(lease.handle),
    title: `${remove ? 'Remove' : 'Renew'} mapping ${lease.handle.id}`, confirmLabel: remove ? 'Remove mapping' : 'Renew', destructive: remove,
    description: remove ? `Asks the gateway to delete ${lease.external}.` : 'Asks the gateway to extend the lease now.',
  });

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !read.data) return;
    try {
      const input = buildProfileInput(editing.draft, editing.existingId, catalog);
      if (!editing.existingId && read.data.profiles[input.id]) throw new Error('That profile ID already exists.');
      mutation.open({
        operation: connectivityMutations.put(input, !editing.existingId), expectedRevision: editing.revision,
        title: editing.existingId ? `Update ${input.id}` : `Add ${input.id}`, confirmLabel: editing.existingId ? 'Apply changes' : 'Add profile',
        description: `${PROTOCOL_LABEL[input.protocol]} on ${input.gateway}, ${input.transport.toUpperCase()} ${input.external_port} → ${input.source}:${input.internal_port}.`,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the profile fields.');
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
    if (!ID_PATTERN.test(adding.id.trim())) { setAddError('Give the mapping an ID: letters, digits, ".", "_" or "-".'); return; }
    if (!profile) { setAddError('Choose a profile.'); return; }
    const blocker = mappingBlocker(profile);
    if (blocker) { setAddError(blocker); return; }
    mutation.open({
      operation: connectivityMutations.addMapping(adding.id.trim(), adding.profileId), expectedRevision: adding.revision,
      title: `Add mapping ${adding.id.trim()}`, confirmLabel: 'Add mapping',
      description: `The check does not contact the gateway. Applying asks ${profile.gateway} for external port ${profile.external_port}.`,
    });
    setAddError(null);
  };

  const columns: TableColumn<Row2>[] = [
    { key: 'profile', header: 'Profile', cell: ({ id, profile }) => <Stack main={<strong>{id}</strong>} detail={PROTOCOL_LABEL[profile.protocol]} /> },
    { key: 'gateway', header: 'Gateway', cell: ({ profile }) => <Code variant="plain">{profile.gateway}</Code> },
    { key: 'source', header: 'Source', cell: ({ profile }) => <Stack main={<Code variant="plain">{profile.source.address}</Code>}
      detail={sourceLabel(profile.source) ?? `index ${profile.source.interface_index}`} /> },
    { key: 'ports', header: 'Ports', width: 170, cell: ({ profile }) => <Stack main={`${profile.external_port} → ${profile.internal.slice(profile.internal.lastIndexOf(':') + 1)}`}
      detail={`${profile.transport.toUpperCase()} · ${profile.lifetime_seconds} s lease`} /> },
    { key: 'inbound', header: 'Inbound', width: 130, cell: ({ profile }) => <Tag size="sm">{profile.inbound_id}</Tag> },
    { key: 'use', header: 'Use', width: 150, cell: ({ profile }) => {
      const blocker = mappingBlocker(profile);
      return blocker
        ? <Tooltip trigger={<Badge size="sm" variant="neutral" tabIndex={0}>{!profile.enabled ? 'Disabled' : !profile.trusted_network ? 'Untrusted' : 'UDP only'}</Badge>}>{blocker}</Tooltip>
        : <Badge size="sm" variant="success">Can map</Badge>;
    } },
    { key: 'actions', header: '', headerLabel: 'Profile actions', width: 58, align: 'end', cell: (row) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={`Actions for ${row.id}`} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(row)}>Edit profile</MenuItem>
        <MenuItem disabled={!current} onSelect={() => reviewEnabled(row, !row.profile.enabled)}>{row.profile.enabled ? 'Disable' : 'Enable'}</MenuItem>
        <MenuItem disabled={!current || !!mappingBlocker(row.profile) || !runtimeObserved} onSelect={() => openAdd(row.id)}>Add mapping</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(row)}>Delete profile</MenuItem>
      </Menu>
    ) },
  ];

  const leases = mappings.data?.leases ?? null;
  const leaseColumns: TableColumn<MappingLease>[] = [
    { key: 'mapping', header: 'Mapping', cell: (lease) => <Stack main={<strong>{lease.handle.id}</strong>}
      detail={read.data ? leaseProfileId(lease, read.data.profiles) ?? 'profile changed' : undefined} /> },
    { key: 'state', header: 'State', width: 150, cell: (lease) => <StateBadge state={lease.state} note={lease.last_error?.replaceAll('_', ' ')} /> },
    { key: 'external', header: 'External', cell: (lease) => <Stack main={<Code variant="plain">{lease.external || '—'}</Code>}
      detail={lease.peer_verified ? 'peer verified' : 'not verified by any peer'} /> },
    { key: 'expires', header: 'Expires', width: 130, cell: (lease) => <Timestamp value={lease.expires_at} display="relative" size="sm" /> },
    { key: 'renew', header: 'Renew after', width: 130, cell: (lease) => <Timestamp value={lease.renew_after} display="relative" size="sm" /> },
    { key: 'actions', header: '', headerLabel: 'Mapping actions', width: 160, align: 'end', cell: (lease) => <Row gap="var(--stratum-space-3)" wrap={false}>
      <Button size="xs" variant="ghost" disabled={!current} onClick={() => reviewLease(lease, false)}>Renew</Button>
      <Button size="xs" variant="ghost" disabled={!current} onClick={() => reviewLease(lease, true)}>Remove</Button>
    </Row> },
  ];

  const total = profiles?.length ?? 0;
  const profileOptions = (profiles ?? []).map(({ id, profile }) => {
    const blocker = mappingBlocker(profile);
    return { value: id, label: id, description: blocker ?? `${profile.gateway} · port ${profile.external_port}`, disabled: !!blocker };
  });

  return (
    <Screen header={<PageHeader title="Connectivity" description="Gateway port mappings and how this host is seen from outside."
      meta={profiles ? <Badge size="sm">{total} {total === 1 ? 'profile' : 'profiles'}</Badge> : <Badge variant="unknown" size="sm">Not read</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current || !interfaces.data} onClick={() => openEditor(null)}>Add profile</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}

      <Card variant="outlined" padding="none">
        <CardHeader title="Profiles" headingLevel={2} padding="sm" actions={<Button variant="ghost" size="sm" icon={<IconRefresh />}
          loading={read.loading || interfaces.loading} onClick={() => { void read.reload(); void interfaces.reload(); void refresh(); }}>Refresh</Button>} />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={profiles ?? []} columns={columns} rowKey={(row) => row.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption="Connectivity profiles"
            emptyState={<EmptyState headingLevel={3} title={profiles === null ? 'Profiles not read' : 'No profiles'}
              description={profiles === null ? 'The profile list is unknown.' : 'A profile says which gateway to ask for a port and where it points.'}
              actions={profiles !== null && !profiles.length ? <Button variant="primary" disabled={!current || !interfaces.data} onClick={() => openEditor(null)}>Add profile</Button> : undefined} />} />
        </CardBody>
      </Card>

      <Card variant="outlined" padding="none">
        <CardHeader title="Mappings" headingLevel={2} padding="sm" description={<Observed at={mappings.data?.observed_at} fallback="Leases held by the running daemon." />}
          actions={<Row gap="var(--stratum-space-6)" wrap={false}>
            <LiveSwitch live={live} onChange={setLive} disabled={!daemon || !!daemonError} what="mappings" />
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={mappings.loading} onClick={() => void mappings.reload()}>Refresh</Button>
            <Button variant="default" size="sm" icon={<IconPlus />} disabled={!current || !runtimeObserved || !profileOptions.some((option) => !option.disabled)}
              onClick={() => openAdd()}>Add mapping</Button>
          </Row>} />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={leases ?? []} columns={leaseColumns} rowKey={(lease) => lease.handle.id} density="compact" stickyHeader
            loading={mappings.pristine && mappings.loading} captionHidden caption="Mapping leases"
            emptyState={<EmptyState headingLevel={3} size="sm" title={leases === null ? 'Mappings not observed' : 'No mappings'}
              description={leases === null ? <NotObserved failure={mappings.failure} /> : 'No gateway holds a port for this node.'} />} />
        </CardBody>
      </Card>

      <ProbeCard sources={sources} interfacesFailure={interfaces.failure} />

      <Disclosure title="Host interfaces" headingLevel={2} variant="contained" size="sm"
        meta={interfaces.data ? <Timestamp value={interfaces.data.inventory.observed_at} display="relative" size="sm" /> : undefined}>
        <Table data={sources} rowKey={(source) => source.key} density="compact" captionHidden caption="Host interfaces"
          columns={[
            { key: 'name', header: 'Interface', cell: (source) => <Stack main={source.interface_name} detail={`index ${source.interface_index}`} /> },
            { key: 'address', header: 'Address', cell: (source) => <Code variant="plain">{source.address}/{source.prefix_bits}</Code> },
            { key: 'state', header: 'Use', width: 210, cell: (source) => source.excluded_reason
              ? <Badge size="sm" variant="neutral">{source.excluded_reason.replaceAll('_', ' ')}</Badge>
              : !source.up ? <Badge size="sm" variant="neutral">down</Badge>
              : <Badge size="sm" variant="success">{source.default_candidate ? 'usable · default' : 'usable'}</Badge> },
          ]}
          emptyState={<EmptyState headingLevel={3} size="sm" title={interfaces.data ? 'No interfaces' : 'Interfaces not read'}
            description={interfaces.failure?.title ?? 'The host reported no addresses.'} />} />
      </Disclosure>

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existingId ? `Edit ${editing.existingId}` : 'Add profile'}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>Cancel</Button>
          <Button type="submit" form="profile-editor" variant="primary" disabled={!editorCurrent}>Review change</Button></FormActions>
        </div>}>
        {editing && <form id="profile-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            The profiles changed. Reopen the editor to start from the latest settings.
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existingId ? profiles?.find((row) => row.id === editing.existingId) ?? null : null)}>Reload editor</Button>
          </InlineMessage>}
          <ProfileEditor existingId={editing.existingId} draft={editing.draft} sources={sources} inbounds={inboundList}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>

      <Drawer open={adding !== null && mutation.spec === null} onOpenChange={(open) => !open && setAdding(null)} side="right" size="sm" title="Add mapping"
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {addError && <InlineMessage variant="danger" role="alert">{addError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={() => setAdding(null)}>Cancel</Button>
          <Button type="submit" form="mapping-add" variant="primary" disabled={!current || adding?.revision !== read.data?.revision}>Review change</Button></FormActions>
        </div>}>
        {adding && <form id="mapping-add" onSubmit={submitAdd} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <Field label="Profile" required>
            <Select options={profileOptions} value={adding.profileId || null} placeholder="Choose a profile…" aria-label="Profile" fullWidth
              onChange={(value) => setAdding({ ...adding, profileId: value ?? '' })} />
          </Field>
          <Field label="Mapping ID" required description="Names the lease the daemon holds.">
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
      <CardHeader title="Probe" headingLevel={2} padding="sm" description="Ask a STUN helper which address it sees for one local source." />
      <CardBody padding="sm">
        <form onSubmit={run} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(12rem, 1fr))', gap: 'var(--stratum-space-6)', alignItems: 'end' }}>
            <Field label="Helper" required error={problem ?? undefined}>
              <Input value={draft.helper} placeholder="198.51.100.7:3478" spellCheck={false} fullWidth onChange={(event) => setDraft({ ...draft, helper: event.currentTarget.value })} />
            </Field>
            <Field label="Source" required>
              <Select options={sources.map(sourceOption)} value={sourceKey || null} placeholder={interfacesFailure ? 'Interfaces not read' : 'Choose a source…'}
                aria-label="Probe source" fullWidth onChange={(value) => setDraft({ ...draft, sourceKey: value ?? '' })} />
            </Field>
            <Field label="Source port" optional>
              <Input value={draft.sourcePort} inputMode="numeric" placeholder="Any" fullWidth onChange={(event) => setDraft({ ...draft, sourcePort: event.currentTarget.value })} />
            </Field>
          </div>
          <Row gap="var(--stratum-space-6)">
            <Button type="submit" variant="default" size="sm" loading={running} disabled={!sources.length}>Probe</Button>
            <Small>Sends one UDP request from this host. The helper only sees an address; no peer is verified.</Small>
          </Row>
          {failure && <FailureNotice failure={failure} variant="inline" />}
          {observation && (
            <StateMatrix layout="stack" size="sm" label="Probe result" dimensions={[
              { key: 'mapped', label: 'Seen as', value: <Code variant="plain">{observation.mapped}</Code>, status: 'ok' },
              { key: 'local', label: 'Local socket', value: <Code variant="plain">{observation.local}</Code> },
              { key: 'observer', label: 'Helper', value: <Code variant="plain">{observation.observer}</Code> },
              { key: 'when', label: 'Observed', value: <Timestamp value={observation.observed_at} display="relative" size="sm" /> },
              { key: 'valid', label: 'Valid until', value: <Timestamp value={observation.valid_until} size="sm" /> },
              { key: 'peer', label: 'Peer check', value: <Muted>Not verified</Muted>, status: 'unknown' },
            ]} />
          )}
        </form>
      </CardBody>
    </Card>
  );
}
