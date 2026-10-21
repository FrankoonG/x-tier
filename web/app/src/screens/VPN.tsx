import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, Drawer, EmptyState, Field, FormActions, IconMore, IconPlus, IconRefresh,
  InlineMessage, Menu, MenuItem, MenuSeparator, PageHeader, PasswordInput, Row, Screen, SegmentedControl, Select, Spinner,
  StateMatrix, Switch, Table, Tag, Timestamp,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import {
  getVPN, getVPNCapabilities, getVPNStatus, vpnMutations, type VPNCapabilitiesResponse, type VPNProtocol, type VPNResponse,
  type VPNService, type VPNStatusResponse,
} from '../api/vpn';
import { getUsers, userMutations, type UsersResponse } from '../api/users';
import { getInbounds } from '../api/control';
import type { InboundsResponse } from '../api/types';
import { getCertificates, type CertificateInventory } from '../api/certificates';
import { describeFailure, type FailureView } from '../api/errors';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import { VPNEditor } from './vpn/VPNEditor';
import {
  CREDENTIAL_LABEL, PROTOCOL_LABEL, buildVPNInput, credentialProblem, credentialState, isIPsec, newVPNDraft, userWithCredential,
  type CredentialDraft, type VPNDraft,
} from './vpn/vpnDraft';
import { LiveSwitch, Muted, NotObserved, Observed, Small, StateBadge, Stack, useLive } from './network/common';

interface Editing { existing: VPNService | null; revision: number; draft: VPNDraft }
interface Credential { revision: number; draft: CredentialDraft; resume: boolean }
type StatusEntry = { data: VPNStatusResponse | null; failure: FailureView | null };

const PROTOCOLS: VPNProtocol[] = ['l2tp', 'ikev2', 'wireguard', 'tun'];

export function VPN() {
  const { revision, revisionRead, epoch, refresh, daemon, daemonError } = useControl();
  const read = useDomainRead<VPNResponse>('vpn', getVPN, [revision, epoch]);
  const users = useDomainRead<UsersResponse>('vpn-users', getUsers, [revision, epoch]);
  const inbounds = useDomainRead<InboundsResponse>('vpn-inbounds', getInbounds, [revision, epoch]);
  const certificates = useDomainRead<CertificateInventory>('vpn-certificates', () => getCertificates(), [epoch]);
  const services = read.data?.services ?? null;
  const serviceIds = (services ?? []).map((service) => service.id).join(',');
  const statuses = useDomainRead<Map<string, StatusEntry>>(`vpn-status:${serviceIds}`, async () => {
    const entries = await Promise.all((services ?? []).map(async (service): Promise<[string, StatusEntry]> => {
      try { return [service.id, { data: await getVPNStatus(service.id), failure: null }]; } catch (error) { return [service.id, { data: null, failure: describeFailure(error) }]; }
    }));
    return new Map(entries);
  }, [serviceIds, revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [credential, setCredential] = useState<Credential | null>(null);
  const [credentialError, setCredentialError] = useState<string | null>(null);
  const [inspecting, setInspecting] = useState<string | null>(null);
  const afterApply = useRef<'editor' | 'credential' | null>(null);
  const rebase = useRef(false);
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const usersCurrent = isVersionedReadCurrent(revisionRead, revision, users);
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || services?.some((service) => service.id === editing.existing!.id));
  const userList = users.data?.users ?? [];
  const inboundList = inbounds.data?.inbounds ?? [];

  // A credential set from inside the editor moves the configuration revision.
  // The draft is kept only when the service it edits did not change meanwhile.
  useEffect(() => {
    if (!rebase.current || !editing || !read.data || read.data.revision === editing.revision || read.data.revision !== revision) return;
    rebase.current = false;
    const now = editing.existing ? read.data.services.find((service) => service.id === editing.existing!.id) ?? null : null;
    if (!editing.existing || JSON.stringify(now) === JSON.stringify(editing.existing)) {
      setEditing({ ...editing, existing: now, revision: read.data.revision });
    }
  }, [read.data, revision, editing]);

  const openEditor = (existing: VPNService | null) => {
    if (!current || !read.data) return;
    setEditing({ existing, revision: read.data.revision, draft: newVPNDraft(existing) });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };
  const review = (spec: MutationSpec) => { if (current) { afterApply.current = null; mutation.open(spec); } };

  const reviewState = (service: VPNService, enabled: boolean) => review({
    operation: vpnMutations.state(service.id, enabled), expectedRevision: read.data!.revision,
    title: `${enabled ? 'Enable' : 'Disable'} ${service.id}`, confirmLabel: enabled ? 'Enable' : 'Disable',
    description: enabled ? 'The daemon starts the service.' : 'The service stops and its sessions end.',
  });
  const reviewRemove = (service: VPNService) => review({
    operation: vpnMutations.remove(service.id), expectedRevision: read.data!.revision, destructive: true,
    title: `Delete ${service.id}`, confirmLabel: 'Delete service',
    description: service.users.length ? 'Remove its users first; the daemon refuses to delete a service in use.' : 'The service is removed.',
  });

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !read.data) return;
    try {
      const input = buildVPNInput(editing.draft, editing.existing, {
        users: userList, inbounds: inboundList, certificateIds: (certificates.data?.certificates ?? []).map((cert) => cert.id),
      });
      if (!editing.existing && services?.some((service) => service.id === input.id)) throw new Error('That service ID already exists.');
      afterApply.current = 'editor';
      mutation.open({
        operation: vpnMutations.put(input, !editing.existing), expectedRevision: editing.revision,
        title: editing.existing ? `Update ${input.id}` : `Add ${input.id}`,
        confirmLabel: editing.existing ? 'Apply changes' : 'Add service',
        description: input.users.length ? `Assigns ${input.users.length} ${input.users.length === 1 ? 'user' : 'users'} to this service.` : 'No users are assigned yet.',
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the service fields.');
    }
  };

  const openCredential = (userId: string, protocol: VPNProtocol, resume: boolean) => {
    if (!usersCurrent || !users.data) return;
    setCredential({ revision: users.data.revision, resume, draft: { userId, protocol, secret: '', enabled: true } });
    setCredentialError(null);
  };
  const submitCredential = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!credential || !users.data) return;
    try {
      const user = userList.find((item) => item.id === credential.draft.userId);
      if (!user) throw new Error('Choose a user.');
      const input = userWithCredential(user, credential.draft);
      afterApply.current = 'credential';
      mutation.open({
        operation: userMutations.put(input, false), expectedRevision: credential.revision,
        title: `Set ${PROTOCOL_LABEL[credential.draft.protocol]} credential for ${user.username}`, confirmLabel: 'Save credential',
        description: 'Other saved credentials of this user are kept.',
      });
      setCredentialError(null);
    } catch (error) {
      setCredentialError(error instanceof Error ? error.message : 'Check the credential.');
    }
  };

  const statusOf = (id: string) => statuses.data?.get(id) ?? null;
  const columns: TableColumn<VPNService>[] = [
    { key: 'service', header: 'Service', cell: (service) => <Stack main={<strong>{service.id}</strong>} detail={PROTOCOL_LABEL[service.protocol]} /> },
    { key: 'listen', header: 'Listen', cell: (service) => isIPsec(service.protocol)
      ? <Code variant="plain">{service.listen}</Code>
      : <Muted>Inbound {service.id}</Muted> },
    { key: 'pool', header: 'Pool', width: 150, cell: (service) => service.pool ? <Code variant="plain">{service.pool}</Code> : <Muted>—</Muted> },
    { key: 'users', header: 'Users', width: 80, align: 'end', cell: (service) => service.users.length },
    { key: 'runtime', header: 'Runtime', width: 170, cell: (service) => {
      const entry = statusOf(service.id);
      if (!entry) return statuses.loading ? <Spinner size="sm" /> : <NotObserved />;
      if (!entry.data) return <NotObserved failure={entry.failure} />;
      const status = entry.data.status;
      const count = status.sessions?.length ?? status.application_flows?.length;
      return <Row gap="var(--stratum-space-3)" wrap={false}>
        <StateBadge state={status.state} note={status.failure} />
        {count !== undefined && <Small>{count} {status.sessions ? 'sessions' : 'flows'}</Small>}
      </Row>;
    } },
    { key: 'enabled', header: 'Enabled', width: 90, cell: (service) => <Switch checked={service.enabled} aria-label={`Enable ${service.id}`}
      disabled={!current} onCheckedChange={(enabled) => reviewState(service, enabled)} /> },
    { key: 'actions', header: '', headerLabel: 'Service actions', width: 58, align: 'end', cell: (service) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={`Actions for ${service.id}`} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(service)}>Edit service</MenuItem>
        <MenuItem onSelect={() => setInspecting(service.id)}>Status and sessions</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(service)}>Delete service</MenuItem>
      </Menu>
    ) },
  ];

  const total = services?.length ?? 0;
  const inspected = services?.find((service) => service.id === inspecting) ?? null;
  const credentialUser = credential ? userList.find((user) => user.id === credential.draft.userId) : undefined;
  const credentialSaved = credential ? credentialState(credentialUser, credential.draft.protocol) : null;
  const credentialHint = credential ? credentialProblem(credential.draft.protocol, credential.draft.secret, credentialUser) : null;

  return (
    <Screen header={<PageHeader title="VPN" description="Remote-access services and the users they admit."
      meta={services ? <Badge size="sm">{total} {total === 1 ? 'service' : 'services'}</Badge> : <Badge variant="unknown" size="sm">Not read</Badge>}
      actions={<Row gap="var(--stratum-space-4)">
        <Button variant="default" size="sm" disabled={!usersCurrent || !userList.length} onClick={() => openCredential('', 'l2tp', false)}>Set credential</Button>
        <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>Add service</Button>
      </Row>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}

      <Card variant="outlined" padding="none">
        <CardHeader title="Services" headingLevel={2} padding="sm" actions={<Button variant="ghost" size="sm" icon={<IconRefresh />}
          loading={read.loading || statuses.loading} onClick={() => { void read.reload(); void statuses.reload(); void refresh(); }}>Refresh</Button>} />
        {daemonError && services?.length ? <div style={{ padding: 'var(--stratum-space-4) var(--stratum-space-6) 0' }}>
          <InlineMessage variant="warning">Runtime is not observed: the daemon did not answer.</InlineMessage>
        </div> : null}
        <CardBody padding="none" scrollOrientation="both">
          <Table data={services ?? []} columns={columns} rowKey={(service) => service.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption="VPN services"
            emptyState={<EmptyState headingLevel={3}
              title={services === null ? 'Services not read' : 'No VPN services'}
              description={services === null ? 'The service list is unknown.' : 'L2TP and IKEv2 run on Linux hosts. WireGuard and TUN reuse a native inbound.'}
              actions={services !== null && !services.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>Add service</Button> : undefined} />} />
        </CardBody>
      </Card>

      <Drawer open={editing !== null && mutation.spec === null && credential === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? `Edit ${editing.existing.id}` : 'Add VPN service'}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>Cancel</Button>
          <Button type="submit" form="vpn-editor" variant="primary" disabled={!editorCurrent}>Review change</Button></FormActions>
        </div>}>
        {editing && read.data && <form id="vpn-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            The services changed. Reopen the editor to start from the latest settings.
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existing ? services?.find((service) => service.id === editing.existing!.id) ?? null : null)}>Reload editor</Button>
          </InlineMessage>}
          {users.failure && <InlineMessage variant="warning">Users were not read; bindings cannot be checked.</InlineMessage>}
          <VPNEditor existing={editing.existing} draft={editing.draft} users={userList} inbounds={inboundList}
            certificates={certificates.data?.certificates ?? null}
            takenIds={(services ?? []).map((service) => service.id)}
            onSetCredential={(userId) => openCredential(userId, editing.draft.protocol, true)}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>

      <Drawer open={credential !== null && mutation.spec === null} onOpenChange={(open) => !open && setCredential(null)} side="right" size="md"
        title="Set VPN credential"
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {credentialError && <InlineMessage variant="danger" role="alert">{credentialError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={() => setCredential(null)}>{credential?.resume ? 'Back' : 'Cancel'}</Button>
          <Button type="submit" form="vpn-credential" variant="primary" disabled={!usersCurrent}>Review change</Button></FormActions>
        </div>}>
        {credential && <form id="vpn-credential" onSubmit={submitCredential} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <p style={{ margin: 0, color: 'var(--stratum-text-muted)' }}>VPN logins use a credential stored on the user, one per protocol.</p>
          <Field label="User" required>
            <Select options={userList.map((user) => ({ value: user.id, label: user.username }))} value={credential.draft.userId || null} placeholder="Choose a user…"
              aria-label="User" fullWidth onChange={(value) => setCredential({ ...credential, draft: { ...credential.draft, userId: value ?? '' } })} />
          </Field>
          <Field label="Protocol">
            <SegmentedControl label="Protocol" size="sm" value={credential.draft.protocol}
              onValueChange={(value) => setCredential({ ...credential, draft: { ...credential.draft, protocol: value as VPNProtocol, secret: '' } })}
              items={PROTOCOLS.map((protocol) => ({ value: protocol, children: PROTOCOL_LABEL[protocol] }))} />
          </Field>
          <Field label={<Row gap="var(--stratum-space-4)" wrap={false}><span>{CREDENTIAL_LABEL[credential.draft.protocol]}</span>
            {credentialSaved === 'saved' || credentialSaved === 'disabled' ? <Badge size="xs" variant="success">Saved</Badge> : null}</Row>}
            description={credential.draft.protocol === 'wireguard' ? 'The client device’s public key.' : credential.draft.protocol === 'tun' ? 'ID of the TUN inbound reserved for this user.' : 'Replaces any saved password for this protocol.'}
            error={credential.draft.secret && credentialHint ? credentialHint : undefined}>
            <PasswordInput value={credential.draft.secret} autoComplete="new-password" spellCheck={false} fullWidth
              generate={credential.draft.protocol === 'l2tp' || credential.draft.protocol === 'ikev2'} revealOnGenerate
              onChange={(event) => setCredential({ ...credential, draft: { ...credential.draft, secret: event.currentTarget.value } })} />
          </Field>
          <Field label="Login allowed" orientation="horizontal">
            <Switch checked={credential.draft.enabled} aria-label="Login allowed"
              onCheckedChange={(enabled) => setCredential({ ...credential, draft: { ...credential.draft, enabled } })} />
          </Field>
        </form>}
      </Drawer>

      <Drawer open={inspected !== null} onOpenChange={(open) => !open && setInspecting(null)} side="right" size="lg"
        title={inspected ? `${inspected.id} status` : 'VPN status'}>
        {inspected && <VPNStatusPanel service={inspected} daemonAvailable={!!daemon && !daemonError} users={userList} />}
      </Drawer>

      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') {
          if (afterApply.current === 'credential') { setCredential(null); } else closeEditor();
        }
      }} onApplied={() => {
        if (afterApply.current === 'credential') {
          if (credential?.resume) rebase.current = true;
          setCredential(null);
        } else closeEditor();
        void refresh(); void statuses.reload();
      }} />
    </Screen>
  );
}

function VPNStatusPanel({ service, daemonAvailable, users }: { service: VPNService; daemonAvailable: boolean; users: UsersResponse['users'] }) {
  const status = useDomainRead<VPNStatusResponse>(`vpn-status-${service.id}`, () => getVPNStatus(service.id), [service.id]);
  const capabilities = useDomainRead<VPNCapabilitiesResponse>(`vpn-cap-${service.id}`, () => getVPNCapabilities(service.id), [service.id]);
  const [live, setLive] = useState(false);
  useLive(live, status.reload);
  const name = (id: string) => users.find((user) => user.id === id)?.username ?? id;
  const view = status.data?.status;
  const caps = capabilities.data?.capabilities;
  const sessions = useMemo(() => view?.sessions ?? null, [view]);
  const flows = view?.application_flows ?? null;

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      <StateMatrix layout="stack" label="Service status" dimensions={[
        { key: 'protocol', label: 'Protocol', value: PROTOCOL_LABEL[service.protocol] },
        { key: 'configured', label: 'Configured', value: service.enabled ? 'Enabled' : 'Disabled' },
        { key: 'state', label: 'Runtime', value: view ? <StateBadge state={view.state} /> : status.loading ? <Spinner size="sm" /> : <NotObserved failure={status.failure} /> },
        ...(view?.failure ? [{ key: 'failure', label: 'Failure', value: <Code variant="plain">{view.failure}</Code> }] : []),
        { key: 'observed', label: 'Observed', value: status.data ? <Timestamp value={status.data.observed_at} display="relative" size="sm" /> : null },
      ]} />

      <Card variant="outlined" padding="none">
        <CardHeader title="Host support" headingLevel={3} padding="sm" description={caps?.platform ? `Platform ${caps.platform}` : undefined} />
        <CardBody padding="sm">
          {capabilities.loading && !caps ? <Spinner size="sm" />
            : !caps ? <NotObserved failure={capabilities.failure} />
            : caps.missing !== undefined ? (
              <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
                {caps.available
                  ? <InlineMessage variant="success">This host has what the service needs.</InlineMessage>
                  : <InlineMessage variant="warning">This host cannot run the service yet.</InlineMessage>}
                {(caps.missing ?? []).length > 0 && <div style={{ display: 'grid', gap: 'var(--stratum-space-3)' }}>
                  <strong style={{ fontSize: 'var(--stratum-text-sm)' }}>Missing</strong>
                  <Row gap="var(--stratum-space-3)">{(caps.missing ?? []).map((item) => <Tag key={item} size="sm">{item.replaceAll('_', ' ')}</Tag>)}</Row>
                </div>}
              </div>
            ) : (
              <StateMatrix layout="stack" size="sm" label="Protocol capabilities" dimensions={[
                { key: 'identity', label: 'Identity', value: caps.identity?.replaceAll('_', ' ') },
                { key: 'networks', label: 'Carries', value: (caps.application_networks ?? []).map((n) => n.toUpperCase()).join(', ') },
                ...(caps.ipv4 !== undefined ? [{ key: 'ip', label: 'IP families', value: [caps.ipv4 ? 'IPv4' : '', caps.ipv6 ? 'IPv6' : ''].filter(Boolean).join(', ') }] : []),
                ...(caps.requires_exclusive_native_device ? [{ key: 'device', label: 'Device', value: 'Needs its own TUN device' }] : []),
              ]} />
            )}
        </CardBody>
      </Card>

      <Card variant="outlined" padding="none">
        <CardHeader title={flows ? 'Application flows' : 'Sessions'} headingLevel={3} padding="sm"
          description={<Observed at={status.data?.observed_at} />}
          actions={<Row gap="var(--stratum-space-6)" wrap={false}>
            <LiveSwitch live={live} onChange={setLive} disabled={!daemonAvailable} what="sessions" />
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={status.loading} onClick={() => void status.reload()}>Refresh</Button>
          </Row>} />
        <CardBody padding="none" scrollOrientation="both">
          {flows ? (
            <Table data={flows} rowKey={(flow) => flow.id} density="compact" captionHidden caption="Application flows"
              columns={[
                { key: 'user', header: 'User', cell: (flow) => <strong>{name(flow.user_id)}</strong> },
                { key: 'target', header: 'Target', cell: (flow) => <Code variant="plain">{flow.target ?? '—'}</Code> },
                { key: 'started', header: 'Started', width: 120, cell: (flow) => <Timestamp value={flow.started_at} display="relative" size="sm" /> },
              ]}
              emptyState={<EmptyState headingLevel={4} size="sm" title="No flows" description="Nothing is connected through this service." />} />
          ) : (
            <Table data={sessions ?? []} rowKey={(session) => session.id} density="compact" captionHidden caption="VPN sessions"
              columns={[
                { key: 'user', header: 'User', cell: (session) => <strong>{name(session.user_id)}</strong> },
                { key: 'address', header: 'Address', cell: (session) => <Code variant="plain">{session.address}</Code> },
                { key: 'interface', header: 'Interface', cell: (session) => <Stack main={session.interface} detail={`index ${session.interface_index}`} /> },
                { key: 'started', header: 'Started', width: 120, cell: (session) => <Timestamp value={session.started_at} display="relative" size="sm" /> },
              ]}
              emptyState={<EmptyState headingLevel={4} size="sm" title={sessions === null ? 'Sessions not observed' : 'No sessions'}
                description={sessions === null ? (status.failure?.title ?? 'The daemon has not reported sessions.') : 'Nobody is connected.'} />} />
          )}
        </CardBody>
      </Card>
    </div>
  );
}
