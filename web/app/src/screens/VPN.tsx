import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, DataTable, Drawer, EmptyState, FacetMenu, Field, FormActions, IconMore, IconPlus,
  IconRefresh, InlineMessage, Menu, MenuItem, MenuSeparator, PageHeader, PasswordInput, Row, Screen, SearchInput, SegmentedControl, Select,
  SelectionActions, Spinner, StateMatrix, Switch, Table, Tag, Timestamp,
} from '@stratum/ui';
import type { DataTableColumn } from '@stratum/ui';
import {
  getVPN, getVPNCapabilities, getVPNStatus, vpnMutations, type VPNCapabilitiesResponse, type VPNProtocol, type VPNResponse,
  type VPNService, type VPNStatusResponse,
} from '../api/vpn';
import { getUsers, userMutations, type UsersResponse } from '../api/users';
import { getInbounds } from '../api/control';
import type { InboundsResponse } from '../api/types';
import { getCertificates, type CertificateInventory } from '../api/certificates';
import { describeFailure, type FailureView } from '../api/errors';
import { useT } from '../i18n';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import { reviewBulk } from '../components/bulkReview';
import { useTablePrefs } from '../state/useTablePrefs';
import { CREDENTIAL_KEY, VPNEditor } from './vpn/VPNEditor';
import {
  PROTOCOL_LABEL, buildVPNInput, credentialProblem, credentialState, isIPsec, newVPNDraft, userWithCredential,
  type CredentialDraft, type VPNDraft,
} from './vpn/vpnDraft';
import { LiveSwitch, Muted, NotObserved, Observed, PreviewRows, Small, StateBadge, Stack, field, useLive } from './network/common';

interface Editing { existing: VPNService | null; revision: number; draft: VPNDraft }
interface Credential { revision: number; draft: CredentialDraft; resume: boolean }
type StatusEntry = { data: VPNStatusResponse | null; failure: FailureView | null };

const PROTOCOLS: VPNProtocol[] = ['l2tp', 'ikev2', 'wireguard', 'tun'];

export function VPN() {
  const { t } = useT();
  const { revision, revisionRead, epoch, refresh, daemon, daemonError } = useControl();
  const read = useDomainRead<VPNResponse>('vpn', getVPN, [revision, epoch]);
  const users = useDomainRead<UsersResponse>('vpn-users', getUsers, [revision, epoch]);
  const inbounds = useDomainRead<InboundsResponse>('vpn-inbounds', getInbounds, [revision, epoch]);
  const certificates = useDomainRead<CertificateInventory>('vpn-certificates', () => getCertificates(), [epoch]);
  const services = read.data?.services ?? null;
  const serviceIds = (services ?? []).map((service) => service.id).join(',');
  const statuses = useDomainRead<Map<string, StatusEntry>>(`vpn-status:${serviceIds}@${read.data?.revision ?? ''}`, async () => {
    const entries = await Promise.all((services ?? []).map(async (service): Promise<[string, StatusEntry]> => {
      try { return [service.id, { data: await getVPNStatus(service.id), failure: null }]; } catch (error) { return [service.id, { data: null, failure: describeFailure(error) }]; }
    }));
    return new Map(entries);
  }, [serviceIds, read.data?.revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [credential, setCredential] = useState<Credential | null>(null);
  const [credentialError, setCredentialError] = useState<string | null>(null);
  const [inspecting, setInspecting] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [protocolFacets, setProtocolFacets] = useState<Set<VPNProtocol>>(new Set());
  const [statusFacets, setStatusFacets] = useState<Set<'enabled' | 'disabled'>>(new Set());
  // Rows checked for an action on several at once.
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const prefs = useTablePrefs('vpn');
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
  const yesNo = (value: unknown) => (typeof value === 'boolean' ? t(value ? 'net.yes' : 'net.no') : undefined);
  const text = (value: unknown) => (typeof value === 'string' || typeof value === 'number' ? String(value) : undefined);
  /** The daemon's proposed service, from the dry run. */
  const serviceSummary = (payload: unknown) => {
    const service = field(payload, 'result', 'service');
    const users = field(service, 'users');
    const names = Array.isArray(users) ? users.map((user) => {
      const id = text(field(user, 'user_id')) ?? '';
      const addresses = field(user, 'addresses');
      return `${userList.find((item) => item.id === id)?.username ?? id} ${Array.isArray(addresses) ? addresses.join(', ') : ''}`.trim();
    }) : [];
    const protocol = text(field(service, 'protocol')) as VPNProtocol | undefined;
    return <PreviewRows rows={[
      [t('vpn.col.service'), text(field(service, 'id'))],
      [t('vpn.protocol'), protocol ? PROTOCOL_LABEL[protocol] ?? protocol : undefined],
      [t('vpn.col.listen'), text(field(service, 'listen'))],
      [t('vpn.f.pool'), text(field(service, 'pool'))],
      [t('vpn.f.localId'), text(field(service, 'local_id'))],
      [t('vpn.f.psk'), protocol === 'l2tp' ? t(field(service, 'psk_configured') ? 'net.saved' : 'net.none') : undefined],
      [t('vpn.col.users'), names.length ? names.join(' · ') : t('net.none')],
      [t('net.enabled'), yesNo(field(service, 'enabled'))],
    ]} />;
  };

  const reviewState = (service: VPNService, enabled: boolean) => review({
    operation: vpnMutations.state(service.id, enabled), expectedRevision: read.data!.revision,
    title: t(enabled ? 'net.enableTitle' : 'net.disableTitle', { name: service.id }), confirmLabel: t(enabled ? 'net.enable' : 'net.disable'),
    description: t(enabled ? 'vpn.enableDesc' : 'vpn.disableDesc'),
    summarise: (payload) => <PreviewRows rows={[[t('vpn.col.service'), text(field(payload, 'result', 'id'))], [t('net.enabled'), yesNo(field(payload, 'result', 'service', 'enabled'))]]} />,
  });
  const reviewRemove = (service: VPNService) => review({
    operation: vpnMutations.remove(service.id), expectedRevision: read.data!.revision, destructive: true,
    title: t('net.deleteTitle', { name: service.id }), confirmLabel: t('vpn.delete'),
    description: t(service.users.length ? 'vpn.deleteInUse' : 'vpn.deleteDesc'),
    summarise: (payload) => <PreviewRows rows={[[t('net.removes'), text(field(payload, 'result', 'id'))]]} />,
  });

  type Bulk = 'enable' | 'disable' | 'delete';
  const checkedServices = (services ?? []).filter((service) => checked.has(service.id));
  const bulkTargets = (kind: Bulk) => kind === 'enable' ? checkedServices.filter((service) => !service.enabled)
    : kind === 'disable' ? checkedServices.filter((service) => service.enabled) : checkedServices;
  const bulk = (kind: Bulk) => reviewBulk({
    targets: bulkTargets(kind), label: (service) => service.id, expectedRevision: read.data?.revision, destructive: kind === 'delete',
    operation: (service) => kind === 'delete' ? vpnMutations.remove(service.id) : vpnMutations.state(service.id, kind === 'enable'),
    single: (service) => kind === 'delete' ? reviewRemove(service) : reviewState(service, kind === 'enable'),
    title: (count) => t(`vpn.bulk.${kind}`, { count }),
    confirmLabel: t(kind === 'enable' ? 'net.enable' : kind === 'disable' ? 'net.disable' : 'vpn.delete'),
    help: t(kind === 'enable' ? 'vpn.enableDesc' : kind === 'disable' ? 'vpn.disableDesc'
      : bulkTargets(kind).some((service) => service.users.length) ? 'vpn.deleteInUse' : 'vpn.deleteDesc'),
  }, review, t);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !read.data) return;
    try {
      const input = buildVPNInput(editing.draft, editing.existing, {
        users: userList, inbounds: inboundList, certificateIds: (certificates.data?.certificates ?? []).map((cert) => cert.id),
      });
      if (!editing.existing && services?.some((service) => service.id === input.id)) throw new Error(t('vpn.idExists'));
      afterApply.current = 'editor';
      mutation.open({
        operation: vpnMutations.put(input, !editing.existing), expectedRevision: editing.revision,
        title: t(editing.existing ? 'net.updateTitle' : 'net.addTitle', { name: input.id }),
        confirmLabel: t(editing.existing ? 'net.applyChanges' : 'vpn.addConfirm'),
        description: input.users.length === 1 ? t('vpn.assignsUser') : input.users.length ? t('vpn.assignsUsers', { count: input.users.length }) : t('vpn.assignsNone'),
        summarise: serviceSummary,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t('vpn.checkFields'));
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
      if (!user) throw new Error(t('vpn.chooseUserFirst'));
      const input = userWithCredential(user, credential.draft);
      afterApply.current = 'credential';
      mutation.open({
        operation: userMutations.put(input, false), expectedRevision: credential.revision,
        title: t('vpn.credentialTitle', { protocol: PROTOCOL_LABEL[credential.draft.protocol], user: user.username }),
        confirmLabel: t('vpn.saveCredential'), description: t('vpn.credentialKept'),
        summarise: (payload) => <PreviewRows rows={[
          [t('vpn.user'), text(field(payload, 'result', 'user', 'username'))],
          [t('vpn.protocol'), PROTOCOL_LABEL[credential.draft.protocol]],
          [t(CREDENTIAL_KEY[credential.draft.protocol]), field(payload, 'result', 'user', 'credentials', credential.draft.protocol, 'configured') === true ? t('net.saved') : undefined],
          [t('vpn.loginAllowed'), yesNo(field(payload, 'result', 'user', 'credentials', credential.draft.protocol, 'enabled'))],
        ]} />,
      });
      setCredentialError(null);
    } catch (error) {
      setCredentialError(error instanceof Error ? error.message : t('vpn.checkCredential'));
    }
  };

  const statusOf = (id: string) => statuses.data?.get(id) ?? null;
  const columns: DataTableColumn<VPNService>[] = [
    { key: 'service', header: t('vpn.col.service'), value: (service) => service.id, hideable: false,
      cell: (service) => <Stack main={<strong>{service.id}</strong>} detail={PROTOCOL_LABEL[service.protocol]} /> },
    { key: 'listen', header: t('vpn.col.listen'), value: (service) => isIPsec(service.protocol) ? service.listen ?? null : null, cell: (service) => isIPsec(service.protocol)
      ? <Code variant="plain">{service.listen}</Code>
      : <Muted>{t('vpn.inboundRef', { id: service.id })}</Muted> },
    { key: 'pool', header: t('vpn.col.pool'), width: 150, value: (service) => service.pool ?? null,
      cell: (service) => service.pool ? <Code variant="plain">{service.pool}</Code> : <Muted>—</Muted> },
    { key: 'users', header: t('vpn.col.users'), width: 80, align: 'end', value: (service) => service.users.length, cell: (service) => service.users.length },
    { key: 'runtime', header: t('vpn.col.runtime'), width: 180, value: (service) => statusOf(service.id)?.data?.status.state ?? null, cell: (service) => {
      const entry = statusOf(service.id);
      if (!entry) return statuses.loading ? <Spinner size="sm" /> : <NotObserved />;
      if (!entry.data) return <NotObserved failure={entry.failure} />;
      const status = entry.data.status;
      const count = status.sessions?.length ?? status.application_flows?.length;
      return <Row gap="var(--stratum-space-3)" wrap={false}>
        <StateBadge state={status.failure ? 'failed' : status.state} note={status.failure ? `${status.state} · ${status.failure}` : undefined} />
        {status.failure ? <Small>{status.failure.replaceAll('_', ' ')}</Small>
          : count !== undefined && status.state !== 'disabled' && <Small>{t(status.sessions ? 'vpn.sessionCount' : 'vpn.flowCount', { count })}</Small>}
      </Row>;
    } },
    { key: 'enabled', header: t('net.enabled'), width: 90, hideable: false, cell: (service) => <Switch checked={service.enabled} aria-label={t('net.enableAria', { name: service.id })}
      disabled={!current} onCheckedChange={(enabled) => reviewState(service, enabled)} /> },
    { key: 'actions', header: '', headerLabel: t('vpn.actions'), width: 58, align: 'end', hideable: false, cell: (service) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('net.actionsFor', { name: service.id })} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(service)}>{t('vpn.edit')}</MenuItem>
        <MenuItem onSelect={() => setInspecting(service.id)}>{t('vpn.statusAction')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(service)}>{t('vpn.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const total = services?.length ?? 0;
  const enabledCount = (services ?? []).filter((service) => service.enabled).length;
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (services ?? []).filter((service) => {
      if (protocolFacets.size && !protocolFacets.has(service.protocol)) return false;
      if (statusFacets.size && !statusFacets.has(service.enabled ? 'enabled' : 'disabled')) return false;
      return !search || [service.id, service.listen ?? '', service.pool ?? ''].some((value) => value.toLowerCase().includes(search));
    });
  }, [services, query, protocolFacets, statusFacets]);
  const filtering = protocolFacets.size > 0 || statusFacets.size > 0 || query.trim() !== '';
  const toolbar = (
    <>
      <SearchInput size="sm" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
        placeholder={t('vpn.filterPlaceholder')} aria-label={t('vpn.filter')} />
      <FacetMenu label={t('vpn.protocol')} value={[...protocolFacets]} onChange={(next) => setProtocolFacets(new Set(next))}
        options={PROTOCOLS.map((protocol) => ({
          value: protocol, label: PROTOCOL_LABEL[protocol],
          count: services ? services.filter((service) => service.protocol === protocol).length : null,
        }))} />
      <FacetMenu label={t('console.facet.status')} value={[...statusFacets]} onChange={(next) => setStatusFacets(new Set(next))} options={[
        { value: 'enabled', label: t('net.enabled'), count: services ? enabledCount : null },
        { value: 'disabled', label: t('net.disabled'), count: services ? total - enabledCount : null },
      ]} />
      {filtering && (
        <Button size="sm" variant="ghost" onClick={() => { setProtocolFacets(new Set()); setStatusFacets(new Set()); setQuery(''); }}>{t('console.clearFilters')}</Button>
      )}
    </>
  );
  const inspected = services?.find((service) => service.id === inspecting) ?? null;
  const credentialUser = credential ? userList.find((user) => user.id === credential.draft.userId) : undefined;
  const credentialSaved = credential ? credentialState(credentialUser, credential.draft.protocol) : null;
  const credentialHint = credential ? credentialProblem(credential.draft.protocol, credential.draft.secret, credentialUser) : null;
  const credentialDesc = credential?.draft.protocol === 'wireguard' ? 'vpn.credDesc.wireguard' as const
    : credential?.draft.protocol === 'tun' ? 'vpn.credDesc.tun' as const : 'vpn.credDesc.password' as const;

  return (
    <Screen header={<PageHeader title={t('nav.vpn')} description={t('vpn.description')}
      meta={services ? <Badge size="sm">{total === 1 ? t('vpn.countOne') : t('vpn.count', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('net.notRead')}</Badge>}
      actions={<>
        <SelectionActions count={checked.size} onClear={() => setChecked(new Set())}>
          <Button size="sm" disabled={!current || !bulkTargets('enable').length} onClick={() => bulk('enable')}>{t('net.enable')}</Button>
          <Button size="sm" disabled={!current || !bulkTargets('disable').length} onClick={() => bulk('disable')}>{t('net.disable')}</Button>
          <Button size="sm" variant="danger-subtle" disabled={!current || !bulkTargets('delete').length} onClick={() => bulk('delete')}>{t('vpn.delete')}</Button>
        </SelectionActions>
        <Button variant="default" size="sm" disabled={!usersCurrent || !userList.length} onClick={() => openCredential('', 'l2tp', false)}>{t('vpn.setCredential')}</Button>
        <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>{t('vpn.addService')}</Button>
      </>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('net.tryAgain')}</Button>} />}
      {daemonError && services?.length ? <InlineMessage variant="warning">{t('vpn.runtimeUnanswered')}</InlineMessage> : null}

      <DataTable data={visible} columns={columns} rowKey={(service) => service.id} {...prefs} stackBelow={720} toolbar={toolbar}
        selected={checked} onSelectedChange={setChecked} labelSelectRow={(service) => t('vpn.selectNamed', { name: service.id })}
        resetPageKey={`${query}|${[...protocolFacets].join()}|${[...statusFacets].join()}`}
        loading={read.pristine && read.loading} aria-label={t('vpn.caption')}
        emptyState={<EmptyState headingLevel={3}
          title={services === null ? t('vpn.notReadTitle') : services.length ? t('vpn.empty.noMatch') : t('vpn.emptyTitle')}
          description={services === null ? t('net.listUnknown') : services.length ? t('vpn.empty.tryOther') : t('vpn.emptyBody')}
          actions={services !== null && !services.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>{t('vpn.addService')}</Button> : undefined} />} />

      <Drawer open={editing !== null && mutation.spec === null && credential === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? t('net.editTitle', { name: editing.existing.id }) : t('vpn.addTitle')}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>{t('net.cancel')}</Button>
          <Button type="submit" form="vpn-editor" variant="primary" disabled={!editorCurrent}>{t('net.reviewChange')}</Button></FormActions>
        </div>}>
        {editing && read.data && <form id="vpn-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            {t('vpn.changed')}
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existing ? services?.find((service) => service.id === editing.existing!.id) ?? null : null)}>{t('net.reloadEditor')}</Button>
          </InlineMessage>}
          {users.failure && <InlineMessage variant="warning">{t('vpn.usersNotRead')}</InlineMessage>}
          <VPNEditor existing={editing.existing} draft={editing.draft} users={userList} inbounds={inboundList}
            certificates={certificates.data?.certificates ?? null}
            takenIds={(services ?? []).map((service) => service.id)}
            onSetCredential={(userId) => openCredential(userId, editing.draft.protocol, true)}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>

      <Drawer open={credential !== null && mutation.spec === null} onOpenChange={(open) => !open && setCredential(null)} side="right" size="md"
        title={t('vpn.credentialDrawer')}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {credentialError && <InlineMessage variant="danger" role="alert">{credentialError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={() => setCredential(null)}>{t(credential?.resume ? 'net.back' : 'net.cancel')}</Button>
          <Button type="submit" form="vpn-credential" variant="primary" disabled={!usersCurrent}>{t('net.reviewChange')}</Button></FormActions>
        </div>}>
        {credential && <form id="vpn-credential" onSubmit={submitCredential} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <p style={{ margin: 0, color: 'var(--stratum-text-muted)' }}>{t('vpn.credentialIntro')}</p>
          <Field label={t('vpn.user')} required>
            <Select options={userList.map((user) => ({ value: user.id, label: user.username }))} value={credential.draft.userId || null} placeholder={t('vpn.chooseUser')}
              aria-label={t('vpn.user')} fullWidth onChange={(value) => setCredential({ ...credential, draft: { ...credential.draft, userId: value ?? '' } })} />
          </Field>
          <Field label={t('vpn.protocol')}>
            <SegmentedControl label={t('vpn.protocol')} size="sm" value={credential.draft.protocol}
              onValueChange={(value) => setCredential({ ...credential, draft: { ...credential.draft, protocol: value as VPNProtocol, secret: '' } })}
              items={PROTOCOLS.map((protocol) => ({ value: protocol, children: PROTOCOL_LABEL[protocol] }))} />
          </Field>
          <Field label={<Row gap="var(--stratum-space-4)" wrap={false}><span>{t(CREDENTIAL_KEY[credential.draft.protocol])}</span>
            {credentialSaved === 'saved' || credentialSaved === 'disabled' ? <Badge size="xs" variant="success">{t('net.saved')}</Badge> : null}</Row>}
            description={t(credentialDesc)}
            error={credential.draft.secret && credentialHint ? credentialHint : undefined}>
            <PasswordInput value={credential.draft.secret} autoComplete="new-password" spellCheck={false} fullWidth
              generate={credential.draft.protocol === 'l2tp' || credential.draft.protocol === 'ikev2'} revealOnGenerate
              onChange={(event) => setCredential({ ...credential, draft: { ...credential.draft, secret: event.currentTarget.value } })} />
          </Field>
          <Field label={t('vpn.loginAllowed')} orientation="horizontal">
            <Switch checked={credential.draft.enabled} aria-label={t('vpn.loginAllowed')}
              onCheckedChange={(enabled) => setCredential({ ...credential, draft: { ...credential.draft, enabled } })} />
          </Field>
        </form>}
      </Drawer>

      <Drawer open={inspected !== null} onOpenChange={(open) => !open && setInspecting(null)} side="right" size="lg"
        title={inspected ? t('vpn.statusTitle', { id: inspected.id }) : ''}>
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
          setFormError(null);
        } else closeEditor();
        setChecked(new Set());
        void refresh();
      }} />
    </Screen>
  );
}

function VPNStatusPanel({ service, daemonAvailable, users }: { service: VPNService; daemonAvailable: boolean; users: UsersResponse['users'] }) {
  const { t } = useT();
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
      <StateMatrix layout="stack" label={t('vpn.statusCaption')} unobservedLabel={t('net.notObserved')} dimensions={[
        { key: 'protocol', label: t('vpn.protocol'), value: PROTOCOL_LABEL[service.protocol] },
        { key: 'configured', label: t('vpn.configured'), value: t(service.enabled ? 'net.enabled' : 'net.disabled') },
        { key: 'state', label: t('vpn.runtime'), value: view ? <StateBadge state={view.state} /> : status.loading ? <Spinner size="sm" /> : <NotObserved failure={status.failure} /> },
        ...(view?.failure ? [{ key: 'failure', label: t('vpn.failure'), value: <Code variant="plain">{view.failure}</Code> }] : []),
        { key: 'observed', label: t('net.observed'), value: status.data ? <Timestamp value={status.data.observed_at} display="relative" size="sm" /> : null },
      ]} />

      <Card variant="outlined" padding="none">
        <CardHeader title={t('vpn.hostSupport')} headingLevel={3} padding="sm" description={caps?.platform ? t('vpn.platform', { platform: caps.platform }) : undefined} />
        <CardBody padding="sm">
          {capabilities.loading && !caps ? <Spinner size="sm" />
            : !caps ? <NotObserved failure={capabilities.failure} />
            : caps.missing !== undefined ? (
              <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
                {caps.available
                  ? <InlineMessage variant="success">{t('vpn.hostReady')}</InlineMessage>
                  : <InlineMessage variant="warning">{t('vpn.hostNotReady')}</InlineMessage>}
                {(caps.missing ?? []).length > 0 && <div style={{ display: 'grid', gap: 'var(--stratum-space-3)' }}>
                  <strong style={{ fontSize: 'var(--stratum-text-sm)' }}>{t('vpn.missing')}</strong>
                  <Row gap="var(--stratum-space-3)">{(caps.missing ?? []).map((item) => <Tag key={item} size="sm">{item.replaceAll('_', ' ')}</Tag>)}</Row>
                </div>}
              </div>
            ) : (
              <StateMatrix layout="stack" size="sm" label={t('vpn.capCaption')} dimensions={[
                { key: 'identity', label: t('vpn.identity'), value: caps.identity?.replaceAll('_', ' ') },
                { key: 'networks', label: t('vpn.carries'), value: (caps.application_networks ?? []).map((n) => n.toUpperCase()).join(', ') },
                ...(caps.ipv4 !== undefined ? [{ key: 'ip', label: t('vpn.families'), value: [caps.ipv4 ? 'IPv4' : '', caps.ipv6 ? 'IPv6' : ''].filter(Boolean).join(', ') }] : []),
                ...(caps.requires_exclusive_native_device ? [{ key: 'device', label: t('vpn.device'), value: t('vpn.ownDevice') }] : []),
              ]} />
            )}
        </CardBody>
      </Card>

      <Card variant="outlined" padding="none">
        <CardHeader title={t(flows ? 'vpn.flows' : 'vpn.sessions')} headingLevel={3} padding="sm"
          description={<Observed at={status.data?.observed_at} />}
          actions={<Row gap="var(--stratum-space-4)">
            <LiveSwitch live={live} onChange={setLive} disabled={!daemonAvailable} what={t('vpn.liveWhat')} />
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={status.loading} onClick={() => void status.reload()}>{t('shell.refresh')}</Button>
          </Row>} />
        <CardBody padding="none" scroll scrollOrientation="both">
          {flows ? (
            <Table data={flows} rowKey={(flow) => flow.id} density="compact" captionHidden caption={t('vpn.flows')}
              columns={[
                { key: 'user', header: t('vpn.user'), cell: (flow) => <strong>{name(flow.user_id)}</strong> },
                { key: 'target', header: t('vpn.target'), cell: (flow) => <Code variant="plain">{flow.target ?? '—'}</Code> },
                { key: 'started', header: t('vpn.started'), width: 120, cell: (flow) => <Timestamp value={flow.started_at} display="relative" size="sm" /> },
              ]}
              emptyState={<EmptyState headingLevel={4} size="sm" title={t('vpn.noFlows')} description={t('vpn.noFlowsBody')} />} />
          ) : (
            <Table data={sessions ?? []} rowKey={(session) => session.id} density="compact" captionHidden caption={t('vpn.sessions')}
              columns={[
                { key: 'user', header: t('vpn.user'), cell: (session) => <strong>{name(session.user_id)}</strong> },
                { key: 'address', header: t('vpn.address'), cell: (session) => <Code variant="plain">{session.address}</Code> },
                { key: 'interface', header: t('vpn.interface'), cell: (session) => <Stack main={session.interface} detail={t('net.index', { index: session.interface_index })} /> },
                { key: 'started', header: t('vpn.started'), width: 120, cell: (session) => <Timestamp value={session.started_at} display="relative" size="sm" /> },
              ]}
              emptyState={<EmptyState headingLevel={4} size="sm" title={t(sessions === null ? 'vpn.sessionsNotObserved' : 'vpn.noSessions')}
                description={sessions === null ? (status.failure?.title ?? t('vpn.sessionsUnknown')) : t('vpn.noSessionsBody')} />} />
          )}
        </CardBody>
      </Card>
    </div>
  );
}
