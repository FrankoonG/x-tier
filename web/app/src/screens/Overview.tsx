/* ===========================================================================
 * OVERVIEW
 *
 * The first screen answers three questions in this order: how much is there,
 * is it running, and what needs the operator. Counts come from configuration
 * reads and are exact; runtime readings are marked "not observed" when the
 * daemon did not answer (A-004). Nothing here polls (A-003).
 * ======================================================================== */
import type { ReactNode } from 'react';
import {
  Badge, Button, ByteSize, Card, CardBody, CardHeader, Columns, IconAlert, IconCheck, PageHeader, Screen,
  Stat, StatGroup, StateMatrix, StatusDot, Timestamp, ConsolePanelSection, BarList, EmptyState, Table,
} from '@stratum/ui';
import type { IdentityState } from '../api/types';
import { runtimeStatus } from '../api/runtimeStatus';
import { adviseCode } from '../api/errors';
import { getUserRuntime, getUsers, type UserRuntimeResponse, type UsersResponse } from '../api/users';
import { getRoutes, type RoutesResponse } from '../api/routes';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { FailureNotice } from '../components/FailureNotice';
import { NodeId } from '../components/NodeId';
import { isExpired } from './users/userDraft';
import { useT } from '../i18n';
import { ConsolePanel } from '../shell/panelSlot';
import { Word } from '../components/Word';
import { getRealmTrees, type TreeList } from '../api/realms';
import { RealmMap } from '../components/RealmMap';
import { topRealm } from '../components/realmMapView';
import { counted } from './realms/realmView';
import { useTarget } from '../state/target';

function identityStatus(state: IdentityState | undefined) {
  if (!state) return undefined;
  if (state === 'backed') return 'ok' as const;
  if (state === 'uninitialized' || state === 'recoverable') return 'degraded' as const;
  return 'failed' as const;
}

const adviseFailure = (code: string) => ({ ...adviseCode(code), code, detail: '', applied: false });

function Titled({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-4)' }}>{icon}{children}</span>;
}

interface Attention {
  key: string;
  severity: 'danger' | 'warning';
  text: ReactNode;
  /** Where the button goes: a screen, or a hash naming one object. */
  screen: string;
  action: string;
}

function goTo(target: string) {
  window.location.hash = target.startsWith('#') ? target : `#/${target}`;
}

export function Overview() {
  const { local, daemon, localError, daemonError, revision, epoch } = useControl();
  const users = useDomainRead<UsersResponse>('overview-users', getUsers, [revision, epoch]);
  const routes = useDomainRead<RoutesResponse>('overview-routes', getRoutes, [revision, epoch]);
  const runtime = useDomainRead<UserRuntimeResponse>('overview-runtime', () => getUserRuntime(''), [revision, epoch]);
  // The realm routes always answer for this node, so a managed node's
  // overview shows its realm counts and no miniature of this node's trees.
  const remote = useTarget().target !== null;
  const trees = useDomainRead<TreeList | null>('overview-trees', () => remote ? Promise.resolve(null) : getRealmTrees(), [revision, epoch, remote]);

  const { t, tx, stateWord } = useT();
  const identity = local?.identity;
  const inbounds = local ? local.inbounds ?? [] : null;
  const userList = users.data?.users ?? null;
  const routeList = routes.data?.route_intents ?? null;
  const sessions = runtime.data && !runtime.failure ? (runtime.data.sessions ?? []).length : null;

  const attention: Attention[] = [];
  if (identity && identity.state !== 'backed') {
    attention.push({ key: 'identity', severity: identity.state === 'uninitialized' ? 'warning' : 'danger', screen: 'identity', action: t('overview.open', { screen: t('nav.identity') }),
      text: identity.state === 'uninitialized' ? t('overview.att.noIdentity') : t('overview.att.identityState', { state: identity.state.replaceAll('_', ' ') }) });
  }
  if (daemon && daemon.reconcile.state === 'failed') {
    attention.push({ key: 'reconcile', severity: 'danger', screen: 'runtime', action: t('overview.open', { screen: t('nav.daemon') }),
      text: tx('overview.att.applyFailed', { revision: daemon.reconcile.attempted_revision, code: daemon.reconcile.last_error_code ? <code>({daemon.reconcile.last_error_code})</code> : '' }) });
  }
  for (const inbound of inbounds ?? []) {
    const name = inbound.name || inbound.id || inbound.kind || 'inbound';
    if (!inbound.enabled && inbound.disabled_cause) {
      attention.push({ key: `in-${name}`, severity: 'warning', screen: 'inbounds', action: t('overview.open', { screen: t('nav.inbounds') }), text: tx('overview.att.inboundDisabled', { name: <strong>{name}</strong>, cause: inbound.disabled_cause.replace(/^disabled\s*/i, '') }) });
    }
    const observed = inbound.enabled && daemon && inbound.runtime_tag ? daemon.xray.inbounds.find((item) => item.tag === inbound.runtime_tag) : null;
    // A node inbound waits for a realm by design until this node joins one.
    if (observed && observed.state !== 'bound' && observed.state !== 'waiting_for_realm') {
      attention.push({ key: `bind-${name}`, severity: 'danger', screen: 'inbounds', action: t('overview.open', { screen: t('nav.inbounds') }), text: tx('overview.att.listener', { name: <strong>{name}</strong>, state: observed.state }) });
    }
  }
  for (const route of routeList ?? []) {
    if (!route.enabled && route.bound_inbounds.length) {
      attention.push({ key: `route-${route.id}`, severity: 'warning', screen: 'routes', action: t('overview.open', { screen: t('nav.routes') }), text: tx('overview.att.routeDisabled', { name: <strong>{route.name}</strong>, inbounds: route.bound_inbounds.join(', ') }) });
    }
  }
  // Realms that need the operator, each a deep link to its page (16 §6.1).
  const realms = local?.realms;
  for (const realm of realms?.items ?? []) {
    const link = `#/realm?id=${encodeURIComponent(realm.realm_id)}`;
    if (realm.status === 'kicked') {
      attention.push({ key: `realm-kicked-${realm.realm_id}`, severity: 'danger', screen: link, action: t('overview.openRealm'),
        text: tx('overview.att.realmKicked', { name: <strong>{realm.name}</strong> }) });
    } else if (realm.status === 'behind') {
      attention.push({ key: `realm-behind-${realm.realm_id}`, severity: 'warning', screen: link, action: t('overview.openRealm'),
        text: tx('overview.att.realmBehind', { name: <strong>{realm.name}</strong> }) });
    } else if (realm.status === 'current' && realm.members > 1 && realm.members_online !== null && realm.members_online <= 1) {
      attention.push({ key: `realm-alone-${realm.realm_id}`, severity: 'warning', screen: link, action: t('overview.openRealm'),
        text: tx('overview.att.realmAlone', { name: <strong>{realm.name}</strong> }) });
    }
  }
  const expired = (userList ?? []).filter((user) => user.enabled && isExpired(user));
  if (expired.length) {
    attention.push({ key: 'expired', severity: 'warning', screen: 'users', action: t('overview.open', { screen: t('nav.users') }),
      text: t('overview.att.expired', { users: expired.slice(0, 4).map((user) => user.username).join(', ') + (expired.length > 4 ? '…' : '') }) });
  }
  const everythingRead = local && userList && routeList && (daemon || daemonError);

  const charged = new Map((runtime.data?.usage ?? []).map((item) => [item.user_id, item.charged_bytes]));
  const topUsers = runtime.data && !runtime.failure
    ? (userList ?? []).map((user) => ({ id: user.id, name: user.username || user.id, bytes: charged.get(user.id) ?? 0 }))
      .filter((item) => item.bytes > 0).sort((a, b) => b.bytes - a.bytes).slice(0, 6)
    : null;
  const bound = daemon && !daemonError ? daemon.xray.inbounds.filter((item) => item.state === 'bound').length : null;
  const health = (state: string | undefined) => daemonError ? 'unknown' as const : state === 'running' ? 'ok' as const : state === 'failed' ? 'failed' as const : state ? 'degraded' as const : 'unknown' as const;

  const panel = (
    <ConsolePanel>
      <ConsolePanelSection>
        {/* Tight enough that the node ID's head and tail fit the panel. */}
        <Card variant="outlined" padding="xs">
          <CardBody>
            <div style={{ display: 'grid', gap: 'var(--stratum-space-3)', minInlineSize: 0 }}>
              <strong>{local?.display_name || t('shell.thisNode')}</strong>
              {identity?.node_id && <NodeId value={identity.node_id} size="sm" />}
              {local && (
                <div style={{ display: 'flex', gap: 'var(--stratum-space-3)', flexWrap: 'wrap' }}>
                  <Badge size="xs" variant={identity?.state === 'backed' ? 'success' : 'warning'}>{identity ? stateWord(identity.state) : '—'}</Badge>
                  <Badge size="xs" variant="neutral">{t('console.revision', { revision: local.revision })}</Badge>
                </div>
              )}
            </div>
          </CardBody>
        </Card>
      </ConsolePanelSection>
      <ConsolePanelSection title={t('overview.runtime')}>
        <StateMatrix label={t('overview.runtime')} layout="stack" size="sm" dimensions={[
          { key: 'daemon', label: t('overview.daemon'), value: daemonError ? null : daemon ? <Word>{stateWord(daemon.state)}</Word> : null, status: health(daemon?.state) },
          { key: 'xray', label: 'Xray', value: daemon && !daemonError ? <Word>{stateWord(daemon.xray.state)}</Word> : null, status: health(daemon?.xray.state) },
          { key: 'rendr', label: 'rendr', value: daemon && !daemonError ? <Word>{stateWord(daemon.rendr.state)}</Word> : null, status: health(daemon?.rendr.state) },
          { key: 'started', label: t('overview.started'), value: daemon && !daemonError ? <Timestamp value={daemon.started_at} display="relative" size="sm" /> : null },
          { key: 'applied', label: t('overview.applied'), value: daemon && !daemonError ? <Word>{t('overview.revisionN', { n: daemon.reconcile.applied_revision })}</Word> : null },
          { key: 'listeners', label: t('console.listeners'), value: bound !== null && inbounds ? `${bound} / ${inbounds.filter((item) => item.enabled).length}` : null },
        ]} />
      </ConsolePanelSection>
    </ConsolePanel>
  );

  return (
    <Screen header={<PageHeader title={t('nav.overview')} description={t('overview.description')} />}>
      {panel}
      <Card variant="outlined">
        <CardBody>
          <StatGroup label={t('overview.stats')} separators>
            <Stat label={t('nav.users')} value={userList ? userList.filter((user) => user.enabled).length : null}
              hint={userList ? t('overview.configured', { count: userList.length }) : t('overview.notRead')} />
            <Stat label={t('overview.sessions')} value={sessions} hint={sessions === null ? t('overview.daemonNotObserved') : t('overview.connectedNow')} />
            <Stat label={t('nav.inbounds')} value={inbounds ? inbounds.filter((inbound) => inbound.enabled).length : null}
              hint={inbounds ? t('overview.configured', { count: inbounds.length }) : t('overview.notRead')} />
            <Stat label={t('nav.routes')} value={routeList ? routeList.filter((route) => route.enabled).length : null}
              hint={routeList ? t('overview.configured', { count: routeList.length }) : t('overview.notRead')} />
            <Stat label={t('overview.realmMembers')}
              value={realms?.available && realms.members_online !== null ? realms.members_online : null} unit={realms ? `/ ${realms.members}` : undefined}
              hint={!realms?.available ? t('overview.realmsUnavailable') : t('overview.inRealms', { realms: realms.realms, trees: realms.trees })} />
          </StatGroup>
        </CardBody>
      </Card>

      <Card variant="outlined">
        <CardHeader headingLevel={2} title={<Titled icon={attention.length ? <IconAlert /> : <IconCheck />}>{t('overview.attention')}</Titled>}
          actions={attention.length ? <Badge size="sm" variant="warning">{attention.length}</Badge> : undefined} />
        <CardBody padding="none">
          {attention.length ? (
            <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
              {attention.map((item, index) => (
                <li key={item.key} style={{ display: 'flex', alignItems: 'center', gap: 'var(--stratum-space-6)', padding: 'var(--stratum-space-5) var(--stratum-space-8)',
                  borderBlockStart: index ? '1px solid var(--stratum-border-subtle)' : undefined }}>
                  <Badge size="xs" variant={item.severity}>{item.severity === 'danger' ? t('overview.problem') : t('overview.check')}</Badge>
                  <span style={{ flex: 1, minInlineSize: 0 }}>{item.text}</span>
                  <Button size="xs" variant="ghost" onClick={() => goTo(item.screen)}>{item.action}</Button>
                </li>
              ))}
            </ul>
          ) : (
            <p style={{ margin: 0, padding: 'var(--stratum-space-6) var(--stratum-space-8)', color: 'var(--stratum-text-muted)' }}>
              {everythingRead ? t('overview.attention.none') : t('overview.attention.incomplete')}
            </p>
          )}
        </CardBody>
      </Card>

      {realms?.available && (
        <Card variant="outlined" padding="sm" href="#/realms">
          <CardHeader headingLevel={2} divider={false} title={t('overview.realms')}
            description={realms.realms === 0 ? t('overview.realmsNone') : t('overview.realmsSummary', { trees: counted(t, 'trees', realms.trees), realms: counted(t, 'realms', realms.realms),
              state: realms.members_behind > 0 ? t('realm.epoch.behind', { count: realms.members_behind }) : t('realm.tile.consistent') })} />
          {(trees.data?.trees.length ?? 0) > 0 && (
            // The trees share the card's width: a lone tree was a small map
            // at one end of a full-width card.
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 18rem), 1fr))', gap: 'var(--stratum-space-6)',
              padding: '0 var(--stratum-space-6) var(--stratum-space-6)' }}>
              {trees.data!.trees.slice(0, 3).map((view) => (
                <div key={view.tree} style={{ blockSize: 150 }}>
                  <RealmMap view={view} interactive={false} label={t('map.label', { name: topRealm(view)?.name ?? '' })} />
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      <Columns>
        <Card variant="outlined">
          <CardHeader headingLevel={2} title={t('overview.topTraffic')} description={t('overview.topTrafficHelp')} />
          <CardBody>
            {topUsers === null || topUsers.length === 0
              ? <EmptyState headingLevel={3} size="sm" title={topUsers === null ? t('overview.daemonNotObserved') : t('overview.noTraffic')} />
              : <BarList label={t('overview.topTraffic')} items={topUsers.map((item) => ({ key: item.id, label: item.name, value: item.bytes }))}
                  format={(bytes) => <ByteSize bytes={bytes} base="decimal" size="sm" />} />}
          </CardBody>
        </Card>
        <Card variant="outlined" padding="none">
          <CardHeader headingLevel={2} padding="sm" title={t('nav.routes')} description={t('overview.routesHelp')} />
          <CardBody padding="none">
            <Table data={routeList ?? []} rowKey={(route) => route.id} density="compact" captionHidden caption={t('nav.routes')}
              columns={[
                { key: 'name', header: t('console.col.name'), cell: (route) => <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                  <StatusDot status={route.enabled ? 'ok' : 'inactive'} label={t(route.enabled ? 'console.users.enabled' : 'console.users.disabled')} size="sm" />{route.name || route.id}</span> },
                { key: 'strategy', header: t('console.col.strategy'), cell: (route) => route.strategy },
                { key: 'used', header: t('console.col.usedBy'), cell: (route) => route.bound_inbounds.length ? route.bound_inbounds.join(', ') : t('overview.routeUnused') },
              ]}
              emptyState={<EmptyState headingLevel={3} size="sm" title={routeList === null ? t('overview.notRead') : t('console.empty.routes')} />} />
          </CardBody>
        </Card>
      </Columns>
    </Screen>
  );
}
