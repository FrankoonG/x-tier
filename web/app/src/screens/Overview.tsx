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
  Badge, Button, Card, CardBody, CardHeader, Columns, IconAlert, IconCheck, IconDaemon, IconIdentity, PageHeader, Screen,
  Stat, StatGroup, StateMatrix, Timestamp,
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

function identityStatus(state: IdentityState | undefined) {
  if (!state) return undefined;
  if (state === 'backed') return 'ok' as const;
  if (state === 'uninitialized' || state === 'recoverable') return 'degraded' as const;
  return 'failed' as const;
}

/* State words are prose once translated; the matrix's mono face is for
 * tokens and IDs and spaces Chinese and Korean words apart. */
const Word = ({ children }: { children: string }) => <span style={{ fontFamily: 'var(--stratum-font-sans)' }}>{children}</span>;

const adviseFailure = (code: string) => ({ ...adviseCode(code), code, detail: '', applied: false });

function Titled({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-4)' }}>{icon}{children}</span>;
}

interface Attention {
  key: string;
  severity: 'danger' | 'warning';
  text: ReactNode;
  screen: string;
  action: string;
}

function goTo(screen: string) {
  window.location.hash = `#/${screen}`;
}

export function Overview() {
  const { local, daemon, localError, daemonError, revision, epoch } = useControl();
  const users = useDomainRead<UsersResponse>('overview-users', getUsers, [revision, epoch]);
  const routes = useDomainRead<RoutesResponse>('overview-routes', getRoutes, [revision, epoch]);
  const runtime = useDomainRead<UserRuntimeResponse>('overview-runtime', () => getUserRuntime(''), [revision, epoch]);

  const { t, tx, stateWord } = useT();
  const identity = local?.identity;
  const inbounds = local ? local.inbounds ?? [] : null;
  const peerCount = local?.peer_counts ? local.peer_counts.inbound + local.peer_counts.outbound + local.peer_counts.bidirectional : null;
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
    if (observed && observed.state !== 'bound') {
      attention.push({ key: `bind-${name}`, severity: 'danger', screen: 'inbounds', action: t('overview.open', { screen: t('nav.inbounds') }), text: tx('overview.att.listener', { name: <strong>{name}</strong>, state: observed.state }) });
    }
  }
  for (const route of routeList ?? []) {
    if (!route.enabled && route.bound_inbounds.length) {
      attention.push({ key: `route-${route.id}`, severity: 'warning', screen: 'routes', action: t('overview.open', { screen: t('nav.routes') }), text: tx('overview.att.routeDisabled', { name: <strong>{route.name}</strong>, inbounds: route.bound_inbounds.join(', ') }) });
    }
  }
  const expired = (userList ?? []).filter((user) => user.enabled && isExpired(user));
  if (expired.length) {
    attention.push({ key: 'expired', severity: 'warning', screen: 'users', action: t('overview.open', { screen: t('nav.users') }),
      text: t('overview.att.expired', { users: expired.slice(0, 4).map((user) => user.username).join(', ') + (expired.length > 4 ? '…' : '') }) });
  }
  const everythingRead = local && userList && routeList && (daemon || daemonError);

  return (
    <Screen header={<PageHeader title={t('nav.overview')} description={t('overview.description')} />}>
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
            <Stat label={t('nav.peers')} value={peerCount} hint={peerCount === null ? t('overview.notRead') : t('overview.inAddressBook')} />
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

      <Columns>
        <Card variant="outlined">
          <CardHeader headingLevel={2} title={<Titled icon={<IconIdentity />}>{t('overview.node')}</Titled>} />
          <CardBody>
            {localError ? <FailureNotice failure={adviseFailure(localError)} variant="inline" /> : (
              <StateMatrix label={t('overview.node')} layout="stack" dimensions={[
                { key: 'name', label: t('overview.name'), value: local?.display_name || null },
                { key: 'identity', label: t('overview.identity'), value: identity ? <Word>{stateWord(identity.state)}</Word> : null, status: identityStatus(identity?.state) },
                { key: 'node', label: t('overview.nodeId'), value: identity?.node_id ? <NodeId value={identity.node_id} /> : null },
                { key: 'revision', label: t('overview.revision'), value: local ? String(local.revision) : null },
              ]} />
            )}
          </CardBody>
        </Card>
        <Card variant="outlined">
          <CardHeader headingLevel={2} title={<Titled icon={<IconDaemon />}>{t('overview.runtime')}</Titled>} />
          <CardBody>
            {daemonError ? <FailureNotice failure={adviseFailure(daemonError)} variant="inline" /> : (
              <StateMatrix label={t('overview.runtime')} layout="stack" dimensions={[
                { key: 'daemon', label: t('overview.daemon'), value: daemon ? <Word>{stateWord(daemon.state)}</Word> : null, status: daemon ? (daemon.state === 'running' ? 'ok' : 'inactive') : 'unknown' },
                { key: 'started', label: t('overview.started'), value: daemon ? <Timestamp value={daemon.started_at} display="relative" /> : null },
                { key: 'applied', label: t('overview.applied'), value: daemon ? <Word>{t('overview.revisionN', { n: daemon.reconcile.applied_revision })}</Word> : null,
                  status: daemon ? (daemon.reconcile.state === 'applied' ? 'ok' : daemon.reconcile.state === 'failed' ? 'failed' : 'degraded') : undefined },
                { key: 'xray', label: 'Xray', value: daemon ? <Word>{stateWord(daemon.xray.state)}</Word> : null, status: runtimeStatus(daemon?.xray.state) },
                { key: 'rendr', label: 'Rendr', value: daemon ? <Word>{stateWord(daemon.rendr.state)}</Word> : null, status: runtimeStatus(daemon?.rendr.state) },
              ]} />
            )}
          </CardBody>
        </Card>
      </Columns>
    </Screen>
  );
}
