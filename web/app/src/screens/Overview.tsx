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

  const identity = local?.identity;
  const inbounds = local ? local.inbounds ?? [] : null;
  const peerCount = local?.peer_counts ? local.peer_counts.inbound + local.peer_counts.outbound + local.peer_counts.bidirectional : null;
  const userList = users.data?.users ?? null;
  const routeList = routes.data?.route_intents ?? null;
  const sessions = runtime.data && !runtime.failure ? (runtime.data.sessions ?? []).length : null;

  const attention: Attention[] = [];
  if (identity && identity.state !== 'backed') {
    attention.push({ key: 'identity', severity: identity.state === 'uninitialized' ? 'warning' : 'danger', screen: 'identity', action: 'Open identity',
      text: identity.state === 'uninitialized' ? 'This node has no identity yet; peers and routes need one.' : `Identity is ${identity.state.replaceAll('_', ' ')}.` });
  }
  if (daemon && daemon.reconcile.state === 'failed') {
    attention.push({ key: 'reconcile', severity: 'danger', screen: 'runtime', action: 'Open daemon',
      text: <>Revision {daemon.reconcile.attempted_revision} could not be applied{daemon.reconcile.last_error_code ? <> (<code>{daemon.reconcile.last_error_code}</code>)</> : null}.</> });
  }
  for (const inbound of inbounds ?? []) {
    const name = inbound.name || inbound.id || inbound.kind || 'inbound';
    if (!inbound.enabled && inbound.disabled_cause) {
      attention.push({ key: `in-${name}`, severity: 'warning', screen: 'inbounds', action: 'Open inbounds', text: <><strong>{name}</strong> is disabled{/^disabled\b/i.test(inbound.disabled_cause) ? ' ' + inbound.disabled_cause.replace(/^disabled\s*/i, '') : `: ${inbound.disabled_cause}`}.</> });
    }
    const observed = inbound.enabled && daemon && inbound.runtime_tag ? daemon.xray.inbounds.find((item) => item.tag === inbound.runtime_tag) : null;
    if (observed && observed.state !== 'bound') {
      attention.push({ key: `bind-${name}`, severity: 'danger', screen: 'inbounds', action: 'Open inbounds', text: <><strong>{name}</strong> is enabled but its listener is {observed.state}.</> });
    }
  }
  for (const route of routeList ?? []) {
    if (!route.enabled && route.bound_inbounds.length) {
      attention.push({ key: `route-${route.id}`, severity: 'warning', screen: 'routes', action: 'Open routes', text: <>Route <strong>{route.name}</strong> is disabled; {route.bound_inbounds.join(', ')} cannot send traffic.</> });
    }
  }
  const expired = (userList ?? []).filter((user) => user.enabled && isExpired(user));
  if (expired.length) {
    attention.push({ key: 'expired', severity: 'warning', screen: 'users', action: 'Open users',
      text: <>{expired.length} enabled {expired.length === 1 ? 'user has' : 'users have'} expired: {expired.slice(0, 4).map((user) => user.username).join(', ')}{expired.length > 4 ? '…' : ''}.</> });
  }
  const everythingRead = local && userList && routeList && (daemon || daemonError);

  return (
    <Screen header={<PageHeader title="Overview" description="What is configured, whether it runs, and what needs attention." />}>
      <Card variant="outlined">
        <CardBody>
          <StatGroup label="Configured and active" separators>
            <Stat label="Users" value={userList ? userList.filter((user) => user.enabled).length : null}
              hint={userList ? `${userList.length} configured` : 'not read'} />
            <Stat label="Sessions" value={sessions} hint={sessions === null ? 'daemon not observed' : 'connected now'} />
            <Stat label="Inbounds" value={inbounds ? inbounds.filter((inbound) => inbound.enabled).length : null}
              hint={inbounds ? `${inbounds.length} configured` : 'not read'} />
            <Stat label="Routes" value={routeList ? routeList.filter((route) => route.enabled).length : null}
              hint={routeList ? `${routeList.length} configured` : 'not read'} />
            <Stat label="Peers" value={peerCount} hint={peerCount === null ? 'not read' : 'in the local address book'} />
          </StatGroup>
        </CardBody>
      </Card>

      <Card variant="outlined">
        <CardHeader headingLevel={2} title={<Titled icon={attention.length ? <IconAlert /> : <IconCheck />}>Needs attention</Titled>}
          actions={attention.length ? <Badge size="sm" variant="warning">{attention.length}</Badge> : undefined} />
        <CardBody padding="none">
          {attention.length ? (
            <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
              {attention.map((item, index) => (
                <li key={item.key} style={{ display: 'flex', alignItems: 'center', gap: 'var(--stratum-space-6)', padding: 'var(--stratum-space-5) var(--stratum-space-8)',
                  borderBlockStart: index ? '1px solid var(--stratum-border-subtle)' : undefined }}>
                  <Badge size="xs" variant={item.severity}>{item.severity === 'danger' ? 'Problem' : 'Check'}</Badge>
                  <span style={{ flex: 1, minInlineSize: 0 }}>{item.text}</span>
                  <Button size="xs" variant="ghost" onClick={() => goTo(item.screen)}>{item.action}</Button>
                </li>
              ))}
            </ul>
          ) : (
            <p style={{ margin: 0, padding: 'var(--stratum-space-6) var(--stratum-space-8)', color: 'var(--stratum-text-muted)' }}>
              {everythingRead ? 'Nothing needs attention.' : 'Some readings are missing, so this list may be incomplete.'}
            </p>
          )}
        </CardBody>
      </Card>

      <Columns>
        <Card variant="outlined">
          <CardHeader headingLevel={2} title={<Titled icon={<IconIdentity />}>Node</Titled>} />
          <CardBody>
            {localError ? <FailureNotice failure={adviseFailure(localError)} variant="inline" /> : (
              <StateMatrix label="Node" layout="stack" dimensions={[
                { key: 'name', label: 'Name', value: local?.display_name || null },
                { key: 'identity', label: 'Identity', value: identity?.state ?? null, status: identityStatus(identity?.state) },
                { key: 'node', label: 'Node ID', value: identity?.node_id ? <NodeId value={identity.node_id} /> : null },
                { key: 'revision', label: 'Revision', value: local ? String(local.revision) : null },
              ]} />
            )}
          </CardBody>
        </Card>
        <Card variant="outlined">
          <CardHeader headingLevel={2} title={<Titled icon={<IconDaemon />}>Runtime</Titled>} />
          <CardBody>
            {daemonError ? <FailureNotice failure={adviseFailure(daemonError)} variant="inline" /> : (
              <StateMatrix label="Runtime" layout="stack" dimensions={[
                { key: 'daemon', label: 'Daemon', value: daemon?.state ?? null, status: daemon ? (daemon.state === 'running' ? 'ok' : 'inactive') : 'unknown' },
                { key: 'started', label: 'Started', value: daemon ? <Timestamp value={daemon.started_at} display="relative" /> : null },
                { key: 'applied', label: 'Applied', value: daemon ? `revision ${daemon.reconcile.applied_revision}` : null,
                  status: daemon ? (daemon.reconcile.state === 'applied' ? 'ok' : daemon.reconcile.state === 'failed' ? 'failed' : 'degraded') : undefined },
                { key: 'xray', label: 'Xray', value: daemon?.xray.state ?? null, status: runtimeStatus(daemon?.xray.state) },
                { key: 'rendr', label: 'Rendr', value: daemon?.rendr.state ?? null, status: runtimeStatus(daemon?.rendr.state) },
              ]} />
            )}
          </CardBody>
        </Card>
      </Columns>
    </Screen>
  );
}
