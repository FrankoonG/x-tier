/* Settings › Overview: every configuration area at a glance, each as a card
 * with a compact table of what is configured and the two ways in (create,
 * manage), in the manner of a console's settings overview. */
import type { ReactNode } from 'react';
import { Badge, Button, Card, PageHeader, Screen, CardBody, CardFooter, CardHeader, Code, EmptyState, IconArrowRight, IconPlus, StatusDot, Table, Timestamp } from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import { getVPN, type VPNService } from '../api/vpn';
import { getRules, type RoutingRule } from '../api/rules';
import { getRoutes, type RouteIntentView } from '../api/routes';
import { getDNS } from '../api/dns';
import { getCertificates, type CertificateInfo } from '../api/certificates';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useNavigate } from '../shell/view';
import { useT } from '../i18n';

function Section<T>({ title, rows, columns, rowKey, empty, actions, facts = false }: {
  title: string; rows: readonly T[] | null; columns: TableColumn<T>[]; rowKey: (row: T) => string;
  empty: string; actions: { label: string; icon: ReactNode; onClick: () => void }[]; facts?: boolean;
}) {
  const { t } = useT();
  return (
    <Card variant="outlined" padding="none">
      <CardHeader headingLevel={2} padding="sm" title={title}
        description={rows && !facts ? t('console.itemCount', { count: rows.length }) : undefined}
        actions={<div style={{ display: 'flex', gap: 'var(--stratum-space-2)' }}>
          {actions.map((action) => <Button key={action.label} size="sm" variant="ghost" icon={action.icon} onClick={action.onClick}>{action.label}</Button>)}
        </div>} />
      <CardBody padding="none">
        {rows === null || rows.length === 0
          ? <EmptyState headingLevel={3} size="sm" title={rows === null ? t('console.notRead') : empty} />
          : <Table data={rows.slice(0, 6)} columns={columns} rowKey={rowKey} density="compact" captionHidden caption={title} />}
      </CardBody>
      {rows && rows.length > 6 && <CardFooter padding="sm"><span style={{ fontSize: 'var(--stratum-text-sm)', color: 'var(--stratum-text-muted)' }}>{t('console.andMore', { count: rows.length - 6 })}</span></CardFooter>}
    </Card>
  );
}



export function SettingsOverview() {
  const { t, stateWord } = useT();
  const dot = (on: boolean) => <StatusDot status={on ? 'ok' : 'inactive'} label={t(on ? 'console.users.enabled' : 'console.users.disabled')} size="sm" />;
  const { revision, epoch, local } = useControl();
  const navigate = useNavigate();
  const deps = [revision, epoch];
  const vpn = useDomainRead('ov-vpn', getVPN, deps);
  const rules = useDomainRead('ov-rules', getRules, deps);
  const routes = useDomainRead('ov-routes', getRoutes, deps);
  const dns = useDomainRead('ov-dns', getDNS, deps);
  const certificates = useDomainRead('ov-certs', () => getCertificates(), deps);
  const manage = (screen: string) => ({ label: t('console.manage'), icon: <IconArrowRight />, onClick: () => navigate(screen) });
  const create = (screen: string) => ({ label: t('console.createNew'), icon: <IconPlus />, onClick: () => navigate(screen) });

  const vpnColumns: TableColumn<VPNService>[] = [
    { key: 'name', header: t('console.col.name'), cell: (row) => <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>{dot(row.enabled)}{row.id}</span> },
    { key: 'protocol', header: t('console.col.protocol'), cell: (row) => row.protocol },
    { key: 'listen', header: t('console.col.listen'), cell: (row) => row.listen ? <Code variant="plain">{row.listen}</Code> : '—' },
    { key: 'users', header: t('nav.users'), align: 'end', cell: (row) => row.users.length },
  ];
  const ruleColumns: TableColumn<RoutingRule>[] = [
    { key: 'name', header: t('console.col.name'), cell: (row) => <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>{dot(row.enabled)}{row.name || row.id}</span> },
    { key: 'type', header: t('console.col.match'), cell: (row) => row.type },
    { key: 'action', header: t('console.col.action'), cell: (row) => row.action },
    { key: 'priority', header: t('console.col.priority'), align: 'end', cell: (row) => row.priority },
  ];
  const routeColumns: TableColumn<RouteIntentView>[] = [
    { key: 'name', header: t('console.col.name'), cell: (row) => <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>{dot(row.enabled)}{row.name || row.id}</span> },
    { key: 'strategy', header: t('console.col.strategy'), cell: (row) => row.strategy },
    { key: 'networks', header: t('console.col.networks'), cell: (row) => row.networks.join(', ').toUpperCase() },
    { key: 'used', header: t('console.col.usedBy'), cell: (row) => row.bound_inbounds.length ? row.bound_inbounds.join(', ') : '—' },
  ];
  const certColumns: TableColumn<CertificateInfo>[] = [
    { key: 'name', header: t('console.col.name'), cell: (row) => row.name || row.id },
    { key: 'domains', header: t('console.col.domains'), cell: (row) => row.domains.slice(0, 3).join(', ') },
    { key: 'expires', header: t('console.col.expires'), cell: (row) => <Timestamp value={row.not_after} precision="minute" size="sm" /> },
    { key: 'use', header: t('console.col.usedBy'), cell: (row) => row.in_use_by.length ? row.in_use_by.join(', ') : '—' },
  ];
  const dnsRows = dns.data ? [
    { key: 'source', label: t('console.dns.source'), value: <Badge size="xs" variant={dns.data.dns ? 'accent' : 'neutral'}>{t(dns.data.dns ? 'dns.custom' : 'dns.defaults')}</Badge> },
    { key: 'servers', label: t('console.dns.servers'), value: dns.data.effective.nameservers?.length ? dns.data.effective.nameservers.join(', ') : t('console.systemResolver') },
  ] : null;
  const identityRows = local ? [
    { key: 'name', label: t('console.col.name'), value: local.display_name || t('shell.thisNode') },
    { key: 'state', label: t('overview.identity'), value: stateWord(local.identity.state) },
    { key: 'node', label: t('overview.nodeId'), value: <Code variant="plain">{local.identity.node_id ?? '—'}</Code> },
  ] : null;
  const factColumns: TableColumn<{ key: string; label: string; value: ReactNode }>[] = [
    { key: 'label', header: t('console.col.item'), width: 160, cell: (row) => <span style={{ color: 'var(--stratum-text-muted)' }}>{row.label}</span> },
    { key: 'value', header: t('console.col.value'), cell: (row) => row.value },
  ];

  return (
    <Screen header={<PageHeader title={t('console.settingsOverview')} description={t('console.settingsOverviewHelp')} />}>
      <Section title={t('nav.vpn')} rows={vpn.data?.services ?? null} columns={vpnColumns} rowKey={(row) => row.id}
        empty={t('console.empty.vpn')} actions={[create('vpn'), manage('vpn')]} />
      <Section title={t('nav.rules')} rows={rules.data?.rules ?? null} columns={ruleColumns} rowKey={(row) => row.id}
        empty={t('console.empty.rules')} actions={[create('rules'), manage('rules')]} />
      <Section title={t('nav.routes')} rows={routes.data?.route_intents ?? null} columns={routeColumns} rowKey={(row) => row.id}
        empty={t('console.empty.routes')} actions={[create('routes'), manage('routes')]} />
      <Section title={t('nav.dns')} rows={dnsRows} columns={factColumns} rowKey={(row) => row.key}
        empty="" facts actions={[manage('dns')]} />
      <Section title={t('nav.identity')} rows={identityRows} columns={factColumns} rowKey={(row) => row.key}
        empty="" facts actions={[manage('identity')]} />
      <Section title={t('nav.certificates')} rows={certificates.data?.certificates ?? null} columns={certColumns} rowKey={(row) => row.id}
        empty={t('console.empty.certificates')} actions={[create('certificates'), manage('certificates')]} />
    </Screen>
  );
}
