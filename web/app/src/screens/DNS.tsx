import { useEffect, useState } from 'react';
import { Badge, Button, Card, CardBody, CardHeader, Code, PageHeader, Screen, Skeleton } from '@stratum/ui';
import { dnsMutations, getDNS, type DNSEffective, type DNSPolicy, type DNSResponse } from '../api/dns';
import { geodataMutations, getGeodata, type GeodataBinding, type GeodataResponse } from '../api/geodata';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { Facts, Muted } from './rules/Facts';
import { DNSPolicyForm } from './dns/DNSPolicyForm';
import { ResolveCard } from './dns/ResolveCard';
import { GeodataCard } from './dns/GeodataCard';
import { buildDNSPolicy, isDNSDraftDirty, newDNSDraft, type DNSDraft } from './dns/dnsDraft';
import { STRATEGY_KEYS } from './dns/DNSPolicyForm';
import { useShows } from '../shell/view';
import { useT } from '../i18n';

interface Editing {
  revision: number;
  base: DNSPolicy | null;
  draft: DNSDraft;
}

type T = ReturnType<typeof useT>['t'];

function effectiveFacts(t: T, effective: DNSEffective, saved: boolean | null) {
  const strategy = STRATEGY_KEYS[(effective.domain_strategy || 'as_is') as DNSDraft['strategy']];
  return [
    ...(saved === null ? [] : [{ label: t('dns.f.source'), value: saved ? t('dns.f.saved') : <Muted>{t('dns.defaults')}</Muted> }]),
    { label: t('dns.f.strategy'), value: strategy ? t(strategy.label) : effective.domain_strategy },
    { label: t('dns.f.resolver'), value: effective.mode === 'system'
      ? t('dns.systemResolver')
      : <div style={{ display: 'grid', gap: 2 }}>{effective.nameservers.map((server) => <Code key={server} variant="plain">{server}</Code>)}</div> },
    { label: t('dns.f.timeout'), value: t('dns.f.timeoutValue', { ms: effective.timeout_ms }) },
    { label: t('dns.f.hosts'), value: effective.hosts },
  ];
}

function DNSSummary({ payload }: { payload: unknown }) {
  const { t } = useT();
  const effective = (payload as { result?: { effective?: DNSEffective } } | null)?.result?.effective;
  if (!effective) return <Muted>{t('dns.noEffective')}</Muted>;
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
      <span style={{ fontSize: 'var(--stratum-text-sm)', color: 'var(--stratum-text-muted)' }}>{t('dns.afterChange')}</span>
      <Facts items={effectiveFacts(t, { ...effective, nameservers: effective.nameservers ?? [] }, null)} />
    </div>
  );
}

export function DNS() {
  const { revision, revisionRead, epoch, refresh } = useControl();
  const { t } = useT();
  const shows = useShows();
  const read = useDomainRead<DNSResponse>('dns', getDNS, [revision, epoch]);
  const geodata = useDomainRead<GeodataResponse>('geodata', getGeodata, [revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const data = read.data;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const geodataCurrent = isVersionedReadCurrent(revisionRead, revision, geodata);
  const dirty = editing ? isDNSDraftDirty(editing.draft, editing.base) : false;
  const stale = !!editing && !!data && editing.revision !== data.revision;

  // Follow the daemon while there is nothing to lose; keep edits otherwise.
  useEffect(() => {
    if (!data) return;
    setEditing((previous) => previous && previous.revision !== data.revision && isDNSDraftDirty(previous.draft, previous.base)
      ? previous
      : previous && previous.revision === data.revision ? previous : { revision: data.revision, base: data.dns, draft: newDNSDraft(data.dns) });
  }, [data]);

  const discard = () => {
    if (!data) return;
    setEditing({ revision: data.revision, base: data.dns, draft: newDNSDraft(data.dns) });
    setFormError(null);
  };

  const submit = () => {
    if (!editing || !data || !current || stale) return;
    try {
      const policy = buildDNSPolicy(editing.draft, data.limits, t);
      mutation.open({
        operation: dnsMutations.put(policy), expectedRevision: editing.revision,
        title: t('dns.update'), confirmLabel: t('dns.apply'),
        summarise: (payload) => <DNSSummary payload={payload} />,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t('dns.checkFields'));
    }
  };

  const reset = () => {
    if (!data || !current) return;
    mutation.open({
      operation: dnsMutations.reset(), expectedRevision: data.revision, destructive: true,
      title: t('dns.resetTitle'), confirmLabel: t('dns.reset'),
      description: t('dns.resetHelp'),
      summarise: (payload) => <DNSSummary payload={payload} />,
    });
  };

  const unbind = (binding: GeodataBinding) => {
    if (!geodataCurrent || !geodata.data) return;
    mutation.open({
      operation: geodataMutations.unbind(binding.name), expectedRevision: geodata.data.revision, destructive: true,
      title: t('geodata.unbindNamed', { name: binding.name }), confirmLabel: t('geodata.unbind'),
      description: t('geodata.unbindHelp'),
      summarise: () => <Facts items={[
        { label: t('dns.f.name'), value: <Code variant="plain">{binding.name}</Code> },
        { label: t('dns.f.digest'), value: <Code variant="plain">{binding.digest}</Code> },
      ]} />,
    });
  };

  return (
    <Screen header={<PageHeader title={t('nav.dns')} description={t('dns.description')}
      meta={data ? <Badge size="sm" variant={data.dns ? 'accent' : 'neutral'}>{t(data.dns ? 'dns.custom' : 'dns.defaults')}</Badge> : <Badge variant="unknown" size="sm">{t('dns.notRead')}</Badge>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('dns.tryAgain')}</Button>} />}

      {shows('policy', 'resolve') && <div style={{ display: 'grid', gap: 'var(--stratum-space-8)', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 30rem), 1fr))', alignItems: 'start' }}>
        {!shows('policy') ? null : data && editing
          ? <DNSPolicyForm draft={editing.draft} limits={data.limits} dirty={dirty} current={current} stale={stale && dirty}
              hasPolicy={data.dns !== null} error={formError}
              onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }}
              onSubmit={submit} onDiscard={discard} onReset={reset} />
          : <Card variant="outlined" padding="none">
              <CardHeader title={t('dns.policy')} headingLevel={2} padding="sm" />
              <CardBody padding="sm">{read.loading ? <Skeleton height="12rem" /> : <Muted>{t('dns.policyNotRead')}</Muted>}</CardBody>
            </Card>}
        <div style={{ display: 'grid', gap: 'var(--stratum-space-8)', alignContent: 'start', minInlineSize: 0 }}>
          <Card variant="outlined" padding="none">
            <CardHeader title={t('dns.inEffect')} headingLevel={2} padding="sm" description={data ? t('dns.revision', { revision: data.revision }) : undefined} />
            <CardBody padding="sm">
              {data ? <Facts items={effectiveFacts(t, data.effective, data.dns !== null)} /> : <Muted>{t('dns.notReadShort')}</Muted>}
            </CardBody>
          </Card>
          {shows('resolve') && <ResolveCard />}
        </div>
      </div>}

      {shows('geodata') && <GeodataCard read={geodata} current={geodataCurrent} onUnbind={unbind} />}

      <MutationDialog spec={mutation.spec} onClose={() => mutation.close()} onApplied={() => {
        setEditing(null);
        setFormError(null);
        void refresh();
        void geodata.reload();
      }} />
    </Screen>
  );
}
