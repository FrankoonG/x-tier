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
import { buildDNSPolicy, isDNSDraftDirty, newDNSDraft, strategyLabel, type DNSDraft } from './dns/dnsDraft';

interface Editing {
  revision: number;
  base: DNSPolicy | null;
  draft: DNSDraft;
}

function effectiveFacts(effective: DNSEffective, saved: boolean | null) {
  return [
    ...(saved === null ? [] : [{ label: 'Source', value: saved ? 'Saved policy' : <Muted>Defaults</Muted> }]),
    { label: 'Strategy', value: strategyLabel(effective.domain_strategy) },
    { label: 'Resolver', value: effective.mode === 'system'
      ? 'System resolver'
      : <div style={{ display: 'grid', gap: 2 }}>{effective.nameservers.map((server) => <Code key={server} variant="plain">{server}</Code>)}</div> },
    { label: 'Timeout', value: `${effective.timeout_ms} ms` },
    { label: 'Static hosts', value: effective.hosts },
  ];
}

function DNSSummary({ payload }: { payload: unknown }) {
  const effective = (payload as { result?: { effective?: DNSEffective } } | null)?.result?.effective;
  if (!effective) return <Muted>The daemon did not return the resulting policy.</Muted>;
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
      <span style={{ fontSize: 'var(--stratum-text-sm)', color: 'var(--stratum-text-muted)' }}>In effect after this change</span>
      <Facts items={effectiveFacts({ ...effective, nameservers: effective.nameservers ?? [] }, null)} />
    </div>
  );
}

export function DNS() {
  const { revision, revisionRead, epoch, refresh } = useControl();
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
      const policy = buildDNSPolicy(editing.draft, data.limits);
      mutation.open({
        operation: dnsMutations.put(policy), expectedRevision: editing.revision,
        title: 'Update DNS policy', confirmLabel: 'Apply',
        summarise: (payload) => <DNSSummary payload={payload} />,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the DNS fields.');
    }
  };

  const reset = () => {
    if (!data || !current) return;
    mutation.open({
      operation: dnsMutations.reset(), expectedRevision: data.revision, destructive: true,
      title: 'Reset DNS to defaults', confirmLabel: 'Reset',
      description: 'The saved policy is removed. Rules use the system resolver.',
      summarise: (payload) => <DNSSummary payload={payload} />,
    });
  };

  const unbind = (binding: GeodataBinding) => {
    if (!geodataCurrent || !geodata.data) return;
    mutation.open({
      operation: geodataMutations.unbind(binding.name), expectedRevision: geodata.data.revision, destructive: true,
      title: `Unbind ${binding.name}`, confirmLabel: 'Unbind',
      description: 'The name is removed. The stored file stays until pruned.',
      summarise: () => <Facts items={[
        { label: 'Name', value: <Code variant="plain">{binding.name}</Code> },
        { label: 'Digest', value: <Code variant="plain">{binding.digest}</Code> },
      ]} />,
    });
  };

  return (
    <Screen header={<PageHeader title="DNS" description="How rules resolve domains, and the geodata they read."
      meta={data ? <Badge size="sm" variant={data.dns ? 'accent' : 'neutral'}>{data.dns ? 'Custom policy' : 'Defaults'}</Badge> : <Badge variant="unknown" size="sm">Not read</Badge>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}

      <div style={{ display: 'grid', gap: 'var(--stratum-space-8)', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 30rem), 1fr))', alignItems: 'start' }}>
        {data && editing
          ? <DNSPolicyForm draft={editing.draft} limits={data.limits} dirty={dirty} current={current} stale={stale && dirty}
              hasPolicy={data.dns !== null} error={formError}
              onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }}
              onSubmit={submit} onDiscard={discard} onReset={reset} />
          : <Card variant="outlined" padding="none">
              <CardHeader title="Policy" headingLevel={2} padding="sm" />
              <CardBody padding="sm">{read.loading ? <Skeleton height="12rem" /> : <Muted>The DNS policy is not read.</Muted>}</CardBody>
            </Card>}
        <div style={{ display: 'grid', gap: 'var(--stratum-space-8)', alignContent: 'start', minInlineSize: 0 }}>
          <Card variant="outlined" padding="none">
            <CardHeader title="In effect" headingLevel={2} padding="sm" description={data ? <>Revision {data.revision}</> : undefined} />
            <CardBody padding="sm">
              {data ? <Facts items={effectiveFacts(data.effective, data.dns !== null)} /> : <Muted>Not read.</Muted>}
            </CardBody>
          </Card>
          <ResolveCard />
        </div>
      </div>

      <GeodataCard read={geodata} current={geodataCurrent} onUnbind={unbind} />

      <MutationDialog spec={mutation.spec} onClose={() => mutation.close()} onApplied={() => {
        setEditing(null);
        setFormError(null);
        void refresh();
        void geodata.reload();
      }} />
    </Screen>
  );
}
