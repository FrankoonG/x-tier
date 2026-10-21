import type { FormEvent } from 'react';
import {
  Button, Card, CardBody, CardHeader, EditableList, Field, FormActions, InlineMessage, Input, KeyValueEditor, NumberInput,
  Row, SegmentedControl, Select,
} from '@stratum/ui';
import type { DNSLimits } from '../../api/dns';
import {
  DEFAULT_TIMEOUT_MS, emptyServer, hostProblem, serverProblem, type DNSDraft, type ServerDraft, type ServerProtocol,
} from './dnsDraft';

interface Props {
  draft: DNSDraft;
  limits: DNSLimits;
  onChange: (draft: DNSDraft) => void;
  onSubmit: () => void;
  onDiscard: () => void;
  onReset: () => void;
  dirty: boolean;
  /** The draft still matches the revision it was opened at. */
  current: boolean;
  /** A policy is saved, so reset would change something. */
  hasPolicy: boolean;
  stale: boolean;
  error: string | null;
}

const STRATEGY_HELP: Record<DNSDraft['strategy'], string> = {
  as_is: 'Domain rules only; nothing is resolved.',
  ip_if_non_match: 'Resolve when no domain rule matches, then try IP rules.',
  ip_on_demand: 'Resolve as soon as an IP rule is checked.',
};

const PROTOCOLS = [{ value: 'udp', label: 'UDP' }, { value: 'tcp', label: 'TCP' }];

export function DNSPolicyForm({ draft, limits, onChange, onSubmit, onDiscard, onReset, dirty, current, hasPolicy, stale, error }: Props) {
  const set = <K extends keyof DNSDraft>(key: K, value: DNSDraft[K]) => onChange({ ...draft, [key]: value });
  const hostIssues = draft.hosts
    .filter((host) => host.key.trim() || host.value.trim())
    .map((host) => ({ host: host.key.trim() || 'Unnamed host', problem: hostProblem(host, limits.max_host_addresses) }))
    .filter((issue) => issue.problem);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onSubmit();
  };

  return (
    <Card variant="outlined" padding="none">
      <CardHeader title="Policy" headingLevel={2} padding="sm"
        actions={<Button variant="ghost" size="sm" disabled={!hasPolicy || !current} onClick={onReset}>Reset to defaults</Button>} />
      <CardBody padding="sm">
        <form id="dns-policy" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {stale && <InlineMessage variant="warning" size="sm">
            <Row gap="var(--stratum-space-4)" align="center">
              <span>DNS changed elsewhere. Discard to load the latest.</span>
              <Button type="button" size="xs" variant="ghost" onClick={onDiscard}>Discard edits</Button>
            </Row>
          </InlineMessage>}

          <Field label="Domain strategy" description={STRATEGY_HELP[draft.strategy]}>
            <SegmentedControl label="Domain strategy" value={draft.strategy} onValueChange={(value) => set('strategy', value as DNSDraft['strategy'])}
              items={[
                { value: 'as_is', children: 'As is' },
                { value: 'ip_if_non_match', children: 'IP if no match' },
                { value: 'ip_on_demand', children: 'IP on demand' },
              ]} />
          </Field>

          <Field label="Nameservers" hint={draft.mode === 'explicit' ? `max ${limits.max_nameservers}` : undefined} group>
            <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
              <SegmentedControl label="Resolver" value={draft.mode} style={{ justifySelf: 'start' }}
                onValueChange={(value) => onChange({
                  ...draft,
                  mode: value as DNSDraft['mode'],
                  servers: value === 'explicit' && !draft.servers.length ? [emptyServer()] : draft.servers,
                })}
                items={[{ value: 'system', children: 'System resolver' }, { value: 'explicit', children: 'Explicit list' }]} />
              {draft.mode === 'explicit' && (
                <EditableList<ServerDraft> items={draft.servers} onItemsChange={(servers) => set('servers', servers)}
                  createItem={emptyServer} isItemEmpty={(server) => !server.address.trim()}
                  validateItem={(server) => server.address.trim() ? serverProblem(server) : null}
                  maxRows={limits.max_nameservers} minRows={1} itemLabel="Nameserver" addLabel="Add nameserver" size="sm" reorderable
                  renderRow={(server, api) => (
                    <div style={{ display: 'grid', gridTemplateColumns: '5.5rem minmax(0, 1fr) 4.5rem', gap: 'var(--stratum-space-4)', inlineSize: '100%' }}>
                      <Select options={PROTOCOLS} value={server.protocol} size="sm" aria-label={`Nameserver ${api.index + 1} protocol`}
                        onChange={(value) => api.update({ ...server, protocol: (value ?? 'udp') as ServerProtocol })} />
                      <Input value={server.address} size="sm" placeholder="IP address" spellCheck={false} autoComplete="off" fullWidth
                        aria-label={`Nameserver ${api.index + 1} address`} {...api.fieldProps}
                        onChange={(event) => api.update({ ...server, address: event.currentTarget.value })} />
                      <Input value={server.port} size="sm" inputMode="numeric" placeholder="53" fullWidth aria-label={`Nameserver ${api.index + 1} port`}
                        onChange={(event) => api.update({ ...server, port: event.currentTarget.value })} />
                    </div>
                  )} />
              )}
            </div>
          </Field>

          <Field label="Static hosts" optional hint={`max ${limits.max_host_addresses} addresses each`} group
            error={hostIssues.length ? hostIssues.map((issue) => `${issue.host}: ${issue.problem}`).join(' ') : undefined}>
            <KeyValueEditor pairs={draft.hosts} onPairsChange={(pairs) => set('hosts', pairs.map(({ key, value }) => ({ key, value })))}
              separator="=" trimEntries maxRows={limits.max_hosts} size="sm" itemLabel="Host" addLabel="Add host"
              keyLabel="Host" valueLabel="Addresses" keyPlaceholder="nas.lan" valuePlaceholder="192.168.1.10, 2001:db8::10"
              textPlaceholder={'nas.lan = 192.168.1.10\nprinter.lan = 192.168.1.20'} />
          </Field>

          <Field label="Timeout (ms)" optional description={`Empty uses ${DEFAULT_TIMEOUT_MS}.`}>
            <NumberInput value={draft.timeoutMs} min={limits.min_timeout_ms} max={limits.max_timeout_ms} step={100}
              placeholder={String(DEFAULT_TIMEOUT_MS)} style={{ inlineSize: '10rem' }} aria-label="Timeout"
              onValueChange={(value) => set('timeoutMs', value)} />
          </Field>

          {error && <InlineMessage variant="danger" size="sm">{error}</InlineMessage>}
          <FormActions>
            <Button type="button" variant="subtle" disabled={!dirty} onClick={onDiscard}>Discard</Button>
            <Button type="submit" variant="primary" disabled={!dirty || !current || stale}>Review change</Button>
          </FormActions>
        </form>
      </CardBody>
    </Card>
  );
}
