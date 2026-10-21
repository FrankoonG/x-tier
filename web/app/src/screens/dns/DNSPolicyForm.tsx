import type { FormEvent } from 'react';
import {
  Button, Card, CardBody, CardHeader, EditableList, Field, FormActions, InlineMessage, Input, KeyValueEditor, NumberInput,
  Row, SegmentedControl, Select,
} from '@stratum/ui';
import type { DNSLimits } from '../../api/dns';
import { useT, type MessageKey } from '../../i18n';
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

export const STRATEGY_KEYS: Record<DNSDraft['strategy'], { label: MessageKey; help: MessageKey }> = {
  as_is: { label: 'dns.strategy.as_is', help: 'dns.help.as_is' },
  ip_if_non_match: { label: 'dns.strategy.ip_if_non_match', help: 'dns.help.ip_if_non_match' },
  ip_on_demand: { label: 'dns.strategy.ip_on_demand', help: 'dns.help.ip_on_demand' },
};

const PROTOCOLS = [{ value: 'udp', label: 'UDP' }, { value: 'tcp', label: 'TCP' }];

export function DNSPolicyForm({ draft, limits, onChange, onSubmit, onDiscard, onReset, dirty, current, hasPolicy, stale, error }: Props) {
  const { t } = useT();
  const set = <K extends keyof DNSDraft>(key: K, value: DNSDraft[K]) => onChange({ ...draft, [key]: value });
  const hostIssues = draft.hosts
    .filter((host) => host.key.trim() || host.value.trim())
    .map((host) => ({ host: host.key.trim() || t('dns.unnamedHost'), problem: hostProblem(host, limits.max_host_addresses, t) }))
    .filter((issue) => issue.problem);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onSubmit();
  };

  return (
    <Card variant="outlined" padding="none">
      <CardHeader title={t('dns.policy')} headingLevel={2} padding="sm"
        actions={<Button variant="ghost" size="sm" disabled={!hasPolicy || !current} onClick={onReset}>{t('dns.resetToDefaults')}</Button>} />
      <CardBody padding="sm">
        <form id="dns-policy" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {stale && <InlineMessage variant="warning" size="sm">
            <Row gap="var(--stratum-space-4)" align="center">
              <span>{t('dns.stale')}</span>
              <Button type="button" size="xs" variant="ghost" onClick={onDiscard}>{t('dns.discardEdits')}</Button>
            </Row>
          </InlineMessage>}

          <Field label={t('dns.strategy')} description={t(STRATEGY_KEYS[draft.strategy].help)}>
            <SegmentedControl label={t('dns.strategy')} value={draft.strategy} onValueChange={(value) => set('strategy', value as DNSDraft['strategy'])}
              items={(Object.keys(STRATEGY_KEYS) as DNSDraft['strategy'][]).map((value) => ({ value, children: t(STRATEGY_KEYS[value].label) }))} />
          </Field>

          <Field label={t('dns.nameservers')} hint={draft.mode === 'explicit' ? t('dns.max', { count: limits.max_nameservers }) : undefined} group>
            <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
              <SegmentedControl label={t('dns.resolverLabel')} value={draft.mode} style={{ justifySelf: 'start' }}
                onValueChange={(value) => onChange({
                  ...draft,
                  mode: value as DNSDraft['mode'],
                  servers: value === 'explicit' && !draft.servers.length ? [emptyServer()] : draft.servers,
                })}
                items={[{ value: 'system', children: t('dns.systemResolver') }, { value: 'explicit', children: t('dns.explicit') }]} />
              {draft.mode === 'explicit' && (
                <EditableList<ServerDraft> items={draft.servers} onItemsChange={(servers) => set('servers', servers)}
                  createItem={emptyServer} isItemEmpty={(server) => !server.address.trim()}
                  validateItem={(server) => server.address.trim() ? serverProblem(server, t) : null}
                  maxRows={limits.max_nameservers} minRows={1} itemLabel={t('dns.nameserver')} addLabel={t('dns.addNameserver')} size="sm" reorderable
                  renderRow={(server, api) => (
                    <div style={{ display: 'grid', gridTemplateColumns: '5.5rem minmax(0, 1fr) 4.5rem', gap: 'var(--stratum-space-4)', inlineSize: '100%' }}>
                      <Select options={PROTOCOLS} value={server.protocol} size="sm" aria-label={t('dns.serverProtocol', { n: api.index + 1 })}
                        onChange={(value) => api.update({ ...server, protocol: (value ?? 'udp') as ServerProtocol })} />
                      <Input value={server.address} size="sm" placeholder={t('dns.ipAddress')} spellCheck={false} autoComplete="off" fullWidth
                        aria-label={t('dns.serverAddress', { n: api.index + 1 })} {...api.fieldProps}
                        onChange={(event) => api.update({ ...server, address: event.currentTarget.value })} />
                      <Input value={server.port} size="sm" inputMode="numeric" placeholder="53" fullWidth aria-label={t('dns.serverPort', { n: api.index + 1 })}
                        onChange={(event) => api.update({ ...server, port: event.currentTarget.value })} />
                    </div>
                  )} />
              )}
            </div>
          </Field>

          <Field label={t('dns.hosts')} optional optionalLabel={t('dns.optional')} hint={t('dns.hostsMax', { count: limits.max_host_addresses })} group
            error={hostIssues.length ? hostIssues.map((issue) => t('dns.err.host', { host: issue.host, problem: issue.problem! })).join(' ') : undefined}>
            <KeyValueEditor pairs={draft.hosts} onPairsChange={(pairs) => set('hosts', pairs.map(({ key, value }) => ({ key, value })))}
              separator="=" trimEntries maxRows={limits.max_hosts} size="sm" itemLabel={t('dns.host')} addLabel={t('dns.addHost')}
              keyLabel={t('dns.host')} valueLabel={t('dns.addresses')} keyPlaceholder="nas.lan" valuePlaceholder="192.168.1.10, 2001:db8::10"
              modeLabel={t('dns.editingMode')} formModeLabel={t('dns.rows')} textModeLabel={t('dns.text')}
              textPlaceholder={'nas.lan = 192.168.1.10\nprinter.lan = 192.168.1.20'} />
          </Field>

          <Field label={t('dns.timeoutMs')} optional optionalLabel={t('dns.optional')} description={t('dns.timeoutHelp', { ms: DEFAULT_TIMEOUT_MS })}>
            <NumberInput value={draft.timeoutMs} min={limits.min_timeout_ms} max={limits.max_timeout_ms} step={100}
              placeholder={String(DEFAULT_TIMEOUT_MS)} style={{ inlineSize: '10rem' }} aria-label={t('dns.timeoutLabel')}
              onValueChange={(value) => set('timeoutMs', value)} />
          </Field>

          {error && <InlineMessage variant="danger" size="sm">{error}</InlineMessage>}
          <FormActions>
            <Button type="button" variant="subtle" disabled={!dirty} onClick={onDiscard}>{t('dns.discard')}</Button>
            <Button type="submit" variant="primary" disabled={!dirty || !current || stale}>{t('dns.review')}</Button>
          </FormActions>
        </form>
      </CardBody>
    </Card>
  );
}
