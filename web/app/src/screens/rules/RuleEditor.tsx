import { useRef, useState } from 'react';
import {
  Button, Field, Fieldset, FormGrid, InlineMessage, Input, MultiSelect, NumberInput, Row, SegmentedControl, Select, Switch, TagInput,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { RoutingRule, RulesResponse } from '../../api/rules';
import {
  geodataPrefixes, intentsCovering, MAX_PRIORITY, networkLabel, networksOf, targetProblem, type NetworkChoice, type RuleDraft,
} from './ruleDraft';
import { useT } from '../../i18n';

interface Props {
  existing: RoutingRule | null;
  draft: RuleDraft;
  onChange: (draft: RuleDraft) => void;
  catalog: RulesResponse;
}

const TARGET_HINT = {
  domain: 'rules.ed.targetsDomain',
  ip: 'rules.ed.targetsIp',
} as const;

export function RuleEditor({ existing, draft, onChange, catalog }: Props) {
  const { t } = useT();
  const set = <K extends keyof RuleDraft>(key: K, value: RuleDraft[K]) => onChange({ ...draft, [key]: value });
  const [pending, setPending] = useState('');
  const targetInput = useRef<HTMLInputElement>(null);
  const prefixes = geodataPrefixes(draft.type, catalog.geodata);

  const inboundOptions = catalog.user_inbounds.map((inbound) => ({
    value: inbound.id,
    label: inbound.name || inbound.id,
    description: `${inbound.protocol ?? ''}${inbound.enabled ? '' : ` · ${t('rules.ed.disabled')}`}`.replace(/^ · /, '') || undefined,
  }));
  for (const id of draft.ingress) {
    if (!inboundOptions.some((option) => option.value === id)) inboundOptions.push({ value: id, label: t('rules.ed.missing', { id }), description: undefined });
  }
  const userOptions = catalog.users.map((user) => ({
    value: user.id,
    label: user.username || user.id,
    description: user.username !== user.id ? user.id : user.enabled ? undefined : t('rules.ed.disabled'),
  }));
  for (const id of draft.users) {
    if (!userOptions.some((option) => option.value === id)) userOptions.push({ value: id, label: t('rules.ed.missing', { id }), description: undefined });
  }

  const covering = intentsCovering(draft.network, catalog.route_intents);
  const routeOptions: SelectOption[] = covering.map((intent) => ({
    value: intent.id,
    label: intent.name || intent.id,
    description: [intent.name && intent.name !== intent.id ? intent.id : '', intent.networks.join('+').toUpperCase(), intent.enabled ? '' : t('rules.ed.disabled')]
      .filter(Boolean).join(' · '),
  }));
  if (draft.routeIntentId && !routeOptions.some((option) => option.value === draft.routeIntentId)) {
    const known = catalog.route_intents.find((intent) => intent.id === draft.routeIntentId);
    routeOptions.push({
      value: draft.routeIntentId,
      label: known ? known.name || known.id : t('rules.ed.missing', { id: draft.routeIntentId }),
      description: known ? t('rules.ed.doesNotCarry', { networks: networkLabel(networksOf(draft.network)) }) : undefined,
      disabled: true,
    });
  }

  const insertPrefix = (prefix: string) => {
    setPending(prefix);
    targetInput.current?.focus();
  };

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend={t('rules.ed.rule')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
        <FormGrid columns={2}>
          <Field label={t('rules.ed.id')} required={!existing} description={existing ? t('rules.ed.idFixed') : undefined}>
            <Input value={draft.id} disabled={!!existing} autoComplete="off" spellCheck={false} fullWidth placeholder="block-ads"
              onChange={(event) => set('id', event.currentTarget.value)} />
          </Field>
          <Field label={t('rules.ed.name')} required>
            <Input value={draft.name} autoComplete="off" fullWidth placeholder={t('rules.ed.namePlaceholder')}
              onChange={(event) => set('name', event.currentTarget.value)} />
          </Field>
          <Field label={t('rules.ed.priority')} required description={t('rules.ed.priorityHelp')}>
            <NumberInput value={draft.priority} min={0} max={MAX_PRIORITY} step={10} fullWidth
              onValueChange={(value) => set('priority', value)} />
          </Field>
        </FormGrid>
        <Field label={t('rules.ed.enabled')} orientation="horizontal">
          <Switch checked={draft.enabled} aria-label={t('rules.ed.enabledLabel')} onCheckedChange={(enabled) => set('enabled', enabled)} />
        </Field>
        </div>
      </Fieldset>

      <Fieldset legend={t('rules.ed.match')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label={t('rules.ed.type')}>
            <SegmentedControl label={t('rules.ed.typeLabel')} value={draft.type} onValueChange={(value) => set('type', value as RuleDraft['type'])} items={[
              { value: 'domain', children: t('rules.type.domain') },
              { value: 'ip', children: t('rules.type.ip') },
              { value: 'all', children: t('rules.allTraffic') },
            ]} />
          </Field>
          {draft.type === 'all'
            ? <InlineMessage variant="info" size="sm">{t('rules.ed.allHelp')}</InlineMessage>
            : (
              <Field label={t('rules.ed.targets')} required hint={`${draft.targets.length} / ${catalog.max_rule_targets}`} description={t(TARGET_HINT[draft.type])}>
                <div style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
                  <TagInput ref={targetInput} value={draft.targets} onChange={(targets) => set('targets', targets)}
                    inputValue={pending} onInputValueChange={setPending}
                    validate={(token) => targetProblem(draft.type, token, catalog.geodata, t)}
                    normalize={(raw) => raw.trim()} splitOnWhitespace commitOnBlur showIssueSummary fullWidth
                    max={catalog.max_rule_targets} aria-label={t('rules.ed.targets')} labelIssueSummary={(count) => t('rules.ed.targetIssues', { count })}
                    placeholder={draft.type === 'domain' ? 'example.com' : '10.0.0.0/8'} />
                  {prefixes.length > 0 && (
                    <Row gap="var(--stratum-space-3)" align="center">
                      <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>{t('rules.ed.geodata')}</span>
                      {prefixes.map((prefix) => (
                        <Button key={prefix} type="button" size="xs" variant="subtle" onClick={() => insertPrefix(prefix)}>{prefix}</Button>
                      ))}
                    </Row>
                  )}
                </div>
              </Field>
            )}
        </div>
      </Fieldset>

      <Fieldset legend={t('rules.ed.appliesTo')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label={t('rules.ed.inbounds')} description={draft.ingress.length ? undefined : t('rules.ed.inboundsHelp')}>
            {catalog.user_inbounds.length || draft.ingress.length
              ? <MultiSelect options={inboundOptions} value={draft.ingress} fullWidth placeholder={t('rules.ed.allUserInbounds')} aria-label={t('rules.ed.inbounds')}
                  onChange={(values) => set('ingress', values)} />
              : <InlineMessage variant="info" size="sm">{t('rules.ed.noInbounds')}</InlineMessage>}
          </Field>
          <Field label={t('rules.ed.users')} description={draft.users.length ? undefined : t('rules.ed.usersHelp')}>
            <MultiSelect options={userOptions} value={draft.users} fullWidth placeholder={t('rules.allUsers')} aria-label={t('rules.ed.users')}
              emptyLabel={t('rules.ed.noUsers')} onChange={(values) => set('users', values)} />
          </Field>
          <Field label={t('rules.ed.network')}>
            <SegmentedControl label={t('rules.ed.network')} value={draft.network} onValueChange={(value) => set('network', value as NetworkChoice)} items={[
              { value: 'both', children: 'TCP+UDP' },
              { value: 'tcp', children: 'TCP' },
              { value: 'udp', children: 'UDP' },
            ]} />
          </Field>
        </div>
      </Fieldset>

      <Fieldset legend={t('rules.ed.action')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label={t('rules.ed.then')}>
            <SegmentedControl label={t('rules.ed.action')} value={draft.action} onValueChange={(value) => set('action', value as RuleDraft['action'])} items={[
              { value: 'direct', children: t('rules.action.direct') },
              { value: 'route', children: t('rules.action.route') },
              { value: 'block', children: t('rules.action.block') },
            ]} />
          </Field>
          {draft.action === 'route' && (
            <Field label={t('rules.ed.route')} required description={covering.length ? t('rules.ed.routesCarry', { networks: networkLabel(networksOf(draft.network)) }) : undefined}>
              {routeOptions.length
                ? <Select options={routeOptions} value={draft.routeIntentId || null} placeholder={t('rules.ed.chooseRoute')} aria-label={t('rules.ed.route')} fullWidth
                    onChange={(value) => set('routeIntentId', value ?? '')} />
                : <InlineMessage variant="warning" size="sm">
                    {catalog.route_intents.length ? t('rules.ed.noRouteCarries', { networks: networkLabel(networksOf(draft.network)) }) : t('rules.ed.noRoutes')}
                  </InlineMessage>}
            </Field>
          )}
        </div>
      </Fieldset>
    </div>
  );
}
