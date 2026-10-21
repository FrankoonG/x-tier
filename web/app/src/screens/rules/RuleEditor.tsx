import { useRef, useState } from 'react';
import {
  Button, Field, Fieldset, FormGrid, InlineMessage, Input, MultiSelect, NumberInput, Row, SegmentedControl, Select, Switch, TagInput,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { RoutingRule, RulesResponse } from '../../api/rules';
import {
  geodataPrefixes, intentsCovering, MAX_PRIORITY, networkLabel, networksOf, targetProblem, type NetworkChoice, type RuleDraft,
} from './ruleDraft';

interface Props {
  existing: RoutingRule | null;
  draft: RuleDraft;
  onChange: (draft: RuleDraft) => void;
  catalog: RulesResponse;
}

const TARGET_HINT = {
  domain: 'example.com, *.example.com, full:, keyword:, regexp:',
  ip: 'IP, CIDR or range a-b. A leading ! negates.',
} as const;

export function RuleEditor({ existing, draft, onChange, catalog }: Props) {
  const set = <K extends keyof RuleDraft>(key: K, value: RuleDraft[K]) => onChange({ ...draft, [key]: value });
  const [pending, setPending] = useState('');
  const targetInput = useRef<HTMLInputElement>(null);
  const prefixes = geodataPrefixes(draft.type, catalog.geodata);

  const inboundOptions = catalog.user_inbounds.map((inbound) => ({
    value: inbound.id,
    label: inbound.name || inbound.id,
    description: `${inbound.protocol ?? ''}${inbound.enabled ? '' : ' · disabled'}`.replace(/^ · /, '') || undefined,
  }));
  for (const id of draft.ingress) {
    if (!inboundOptions.some((option) => option.value === id)) inboundOptions.push({ value: id, label: `${id} (missing)`, description: undefined });
  }
  const userOptions = catalog.users.map((user) => ({
    value: user.id,
    label: user.username || user.id,
    description: user.username !== user.id ? user.id : user.enabled ? undefined : 'disabled',
  }));
  for (const id of draft.users) {
    if (!userOptions.some((option) => option.value === id)) userOptions.push({ value: id, label: `${id} (missing)`, description: undefined });
  }

  const covering = intentsCovering(draft.network, catalog.route_intents);
  const routeOptions: SelectOption[] = covering.map((intent) => ({
    value: intent.id,
    label: intent.name || intent.id,
    description: [intent.name && intent.name !== intent.id ? intent.id : '', intent.networks.join('+').toUpperCase(), intent.enabled ? '' : 'disabled']
      .filter(Boolean).join(' · '),
  }));
  if (draft.routeIntentId && !routeOptions.some((option) => option.value === draft.routeIntentId)) {
    const known = catalog.route_intents.find((intent) => intent.id === draft.routeIntentId);
    routeOptions.push({
      value: draft.routeIntentId,
      label: known ? known.name || known.id : `${draft.routeIntentId} (missing)`,
      description: known ? `Does not carry ${networkLabel(networksOf(draft.network))}` : undefined,
      disabled: true,
    });
  }

  const insertPrefix = (prefix: string) => {
    setPending(prefix);
    targetInput.current?.focus();
  };

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend="Rule">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
        <FormGrid columns={2}>
          <Field label="ID" required={!existing} description={existing ? 'Fixed after creation.' : undefined}>
            <Input value={draft.id} disabled={!!existing} autoComplete="off" spellCheck={false} fullWidth placeholder="block-ads"
              onChange={(event) => set('id', event.currentTarget.value)} />
          </Field>
          <Field label="Name" required>
            <Input value={draft.name} autoComplete="off" fullWidth placeholder="Block ads"
              onChange={(event) => set('name', event.currentTarget.value)} />
          </Field>
          <Field label="Priority" required description="Lower runs first.">
            <NumberInput value={draft.priority} min={0} max={MAX_PRIORITY} step={10} fullWidth
              onValueChange={(value) => set('priority', value)} />
          </Field>
        </FormGrid>
        <Field label="Enabled" orientation="horizontal">
          <Switch checked={draft.enabled} aria-label="Rule enabled" onCheckedChange={(enabled) => set('enabled', enabled)} />
        </Field>
        </div>
      </Fieldset>

      <Fieldset legend="Match">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label="Type">
            <SegmentedControl label="Match type" value={draft.type} onValueChange={(value) => set('type', value as RuleDraft['type'])} items={[
              { value: 'domain', children: 'Domain' },
              { value: 'ip', children: 'IP' },
              { value: 'all', children: 'All traffic' },
            ]} />
          </Field>
          {draft.type === 'all'
            ? <InlineMessage variant="info" size="sm">Matches every connection the selectors below admit.</InlineMessage>
            : (
              <Field label="Targets" required hint={`${draft.targets.length} / ${catalog.max_rule_targets}`} description={TARGET_HINT[draft.type]}>
                <div style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
                  <TagInput ref={targetInput} value={draft.targets} onChange={(targets) => set('targets', targets)}
                    inputValue={pending} onInputValueChange={setPending}
                    validate={(token) => targetProblem(draft.type, token, catalog.geodata)}
                    normalize={(raw) => raw.trim()} splitOnWhitespace commitOnBlur showIssueSummary fullWidth
                    max={catalog.max_rule_targets} aria-label="Targets"
                    placeholder={draft.type === 'domain' ? 'example.com' : '10.0.0.0/8'} />
                  {prefixes.length > 0 && (
                    <Row gap="var(--stratum-space-3)" align="center">
                      <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>Geodata</span>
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

      <Fieldset legend="Applies to">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label="Inbounds" description={draft.ingress.length ? undefined : 'Empty applies to every user inbound.'}>
            {catalog.user_inbounds.length || draft.ingress.length
              ? <MultiSelect options={inboundOptions} value={draft.ingress} fullWidth placeholder="All user inbounds" aria-label="Inbounds"
                  onChange={(values) => set('ingress', values)} />
              : <InlineMessage variant="info" size="sm">No user inbounds yet. The rule applies to any added later.</InlineMessage>}
          </Field>
          <Field label="Users" description={draft.users.length ? undefined : 'Empty applies to every user.'}>
            <MultiSelect options={userOptions} value={draft.users} fullWidth placeholder="All users" aria-label="Users"
              emptyLabel="No users" onChange={(values) => set('users', values)} />
          </Field>
          <Field label="Network">
            <SegmentedControl label="Network" value={draft.network} onValueChange={(value) => set('network', value as NetworkChoice)} items={[
              { value: 'both', children: 'TCP+UDP' },
              { value: 'tcp', children: 'TCP' },
              { value: 'udp', children: 'UDP' },
            ]} />
          </Field>
        </div>
      </Fieldset>

      <Fieldset legend="Action">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label="Then">
            <SegmentedControl label="Action" value={draft.action} onValueChange={(value) => set('action', value as RuleDraft['action'])} items={[
              { value: 'direct', children: 'Direct' },
              { value: 'route', children: 'Route' },
              { value: 'block', children: 'Block' },
            ]} />
          </Field>
          {draft.action === 'route' && (
            <Field label="Route" required description={covering.length ? `Routes that carry ${networkLabel(networksOf(draft.network))}.` : undefined}>
              {routeOptions.length
                ? <Select options={routeOptions} value={draft.routeIntentId || null} placeholder="Choose a route…" aria-label="Route" fullWidth
                    onChange={(value) => set('routeIntentId', value ?? '')} />
                : <InlineMessage variant="warning" size="sm">
                    {catalog.route_intents.length ? `No route carries ${networkLabel(networksOf(draft.network))}.` : 'No routes yet.'}
                  </InlineMessage>}
            </Field>
          )}
        </div>
      </Fieldset>
    </div>
  );
}
