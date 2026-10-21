import {
  Badge, ByteSizeInput, Field, Fieldset, FormGrid, InlineMessage, Input, MultiSelect, PasswordInput,
  Row, Select, Switch, Tag, Textarea, Tooltip,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { PublicUser, UsersResponse } from '../../api/users';
import { boundVPNs, credentialSlots, generateSecret, secretProblem, type UserDraft } from './userDraft';

interface Props {
  existing: PublicUser | null;
  draft: UserDraft;
  onChange: (draft: UserDraft) => void;
  catalog: UsersResponse;
}

const KIND_LABEL: Record<string, string> = {
  password: 'Password',
  uuid: 'UUID',
  'shadowsocks-key': 'Key',
  'wireguard-key': 'Client public key',
  'local-binding': 'TUN inbound',
};

const RATE_UNITS = ['kB', 'MB', 'GB'] as const;
const SIZE_UNITS = ['MB', 'GB', 'TB'] as const;

export function UserEditor({ existing, draft, onChange, catalog }: Props) {
  const set = <K extends keyof UserDraft>(key: K, value: UserDraft[K]) => onChange({ ...draft, [key]: value });
  const slots = credentialSlots(draft, existing, catalog);
  const vpns = boundVPNs(existing?.id ?? '', catalog.vpn_services);
  const inboundOptions = catalog.managed_inbounds.map((inbound) => ({
    value: inbound.id,
    label: inbound.name || inbound.id,
    description: `${inbound.protocol}${inbound.listen ? ' · ' + inbound.listen : ''}${inbound.enabled ? '' : ' · disabled'}`,
  }));
  const routeOptions: SelectOption[] = [
    { value: '@inbound', label: 'Inbound default', description: 'Use the route of the inbound the user connects through' },
    ...catalog.route_intents.map((route) => ({ value: route.id, label: route.id, description: route.enabled ? undefined : 'Disabled' })),
  ];
  if (draft.routeIntentId && !routeOptions.some((item) => item.value === draft.routeIntentId)) {
    routeOptions.push({ value: draft.routeIntentId, label: draft.routeIntentId + ' (missing)', disabled: true });
  }
  const setCredential = (protocol: string, patch: Partial<{ secret: string; enabled: boolean }>) => {
    const current = draft.credentials[protocol] ?? { secret: '', enabled: true };
    set('credentials', { ...draft.credentials, [protocol]: { ...current, ...patch } });
  };

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend="Account">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
        <FormGrid columns={2}>
          <Field label="ID" required={!existing} description={existing ? 'Fixed after creation.' : 'Letters, digits, ".", "_" or "-".'}>
            <Input value={draft.id} disabled={!!existing} autoComplete="off" spellCheck={false} fullWidth
              onChange={(event) => set('id', event.currentTarget.value)} />
          </Field>
          <Field label="Username" required description="Shown to clients that log in with a name.">
            <Input value={draft.username} autoComplete="off" spellCheck={false} fullWidth
              onChange={(event) => set('username', event.currentTarget.value)} />
          </Field>
        </FormGrid>
        <Field label="Comment" optional>
          <Textarea value={draft.comment} rows={2} fullWidth onChange={(event) => set('comment', event.currentTarget.value)} />
        </Field>
        <Field label="Enabled" orientation="horizontal">
          <Switch checked={draft.enabled} aria-label="User enabled" onCheckedChange={(enabled) => set('enabled', enabled)} />
        </Field>
        </div>
      </Fieldset>

      <Fieldset legend="Access">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
        <Field label="Inbounds" description={catalog.managed_inbounds.length ? 'Listeners this user may log in to.' : undefined}>
          {catalog.managed_inbounds.length
            ? <MultiSelect options={inboundOptions} value={draft.inboundIds} fullWidth placeholder="Choose inbounds…" aria-label="Inbounds"
                onChange={(values) => set('inboundIds', values)} />
            : <InlineMessage variant="info">No inbound accepts user accounts yet. Turn on “User accounts” for a client inbound first.</InlineMessage>}
        </Field>
        {vpns.length > 0 && (
          <Field label="VPN services" description="Bindings and addresses are managed on the VPN page.">
            <Row gap="var(--stratum-space-4)">{vpns.map((vpn) => <Tag key={vpn.id} size="sm">{vpn.id} · {vpn.protocol}</Tag>)}</Row>
          </Field>
        )}
        {slots.map((slot) => {
          const entry = draft.credentials[slot.protocol] ?? { secret: '', enabled: true };
          const problem = secretProblem(slot, entry.secret);
          const generated = generateSecret(slot) !== null;
          return (
            <Field key={slot.protocol}
              label={<Row gap="var(--stratum-space-4)" wrap={false}>
                <span>{slot.protocol} {KIND_LABEL[slot.kind]?.toLowerCase() ?? 'credential'}</span>
                {slot.saved ? <Badge size="xs" variant="success">Saved</Badge> : <Badge size="xs" variant="warning">Required</Badge>}
              </Row>}
              description={`Used by ${slot.usedBy.join(', ')}${slot.method ? ' · ' + slot.method : ''}${slot.saved ? '. Leave empty to keep the saved value.' : '.'}`}
              error={problem ?? undefined}>
              <Row gap="var(--stratum-space-6)" wrap={false}>
                <div style={{ flex: 1, minInlineSize: 0 }}>
                  {slot.kind === 'password'
                    ? <PasswordInput value={entry.secret} autoComplete="new-password" fullWidth placeholder={slot.saved ? 'Unchanged' : undefined}
                        generate generateValue={() => generateSecret(slot) ?? ''} revealOnGenerate
                        onChange={(event) => setCredential(slot.protocol, { secret: event.currentTarget.value })} />
                    : <PasswordInput value={entry.secret} autoComplete="off" spellCheck={false} fullWidth placeholder={slot.saved ? 'Unchanged' : undefined}
                        generate={generated} generateValue={() => generateSecret(slot) ?? ''} revealOnGenerate
                        onChange={(event) => setCredential(slot.protocol, { secret: event.currentTarget.value })} />}
                </div>
                <Tooltip trigger={<span style={{ display: 'inline-flex' }}><Switch checked={entry.enabled} aria-label={`${slot.protocol} login allowed`}
                  onCheckedChange={(enabled) => setCredential(slot.protocol, { enabled })} /></span>}>
                  {entry.enabled ? 'Login allowed on these inbounds' : 'Login refused on these inbounds'}
                </Tooltip>
              </Row>
            </Field>
          );
        })}
        </div>
      </Fieldset>

      <Fieldset legend="Limits">
        <FormGrid columns={2}>
          <Field label="Traffic limit" optional description="Upload and download combined. Empty is unlimited.">
            <ByteSizeInput value={draft.trafficLimit} base="decimal" units={SIZE_UNITS} defaultUnit="GB" min={0} integerOnly
              showValidity={false} showResolved={false} unitLabel="Traffic limit unit" onChange={(value) => set('trafficLimit', value)} />
          </Field>
          <Field label="Expires" optional description="Local time. Empty never expires.">
            <Input type="datetime-local" value={draft.expires} fullWidth onChange={(event) => set('expires', event.currentTarget.value)} />
          </Field>
          <Field label="Upload rate" optional description="Per second. Empty is unlimited.">
            <ByteSizeInput value={draft.uploadRate} base="decimal" units={RATE_UNITS} defaultUnit="MB" min={0} integerOnly
              showValidity={false} showResolved={false} unitLabel="Upload rate unit" onChange={(value) => set('uploadRate', value)} />
          </Field>
          <Field label="Download rate" optional description="Per second. Empty is unlimited.">
            <ByteSizeInput value={draft.downloadRate} base="decimal" units={RATE_UNITS} defaultUnit="MB" min={0} integerOnly
              showValidity={false} showResolved={false} unitLabel="Download rate unit" onChange={(value) => set('downloadRate', value)} />
          </Field>
          <Field label="Concurrent sessions" optional description="Empty is unlimited.">
            <Input inputMode="numeric" value={draft.maxSessions} fullWidth onChange={(event) => set('maxSessions', event.currentTarget.value)} />
          </Field>
          <Field label="Route" description="Where this user's traffic leaves.">
            <Select options={routeOptions} value={draft.routeIntentId || '@inbound'} aria-label="Route"
              onChange={(value) => set('routeIntentId', !value || value === '@inbound' ? '' : value)} />
          </Field>
        </FormGrid>
      </Fieldset>
    </div>
  );
}
