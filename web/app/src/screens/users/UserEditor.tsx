import {
  Badge, ByteSizeInput, Field, Fieldset, FormGrid, InlineMessage, Input, MultiSelect, PasswordInput,
  Row, Select, Switch, Tag, Textarea, Tooltip,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { PublicUser, UsersResponse } from '../../api/users';
import { useT, type MessageKey } from '../../i18n';
import { boundVPNs, credentialSlots, generateSecret, secretProblem, type UserDraft } from './userDraft';

interface Props {
  existing: PublicUser | null;
  draft: UserDraft;
  onChange: (draft: UserDraft) => void;
  catalog: UsersResponse;
}

/* The credential's kind as it reads after the protocol name ("vless uuid"). */
const KIND_LABEL: Record<string, MessageKey> = {
  password: 'users.kind.password',
  uuid: 'users.kind.uuid',
  'shadowsocks-key': 'users.kind.key',
  'wireguard-key': 'users.kind.wireguard',
  'local-binding': 'users.kind.tun',
};

const RATE_UNITS = ['kB', 'MB', 'GB'] as const;
const SIZE_UNITS = ['MB', 'GB', 'TB'] as const;

export function UserEditor({ existing, draft, onChange, catalog }: Props) {
  const { t } = useT();
  const set = <K extends keyof UserDraft>(key: K, value: UserDraft[K]) => onChange({ ...draft, [key]: value });
  const slots = credentialSlots(draft, existing, catalog);
  const vpns = boundVPNs(existing?.id ?? '', catalog.vpn_services);
  const inboundOptions = catalog.managed_inbounds.map((inbound) => ({
    value: inbound.id,
    label: inbound.name || inbound.id,
    description: [inbound.protocol, inbound.listen, inbound.enabled ? '' : t('users.ed.disabled')].filter(Boolean).join(' · '),
  }));
  const routeOptions: SelectOption[] = [
    { value: '@inbound', label: t('users.ed.routeInbound'), description: t('users.ed.routeInboundHelp') },
    ...catalog.route_intents.map((route) => ({ value: route.id, label: route.id, description: route.enabled ? undefined : t('users.ed.routeDisabled') })),
  ];
  if (draft.routeIntentId && !routeOptions.some((item) => item.value === draft.routeIntentId)) {
    routeOptions.push({ value: draft.routeIntentId, label: t('users.ed.routeMissing', { id: draft.routeIntentId }), disabled: true });
  }
  const setCredential = (protocol: string, patch: Partial<{ secret: string; enabled: boolean }>) => {
    const current = draft.credentials[protocol] ?? { secret: '', enabled: true };
    set('credentials', { ...draft.credentials, [protocol]: { ...current, ...patch } });
  };

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend={t('users.ed.account')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
        <FormGrid columns={2}>
          <Field label={t('users.ed.id')} required={!existing} description={existing ? t('users.ed.idFixed') : t('users.ed.idHelp')}>
            <Input value={draft.id} disabled={!!existing} autoComplete="off" spellCheck={false} fullWidth
              onChange={(event) => set('id', event.currentTarget.value)} />
          </Field>
          <Field label={t('users.ed.username')} required description={t('users.ed.usernameHelp')}>
            <Input value={draft.username} autoComplete="off" spellCheck={false} fullWidth
              onChange={(event) => set('username', event.currentTarget.value)} />
          </Field>
        </FormGrid>
        <Field label={t('users.ed.comment')} optional>
          <Textarea value={draft.comment} rows={2} fullWidth onChange={(event) => set('comment', event.currentTarget.value)} />
        </Field>
        <Field label={t('users.ed.enabled')} orientation="horizontal">
          <Switch checked={draft.enabled} aria-label={t('users.ed.enabledLabel')} onCheckedChange={(enabled) => set('enabled', enabled)} />
        </Field>
        </div>
      </Fieldset>

      <Fieldset legend={t('users.ed.access')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
        <Field label={t('users.ed.inbounds')} description={catalog.managed_inbounds.length ? t('users.ed.inboundsHelp') : undefined}>
          {catalog.managed_inbounds.length
            ? <MultiSelect options={inboundOptions} value={draft.inboundIds} fullWidth placeholder={t('users.ed.chooseInbounds')} aria-label={t('users.ed.inbounds')}
                onChange={(values) => set('inboundIds', values)} />
            : <InlineMessage variant="info">{t('users.ed.noInbounds')}</InlineMessage>}
        </Field>
        {vpns.length > 0 && (
          <Field label={t('users.ed.vpns')} description={t('users.ed.vpnsHelp')}>
            <Row gap="var(--stratum-space-4)">{vpns.map((vpn) => <Tag key={vpn.id} size="sm">{vpn.id} · {vpn.protocol}</Tag>)}</Row>
          </Field>
        )}
        {slots.map((slot) => {
          const entry = draft.credentials[slot.protocol] ?? { secret: '', enabled: true };
          const problem = secretProblem(slot, entry.secret, t);
          const generated = generateSecret(slot) !== null;
          const usedBy = slot.usedBy.join(', ') + (slot.method ? ' · ' + slot.method : '');
          return (
            <Field key={slot.protocol}
              label={<Row gap="var(--stratum-space-4)" wrap={false}>
                <span>{t('users.ed.credentialLabel', { protocol: slot.protocol, kind: t(KIND_LABEL[slot.kind] ?? 'users.kind.credential') })}</span>
                {slot.saved ? <Badge size="xs" variant="success">{t('users.ed.saved')}</Badge> : <Badge size="xs" variant="warning">{t('users.ed.required')}</Badge>}
              </Row>}
              description={t(slot.saved ? 'users.ed.usedBySaved' : 'users.ed.usedBy', { usedBy })}
              error={problem ?? undefined}>
              <Row gap="var(--stratum-space-6)" wrap={false}>
                <div style={{ flex: 1, minInlineSize: 0 }}>
                  {slot.kind === 'password'
                    ? <PasswordInput value={entry.secret} autoComplete="new-password" fullWidth placeholder={slot.saved ? t('users.ed.unchanged') : undefined}
                        generate generateValue={() => generateSecret(slot) ?? ''} revealOnGenerate
                        onChange={(event) => setCredential(slot.protocol, { secret: event.currentTarget.value })} />
                    : <PasswordInput value={entry.secret} autoComplete="off" spellCheck={false} fullWidth placeholder={slot.saved ? t('users.ed.unchanged') : undefined}
                        generate={generated} generateValue={() => generateSecret(slot) ?? ''} revealOnGenerate
                        onChange={(event) => setCredential(slot.protocol, { secret: event.currentTarget.value })} />}
                </div>
                <Tooltip trigger={<span style={{ display: 'inline-flex' }}><Switch checked={entry.enabled} aria-label={t('users.ed.loginAllowedLabel', { protocol: slot.protocol })}
                  onCheckedChange={(enabled) => setCredential(slot.protocol, { enabled })} /></span>}>
                  {entry.enabled ? t('users.ed.loginAllowed') : t('users.ed.loginRefused')}
                </Tooltip>
              </Row>
            </Field>
          );
        })}
        </div>
      </Fieldset>

      <Fieldset legend={t('users.ed.limits')}>
        <FormGrid columns={2}>
          <Field label={t('users.ed.trafficLimit')} optional description={t('users.ed.trafficLimitHelp')}>
            <ByteSizeInput value={draft.trafficLimit} base="decimal" units={SIZE_UNITS} defaultUnit="GB" min={0} integerOnly
              showValidity={false} showResolved={false} unitLabel={t('users.ed.trafficLimitUnit')} onChange={(value) => set('trafficLimit', value)} />
          </Field>
          <Field label={t('users.ed.expires')} optional description={t('users.ed.expiresHelp')}>
            <Input type="datetime-local" value={draft.expires} fullWidth onChange={(event) => set('expires', event.currentTarget.value)} />
          </Field>
          <Field label={t('users.ed.uploadRate')} optional description={t('users.ed.rateHelp')}>
            <ByteSizeInput value={draft.uploadRate} base="decimal" units={RATE_UNITS} defaultUnit="MB" min={0} integerOnly
              showValidity={false} showResolved={false} unitLabel={t('users.ed.uploadRateUnit')} onChange={(value) => set('uploadRate', value)} />
          </Field>
          <Field label={t('users.ed.downloadRate')} optional description={t('users.ed.rateHelp')}>
            <ByteSizeInput value={draft.downloadRate} base="decimal" units={RATE_UNITS} defaultUnit="MB" min={0} integerOnly
              showValidity={false} showResolved={false} unitLabel={t('users.ed.downloadRateUnit')} onChange={(value) => set('downloadRate', value)} />
          </Field>
          <Field label={t('users.ed.sessions')} optional description={t('users.ed.sessionsHelp')}>
            <Input inputMode="numeric" value={draft.maxSessions} fullWidth onChange={(event) => set('maxSessions', event.currentTarget.value)} />
          </Field>
          <Field label={t('users.ed.route')} description={t('users.ed.routeHelp')}>
            <Select options={routeOptions} value={draft.routeIntentId || '@inbound'} aria-label={t('users.ed.route')}
              onChange={(value) => set('routeIntentId', !value || value === '@inbound' ? '' : value)} />
          </Field>
        </FormGrid>
      </Fieldset>
    </div>
  );
}
