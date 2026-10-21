import { Field, Fieldset, FormGrid, InlineMessage, Input, SegmentedControl, Select, Switch } from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { InterfaceSource, MappingProtocol, MappingTransport } from '../../api/connectivity';
import type { InboundConfig } from '../../api/types';
import { useT, type MessageKey } from '../../i18n';
import { GATEWAY_PORT, LIFETIME, PROTOCOL_LABEL, type ProfileDraft } from './connectivityDraft';

interface Props {
  existingId: string | null;
  draft: ProfileDraft;
  onChange: (draft: ProfileDraft) => void;
  sources: readonly InterfaceSource[];
  inbounds: readonly InboundConfig[];
}

export function sourceOption(source: InterfaceSource, t: (key: MessageKey, vars?: Record<string, string | number>) => string): SelectOption {
  const reason = source.excluded_reason?.replaceAll('_', ' ') ?? (source.up ? '' : t('connectivity.down'));
  return {
    value: source.key,
    label: source.address,
    description: `${source.interface_name} · ${t('net.index', { index: source.interface_index })}${reason ? ` · ${reason}` : source.default_candidate ? ` · ${t('connectivity.f.defaultRoute')}` : ''}`,
    disabled: !source.up || !!source.excluded_reason,
  };
}

export function ProfileEditor({ existingId, draft, onChange, sources, inbounds }: Props) {
  const { t } = useT();
  const set = <K extends keyof ProfileDraft>(key: K, value: ProfileDraft[K]) => onChange({ ...draft, [key]: value });
  // Usable sources first; the rest stay visible so a missing address is explained, not hidden.
  const sorted = [...sources].sort((a, b) => Number(!a.up || !!a.excluded_reason) - Number(!b.up || !!b.excluded_reason));
  const inboundOptions: SelectOption[] = inbounds.filter((inbound) => inbound.id).map((inbound) => ({
    value: inbound.id!, label: inbound.name || inbound.id!, description: `${inbound.protocol ?? inbound.kind ?? ''} · ${inbound.listen || '—'}`,
  }));
  const savedSourceGone = existingId !== null && !draft.sourceKey;

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend={t('connectivity.f.gateway')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label={t('net.id')} required={!existingId} description={existingId ? t('net.fixedAfterCreate') : undefined}>
            <Input value={draft.id} disabled={!!existingId} autoComplete="off" spellCheck={false} fullWidth onChange={(event) => set('id', event.currentTarget.value)} />
          </Field>
          <Field label={t('connectivity.f.protocol')}>
            <SegmentedControl label={t('connectivity.f.protocol')} size="sm" value={draft.protocol} onValueChange={(value) => set('protocol', value as MappingProtocol)}
              items={(['pcp', 'nat_pmp', 'upnp'] as const).map((protocol) => ({ value: protocol, children: PROTOCOL_LABEL[protocol] }))} />
          </Field>
          <FormGrid columns={2}>
            <Field label={t('connectivity.f.gateway')} required description={draft.protocol === 'upnp' ? t('connectivity.f.gatewayUpnp') : t('connectivity.f.gatewayPort', { port: GATEWAY_PORT })}>
              <Input value={draft.gateway} spellCheck={false} fullWidth placeholder={draft.protocol === 'upnp' ? '192.168.1.1:1900' : `192.168.1.1:${GATEWAY_PORT}`}
                onChange={(event) => set('gateway', event.currentTarget.value)} />
            </Field>
            <Field label={t('connectivity.f.transport')} description={t('connectivity.f.transportHint')}>
              <SegmentedControl label={t('connectivity.f.transport')} size="sm" value={draft.transport} onValueChange={(value) => set('transport', value as MappingTransport)}
                items={[{ value: 'tcp', children: 'TCP' }, { value: 'udp', children: 'UDP' }]} />
            </Field>
          </FormGrid>
          {draft.protocol === 'upnp' && (
            <Field label={t('connectivity.f.deviceUrl')} required description={t('connectivity.f.deviceUrlDesc')}>
              <Input value={draft.deviceUrl} spellCheck={false} fullWidth placeholder="http://192.168.1.1:1900/rootDesc.xml"
                onChange={(event) => set('deviceUrl', event.currentTarget.value)} />
            </Field>
          )}
        </div>
      </Fieldset>

      <Fieldset legend={t('connectivity.f.mapping')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label={t('connectivity.source')} required description={t('connectivity.f.sourceDesc')}>
            <Select options={sorted.map((source) => sourceOption(source, t))} value={draft.sourceKey || null} placeholder={t('connectivity.chooseSource')} aria-label={t('connectivity.source')} fullWidth
              onChange={(value) => set('sourceKey', value ?? '')} />
          </Field>
          {savedSourceGone && <InlineMessage variant="warning">{t('connectivity.f.sourceGone')}</InlineMessage>}
          <FormGrid columns={2}>
            <Field label={t('connectivity.f.internalPort')} required>
              <Input value={draft.internalPort} inputMode="numeric" fullWidth placeholder="8443" onChange={(event) => set('internalPort', event.currentTarget.value)} />
            </Field>
            <Field label={t('connectivity.f.externalPort')} required description={t('connectivity.f.externalDesc')}>
              <Input value={draft.externalPort} inputMode="numeric" fullWidth placeholder="443" onChange={(event) => set('externalPort', event.currentTarget.value)} />
            </Field>
            <Field label={t('net.inbound')} required>
              <Select options={inboundOptions} value={draft.inboundId || null} placeholder={t('net.chooseInbound')} aria-label={t('net.inbound')} fullWidth
                emptyLabel={t('net.noInbounds')} onChange={(value) => set('inboundId', value ?? '')} />
            </Field>
            <Field label={t('connectivity.f.lifetime')} description={t('connectivity.f.lifetimeDesc', { min: LIFETIME.min, max: LIFETIME.max })}>
              <Input value={draft.lifetime} inputMode="numeric" fullWidth onChange={(event) => set('lifetime', event.currentTarget.value)} />
            </Field>
          </FormGrid>
        </div>
      </Fieldset>

      <Fieldset legend={t('connectivity.f.use')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          <Field label={t('connectivity.f.trusted')} orientation="horizontal" description={t('connectivity.f.trustedDesc')}>
            <Switch checked={draft.trustedNetwork} aria-label={t('connectivity.f.trusted')} onCheckedChange={(value) => set('trustedNetwork', value)} />
          </Field>
          <Field label={t('net.enabled')} orientation="horizontal">
            <Switch checked={draft.enabled} aria-label={t('net.enabled')} onCheckedChange={(value) => set('enabled', value)} />
          </Field>
        </div>
      </Fieldset>
    </div>
  );
}
