import { Field, Fieldset, FormGrid, InlineMessage, Input, SegmentedControl, Select, Switch } from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { InterfaceSource, MappingProtocol, MappingTransport } from '../../api/connectivity';
import type { InboundConfig } from '../../api/types';
import { GATEWAY_PORT, LIFETIME, PROTOCOL_LABEL, type ProfileDraft } from './connectivityDraft';

interface Props {
  existingId: string | null;
  draft: ProfileDraft;
  onChange: (draft: ProfileDraft) => void;
  sources: readonly InterfaceSource[];
  inbounds: readonly InboundConfig[];
}

export function sourceOption(source: InterfaceSource): SelectOption {
  const reason = source.excluded_reason?.replaceAll('_', ' ') ?? (source.up ? '' : 'interface down');
  return {
    value: source.key,
    label: source.address,
    description: `${source.interface_name} · index ${source.interface_index}${reason ? ` · ${reason}` : source.default_candidate ? ' · default route' : ''}`,
    disabled: !source.up || !!source.excluded_reason,
  };
}

export function ProfileEditor({ existingId, draft, onChange, sources, inbounds }: Props) {
  const set = <K extends keyof ProfileDraft>(key: K, value: ProfileDraft[K]) => onChange({ ...draft, [key]: value });
  // Usable sources first; the rest stay visible so a missing address is explained, not hidden.
  const sorted = [...sources].sort((a, b) => Number(!a.up || !!a.excluded_reason) - Number(!b.up || !!b.excluded_reason));
  const inboundOptions: SelectOption[] = inbounds.filter((inbound) => inbound.id).map((inbound) => ({
    value: inbound.id!, label: inbound.name || inbound.id!, description: `${inbound.protocol ?? inbound.kind ?? ''} · ${inbound.listen || 'no listener'}`,
  }));
  const savedSourceGone = existingId !== null && !draft.sourceKey;

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend="Gateway">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label="ID" required={!existingId} description={existingId ? 'Fixed after creation.' : undefined}>
            <Input value={draft.id} disabled={!!existingId} autoComplete="off" spellCheck={false} fullWidth onChange={(event) => set('id', event.currentTarget.value)} />
          </Field>
          <Field label="Protocol">
            <SegmentedControl label="Mapping protocol" size="sm" value={draft.protocol} onValueChange={(value) => set('protocol', value as MappingProtocol)}
              items={(['pcp', 'nat_pmp', 'upnp'] as const).map((protocol) => ({ value: protocol, children: PROTOCOL_LABEL[protocol] }))} />
          </Field>
          <FormGrid columns={2}>
            <Field label="Gateway" required description={draft.protocol === 'upnp' ? 'IP and port of the router.' : `IP and port ${GATEWAY_PORT}.`}>
              <Input value={draft.gateway} spellCheck={false} fullWidth placeholder={draft.protocol === 'upnp' ? '192.168.1.1:1900' : `192.168.1.1:${GATEWAY_PORT}`}
                onChange={(event) => set('gateway', event.currentTarget.value)} />
            </Field>
            <Field label="Transport" description="The daemon maps TCP only.">
              <SegmentedControl label="Transport" size="sm" value={draft.transport} onValueChange={(value) => set('transport', value as MappingTransport)}
                items={[{ value: 'tcp', children: 'TCP' }, { value: 'udp', children: 'UDP' }]} />
            </Field>
          </FormGrid>
          {draft.protocol === 'upnp' && (
            <Field label="Device URL" required description="The router’s UPnP description URL.">
              <Input value={draft.deviceUrl} spellCheck={false} fullWidth placeholder="http://192.168.1.1:1900/rootDesc.xml"
                onChange={(event) => set('deviceUrl', event.currentTarget.value)} />
            </Field>
          )}
        </div>
      </Fieldset>

      <Fieldset legend="Mapping">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label="Source" required description="Local address the mapping points to.">
            <Select options={sorted.map(sourceOption)} value={draft.sourceKey || null} placeholder="Choose a source…" aria-label="Source" fullWidth
              onChange={(value) => set('sourceKey', value ?? '')} />
          </Field>
          {savedSourceGone && <InlineMessage variant="warning">The saved source is no longer on this host. Choose another.</InlineMessage>}
          <FormGrid columns={2}>
            <Field label="Internal port" required>
              <Input value={draft.internalPort} inputMode="numeric" fullWidth placeholder="8443" onChange={(event) => set('internalPort', event.currentTarget.value)} />
            </Field>
            <Field label="External port" required description="Requested on the gateway.">
              <Input value={draft.externalPort} inputMode="numeric" fullWidth placeholder="443" onChange={(event) => set('externalPort', event.currentTarget.value)} />
            </Field>
            <Field label="Inbound" required>
              <Select options={inboundOptions} value={draft.inboundId || null} placeholder="Choose an inbound…" aria-label="Inbound" fullWidth
                emptyLabel="No inbounds" onChange={(value) => set('inboundId', value ?? '')} />
            </Field>
            <Field label="Lease lifetime" description={`${LIFETIME.min}–${LIFETIME.max} seconds.`}>
              <Input value={draft.lifetime} inputMode="numeric" fullWidth onChange={(event) => set('lifetime', event.currentTarget.value)} />
            </Field>
          </FormGrid>
        </div>
      </Fieldset>

      <Fieldset legend="Use">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          <Field label="Trusted network" orientation="horizontal" description="Mappings are only made on networks you trust.">
            <Switch checked={draft.trustedNetwork} aria-label="Trusted network" onCheckedChange={(value) => set('trustedNetwork', value)} />
          </Field>
          <Field label="Enabled" orientation="horizontal">
            <Switch checked={draft.enabled} aria-label="Profile enabled" onCheckedChange={(value) => set('enabled', value)} />
          </Field>
        </div>
      </Fieldset>
    </div>
  );
}
