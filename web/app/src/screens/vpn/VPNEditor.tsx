import {
  Badge, Button, Field, Fieldset, FormGrid, IconPlus, IconTrash, InlineMessage, Input, PasswordInput, Row, SegmentedControl,
  Select, Switch, TagInput,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { VPNProtocol, VPNService } from '../../api/vpn';
import type { PublicUser } from '../../api/users';
import type { InboundConfig } from '../../api/types';
import type { CertificateInfo } from '../../api/certificates';
import {
  CREDENTIAL_LABEL, PROTOCOL_LABEL, attachableInbounds, credentialState, isIPsec, pskSaved, suggestAddress, withProtocol,
  type VPNDraft,
} from './vpnDraft';

interface Props {
  existing: VPNService | null;
  draft: VPNDraft;
  onChange: (draft: VPNDraft) => void;
  users: readonly PublicUser[];
  inbounds: readonly InboundConfig[];
  certificates: readonly CertificateInfo[] | null;
  takenIds: readonly string[];
  onSetCredential: (userId: string) => void;
}

const PROTOCOLS: VPNProtocol[] = ['l2tp', 'ikev2', 'wireguard', 'tun'];

export function VPNEditor({ existing, draft, onChange, users, inbounds, certificates, takenIds, onSetCredential }: Props) {
  const set = <K extends keyof VPNDraft>(key: K, value: VPNDraft[K]) => onChange({ ...draft, [key]: value });
  const ipsec = isIPsec(draft.protocol);
  const attachable = attachableInbounds(draft.protocol, inbounds);
  const inboundOptions: SelectOption[] = attachable.map((inbound) => ({
    value: inbound.id!, label: inbound.name || inbound.id!, description: `${inbound.id} · ${inbound.listen || 'no listener'}`,
    disabled: takenIds.includes(inbound.id!),
  }));
  const certificateOptions: SelectOption[] = (certificates ?? []).filter((cert) => cert.has_private_key).map((cert) => ({
    value: cert.id, label: cert.name || cert.id, description: cert.domains.join(', '),
  }));
  const userOptions: SelectOption[] = users.map((user) => ({ value: user.id, label: user.username, description: user.id === user.username ? undefined : user.id }));
  const saved = pskSaved(draft, existing);
  const setRow = (index: number, patch: Partial<VPNDraft['users'][number]>) =>
    set('users', draft.users.map((row, at) => (at === index ? { ...row, ...patch } : row)));
  const addRow = () => set('users', [...draft.users, {
    userId: '', addresses: ipsec ? suggestAddress(draft.pool, draft.users.map((row) => row.addresses)) : '',
  }]);

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend="Service">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label="Protocol">
            <SegmentedControl label="Protocol" size="sm" value={draft.protocol} onValueChange={(value) => onChange(withProtocol(draft, value as VPNProtocol))}
              items={PROTOCOLS.map((protocol) => ({ value: protocol, children: PROTOCOL_LABEL[protocol] }))} />
          </Field>
          {ipsec ? (
            <Field label="ID" required={!existing} description={existing ? 'Fixed after creation.' : 'Also the inbound ID users are assigned to.'}>
              <Input value={draft.id} disabled={!!existing} autoComplete="off" spellCheck={false} fullWidth
                onChange={(event) => set('id', event.currentTarget.value)} />
            </Field>
          ) : (
            <Field label="Native inbound" required description="The service uses the user inbound with this ID.">
              {existing
                ? <Input value={draft.id} disabled fullWidth />
                : attachable.length
                  ? <Select options={inboundOptions} value={draft.id || null} placeholder="Choose an inbound…" aria-label="Native inbound" fullWidth
                      onChange={(value) => set('id', value ?? '')} />
                  : <InlineMessage variant="info">No native {PROTOCOL_LABEL[draft.protocol]} user inbound exists. Add one on the Inbounds page first.</InlineMessage>}
            </Field>
          )}
          <Field label="Enabled" orientation="horizontal">
            <Switch checked={draft.enabled} aria-label="Service enabled" onCheckedChange={(enabled) => set('enabled', enabled)} />
          </Field>
        </div>
      </Fieldset>

      {ipsec && (
        <Fieldset legend="Network">
          <FormGrid columns={2}>
            <Field label="Listen" required description="IPv4 address on this host.">
              <Input value={draft.listen} placeholder="203.0.113.10" spellCheck={false} fullWidth onChange={(event) => set('listen', event.currentTarget.value)} />
            </Field>
            <Field label="Client pool" required description="Gateway address and prefix.">
              <Input value={draft.pool} placeholder="10.10.0.1/24" spellCheck={false} fullWidth onChange={(event) => set('pool', event.currentTarget.value)} />
            </Field>
            <Field label="MTU" optional description="576–9000. Empty uses the default.">
              <Input value={draft.mtu} inputMode="numeric" placeholder={draft.protocol === 'l2tp' ? '1280' : '1400'} fullWidth
                onChange={(event) => set('mtu', event.currentTarget.value)} />
            </Field>
            <Field label="DNS servers" optional description="Up to two IPv4 addresses.">
              <TagInput value={draft.dns} onChange={(tokens) => set('dns', tokens)} max={2} aria-label="DNS servers" placeholder="Add…" />
            </Field>
          </FormGrid>
        </Fieldset>
      )}

      {ipsec && (
        <Fieldset legend="Authentication">
          <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
            <Field label="Local ID" required description="The identity this server presents.">
              <Input value={draft.localId} placeholder="vpn.example.com" spellCheck={false} fullWidth onChange={(event) => set('localId', event.currentTarget.value)} />
            </Field>
            {draft.protocol === 'l2tp' ? (
              <Field label={<Row gap="var(--stratum-space-4)" wrap={false}><span>Pre-shared key</span>
                {saved ? <Badge size="xs" variant="success">Saved</Badge> : <Badge size="xs" variant="warning">Required</Badge>}</Row>}
                description={saved ? 'Leave empty to keep the saved key.' : 'Shared by every client of this service.'}>
                <PasswordInput value={draft.psk} autoComplete="new-password" fullWidth placeholder={saved ? 'Unchanged' : undefined}
                  generate revealOnGenerate onChange={(event) => set('psk', event.currentTarget.value)} />
              </Field>
            ) : (
              <>
                <Field label="Method">
                  <SegmentedControl label="Authentication method" size="sm" value={draft.auth} onValueChange={(value) => set('auth', value as VPNDraft['auth'])}
                    items={[{ value: 'eap-mschapv2', children: 'Certificate + password' }, { value: 'psk', children: 'Per-user key' }]} />
                </Field>
                {draft.auth === 'eap-mschapv2' ? (
                  <Field label="Server certificate" required description="Needs its private key.">
                    {certificates === null
                      ? <InlineMessage variant="warning">Certificates were not read.</InlineMessage>
                      : certificateOptions.length
                        ? <Select options={certificateOptions} value={draft.certificateId || null} placeholder="Choose a certificate…" aria-label="Server certificate" fullWidth
                            onChange={(value) => set('certificateId', value ?? '')} />
                        : <InlineMessage variant="info">No certificate with a private key. Add one on the Certificates page.</InlineMessage>}
                  </Field>
                ) : (
                  <InlineMessage variant="info">Each user's IKEv2 password is used as their key.</InlineMessage>
                )}
              </>
            )}
          </div>
        </Fieldset>
      )}

      <Fieldset legend="Users">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          {draft.users.length === 0 && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>No users yet.</span>}
          {draft.users.map((row, index) => {
            const user = users.find((item) => item.id === row.userId);
            const state = row.userId ? credentialState(user, draft.protocol) : null;
            return (
              <div key={index} style={{ display: 'grid', gap: 'var(--stratum-space-3)' }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'minmax(8rem, 1fr) minmax(8rem, 1.4fr) auto', gap: 'var(--stratum-space-4)', alignItems: 'center' }}>
                  <Select size="sm" options={userOptions} value={row.userId || null} placeholder="User…" aria-label={`User ${index + 1}`} fullWidth
                    onChange={(value) => setRow(index, { userId: value ?? '' })} />
                  <Input size="sm" value={row.addresses} spellCheck={false} fullWidth aria-label={`Addresses for user ${index + 1}`}
                    placeholder={ipsec ? '10.10.0.2' : '10.8.0.2/32'} onChange={(event) => setRow(index, { addresses: event.currentTarget.value })} />
                  <Button type="button" size="sm" variant="ghost" iconOnly icon={<IconTrash />} aria-label={`Remove user ${index + 1}`}
                    onClick={() => set('users', draft.users.filter((_, at) => at !== index))} />
                </div>
                {state && state !== 'saved' && (
                  <Row gap="var(--stratum-space-4)">
                    <Badge size="xs" variant={state === 'disabled' ? 'neutral' : 'warning'}>
                      {state === 'disabled' ? `${PROTOCOL_LABEL[draft.protocol]} login off` : `No ${CREDENTIAL_LABEL[draft.protocol].toLowerCase()}`}
                    </Badge>
                    <Button type="button" size="xs" variant="ghost" onClick={() => onSetCredential(row.userId)}>Set credential</Button>
                  </Row>
                )}
              </div>
            );
          })}
          <Row gap="var(--stratum-space-4)">
            <Button type="button" size="sm" variant="default" icon={<IconPlus />} disabled={draft.protocol === 'tun' && draft.users.length >= 1 || !users.length}
              onClick={addRow}>Add user</Button>
            <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
              {ipsec ? 'One address from the pool per user.' : draft.protocol === 'wireguard' ? 'Allowed source networks per user.' : 'One dedicated user.'}
            </span>
          </Row>
        </div>
      </Fieldset>
    </div>
  );
}
