import {
  Badge, Button, Field, Fieldset, FormGrid, IconPlus, IconTrash, InlineMessage, Input, PasswordInput, Row, SegmentedControl,
  Select, Switch, TagInput,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { VPNProtocol, VPNService } from '../../api/vpn';
import type { PublicUser } from '../../api/users';
import type { InboundConfig } from '../../api/types';
import type { CertificateInfo } from '../../api/certificates';
import { useT, type MessageKey } from '../../i18n';
import {
  PROTOCOL_LABEL, attachableInbounds, credentialState, isIPsec, pskSaved, suggestAddress, withProtocol, type VPNDraft,
} from './vpnDraft';

/** The name of the user credential a protocol logs in with. */
export const CREDENTIAL_KEY: Record<VPNProtocol, MessageKey> = {
  l2tp: 'vpn.cred.password',
  ikev2: 'vpn.cred.password',
  wireguard: 'vpn.cred.wireguard',
  tun: 'vpn.cred.tun',
};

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
  const { t } = useT();
  const set = <K extends keyof VPNDraft>(key: K, value: VPNDraft[K]) => onChange({ ...draft, [key]: value });
  const ipsec = isIPsec(draft.protocol);
  const attachable = attachableInbounds(draft.protocol, inbounds);
  const inboundOptions: SelectOption[] = attachable.map((inbound) => ({
    value: inbound.id!, label: inbound.name || inbound.id!, description: `${inbound.id} · ${inbound.listen || '—'}`,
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
      <Fieldset legend={t('vpn.f.service')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <Field label={t('vpn.protocol')}>
            <SegmentedControl label={t('vpn.protocol')} size="sm" value={draft.protocol} onValueChange={(value) => onChange(withProtocol(draft, value as VPNProtocol))}
              items={PROTOCOLS.map((protocol) => ({ value: protocol, children: PROTOCOL_LABEL[protocol] }))} />
          </Field>
          {ipsec ? (
            <Field label={t('net.id')} required={!existing} description={t(existing ? 'net.fixedAfterCreate' : 'vpn.f.idDesc')}>
              <Input value={draft.id} disabled={!!existing} autoComplete="off" spellCheck={false} fullWidth
                onChange={(event) => set('id', event.currentTarget.value)} />
            </Field>
          ) : (
            <Field label={t('vpn.f.native')} required description={t('vpn.f.nativeDesc')}>
              {existing
                ? <Input value={draft.id} disabled fullWidth />
                : attachable.length
                  ? <Select options={inboundOptions} value={draft.id || null} placeholder={t('net.chooseInbound')} aria-label={t('vpn.f.native')} fullWidth
                      onChange={(value) => set('id', value ?? '')} />
                  : <InlineMessage variant="info">{t('vpn.f.noNative', { protocol: PROTOCOL_LABEL[draft.protocol] })}</InlineMessage>}
            </Field>
          )}
          <Field label={t('net.enabled')} orientation="horizontal">
            <Switch checked={draft.enabled} aria-label={t('net.enabled')} onCheckedChange={(enabled) => set('enabled', enabled)} />
          </Field>
        </div>
      </Fieldset>

      {ipsec && (
        <Fieldset legend={t('vpn.f.network')}>
          <FormGrid columns={2}>
            <Field label={t('vpn.col.listen')} required description={t('vpn.f.listenDesc')}>
              <Input value={draft.listen} placeholder="203.0.113.10" spellCheck={false} fullWidth onChange={(event) => set('listen', event.currentTarget.value)} />
            </Field>
            <Field label={t('vpn.f.pool')} required description={t('vpn.f.poolDesc')}>
              <Input value={draft.pool} placeholder="10.10.0.1/24" spellCheck={false} fullWidth onChange={(event) => set('pool', event.currentTarget.value)} />
            </Field>
            <Field label={t('vpn.f.mtu')} optional description={t('vpn.f.mtuDesc')}>
              <Input value={draft.mtu} inputMode="numeric" placeholder={draft.protocol === 'l2tp' ? '1280' : '1400'} fullWidth
                onChange={(event) => set('mtu', event.currentTarget.value)} />
            </Field>
            <Field label={t('vpn.f.dns')} optional description={t('vpn.f.dnsDesc')}>
              <TagInput value={draft.dns} onChange={(tokens) => set('dns', tokens)} max={2} aria-label={t('vpn.f.dns')} placeholder={t('vpn.f.addPlaceholder')} />
            </Field>
          </FormGrid>
        </Fieldset>
      )}

      {ipsec && (
        <Fieldset legend={t('vpn.f.auth')}>
          <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
            <Field label={t('vpn.f.localId')} required description={t('vpn.f.localIdDesc')}>
              <Input value={draft.localId} placeholder="vpn.example.com" spellCheck={false} fullWidth onChange={(event) => set('localId', event.currentTarget.value)} />
            </Field>
            {draft.protocol === 'l2tp' ? (
              <Field label={<Row gap="var(--stratum-space-4)" wrap={false}><span>{t('vpn.f.psk')}</span>
                {saved ? <Badge size="xs" variant="success">{t('net.saved')}</Badge> : <Badge size="xs" variant="warning">{t('net.required')}</Badge>}</Row>}
                description={t(saved ? 'vpn.f.pskKeep' : 'vpn.f.pskDesc')}>
                <PasswordInput value={draft.psk} autoComplete="new-password" fullWidth placeholder={saved ? t('vpn.f.unchanged') : undefined}
                  generate revealOnGenerate onChange={(event) => set('psk', event.currentTarget.value)} />
              </Field>
            ) : (
              <>
                <Field label={t('vpn.f.method')}>
                  <SegmentedControl label={t('vpn.f.method')} size="sm" value={draft.auth} onValueChange={(value) => set('auth', value as VPNDraft['auth'])}
                    items={[{ value: 'eap-mschapv2', children: t('vpn.f.methodCert') }, { value: 'psk', children: t('vpn.f.methodPsk') }]} />
                </Field>
                {draft.auth === 'eap-mschapv2' ? (
                  <Field label={t('vpn.f.cert')} required description={t('vpn.f.certDesc')}>
                    {certificates === null
                      ? <InlineMessage variant="warning">{t('vpn.f.certNotRead')}</InlineMessage>
                      : certificateOptions.length
                        ? <Select options={certificateOptions} value={draft.certificateId || null} placeholder={t('vpn.f.chooseCert')} aria-label={t('vpn.f.cert')} fullWidth
                            onChange={(value) => set('certificateId', value ?? '')} />
                        : <InlineMessage variant="info">{t('vpn.f.noCert')}</InlineMessage>}
                  </Field>
                ) : (
                  <InlineMessage variant="info">{t('vpn.f.pskPerUser')}</InlineMessage>
                )}
              </>
            )}
          </div>
        </Fieldset>
      )}

      <Fieldset legend={t('vpn.col.users')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          {draft.users.length === 0 && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>{t('vpn.f.noUsers')}</span>}
          {draft.users.map((row, index) => {
            const user = users.find((item) => item.id === row.userId);
            const state = row.userId ? credentialState(user, draft.protocol) : null;
            const n = index + 1;
            return (
              <div key={index} style={{ display: 'grid', gap: 'var(--stratum-space-3)' }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'minmax(7rem, 1fr) minmax(7rem, 1.4fr) auto', gap: 'var(--stratum-space-4)', alignItems: 'center' }}>
                  <Select size="sm" options={userOptions} value={row.userId || null} placeholder={t('vpn.f.userPlaceholder')} aria-label={t('vpn.f.userAria', { n })} fullWidth
                    onChange={(value) => setRow(index, { userId: value ?? '' })} />
                  <Input size="sm" value={row.addresses} spellCheck={false} fullWidth aria-label={t('vpn.f.addressAria', { n })}
                    placeholder={ipsec ? '10.10.0.2' : '10.8.0.2/32'} onChange={(event) => setRow(index, { addresses: event.currentTarget.value })} />
                  <Button type="button" size="sm" variant="ghost" iconOnly icon={<IconTrash />} aria-label={t('vpn.f.removeAria', { n })}
                    onClick={() => set('users', draft.users.filter((_, at) => at !== index))} />
                </div>
                {state && state !== 'saved' && (
                  <Row gap="var(--stratum-space-4)">
                    <Badge size="xs" variant={state === 'disabled' ? 'neutral' : 'warning'}>
                      {state === 'disabled'
                        ? t('vpn.f.loginOff', { protocol: PROTOCOL_LABEL[draft.protocol] })
                        : t('vpn.f.noCredential', { credential: t(CREDENTIAL_KEY[draft.protocol]).toLowerCase() })}
                    </Badge>
                    <Button type="button" size="xs" variant="ghost" onClick={() => onSetCredential(row.userId)}>{t('vpn.setCredential')}</Button>
                  </Row>
                )}
              </div>
            );
          })}
          <Row gap="var(--stratum-space-4)">
            <Button type="button" size="sm" variant="default" icon={<IconPlus />} disabled={draft.protocol === 'tun' && draft.users.length >= 1 || !users.length}
              onClick={addRow}>{t('vpn.f.addUser')}</Button>
            <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
              {t(ipsec ? 'vpn.f.hintIpsec' : draft.protocol === 'wireguard' ? 'vpn.f.hintWireguard' : 'vpn.f.hintTun')}
            </span>
          </Row>
        </div>
      </Fieldset>
    </div>
  );
}
