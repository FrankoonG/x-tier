import {
  AddressInput, Badge, Button, Combobox, Field, Fieldset, FormGrid, IconPlus, IconTrash,
  InlineMessage, Input, PasswordInput, ProtocolPicker, Row, SegmentedControl, Switch,
  Tab, TabList, TabPanel, Tabs, Textarea,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { CertificateInfo } from '../../api/certificates';
import type { InboundConfig, InboundProtocol, PeerConfig, XrayProfile } from '../../api/types';
import {
  blankAccount, isSS2022, legacyInbound, managedProtocols, newInboundDraft, selectInboundProtocol, structuredProtocols,
  structuredSettings, structuredStream, type BlockMode, type InboundDraft,
} from './inboundDraft';
import { useT, type MessageKey } from '../../i18n';

interface Props {
  existing: InboundConfig | null;
  draft: InboundDraft;
  onChange: (draft: InboundDraft) => void;
  protocols: InboundProtocol[];
  certificates: CertificateInfo[] | null;
  peers: PeerConfig[] | null;
  profiles: XrayProfile[] | null;
}

const blockLabels: readonly { value: string; label: MessageKey }[] = [
  { value: 'settings', label: 'inbounds.block.settings' },
  { value: 'transport', label: 'inbounds.ed.transport' },
  { value: 'sniffing', label: 'inbounds.block.sniffing' },
];

export function InboundEditor({ existing, draft, onChange, protocols, certificates, peers, profiles }: Props) {
  const { t } = useT();
  const set = <K extends keyof InboundDraft>(key: K, value: InboundDraft[K]) => onChange({ ...draft, [key]: value });
  const descriptor = protocols.find((item) => item.name === draft.protocol);
  const legacy = legacyInbound(existing);
  const isNode = draft.purpose === 'node';
  const structured = structuredProtocols.has(draft.protocol);
  const passwordAccounts = ['socks', 'http', 'mixed'].includes(draft.protocol);
  const uuidAccounts = draft.protocol === 'vless' || draft.protocol === 'vmess';
  const nativeAccounts = draft.protocol !== 'shadowsocks' && (passwordAccounts || uuidAccounts || draft.protocol === 'trojan');
  const managed = draft.managedUsers;
  const usesAuth = !managed && (!passwordAccounts || draft.authenticate);
  const canManage = !isNode && !legacy && managedProtocols.has(draft.protocol);
  const ssMethods = ['chacha20-ietf-poly1305', 'aes-128-gcm', 'aes-256-gcm', 'xchacha20-ietf-poly1305',
    ...(managed ? ['2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm'] : [])];
  const serverKey = () => {
    const raw = new Uint8Array(draft.method === '2022-blake3-aes-128-gcm' ? 16 : 32);
    crypto.getRandomValues(raw);
    return btoa(String.fromCharCode(...raw));
  };
  const choices = (availableForm: boolean): { value: string; children: string }[] => [
    ...(existing ? [{ value: 'keep', children: t('inbounds.ed.keepSaved') }] : []),
    ...(availableForm ? [{ value: 'form', children: existing ? t('inbounds.ed.replaceForm') : t('inbounds.ed.form') }] : []),
    { value: 'json', children: existing ? t('inbounds.ed.replaceJson') : t('inbounds.ed.nativeJson') },
  ];
  const certificateOptions: SelectOption[] = [
    { value: '@none', label: t('inbounds.ed.noCertificate') },
    ...(certificates ?? []).filter((cert) => cert.has_private_key).map((cert) => ({
      value: cert.id, label: cert.name, description: cert.domains.join(', '),
    })),
  ];
  if (draft.certificateID && !certificateOptions.some((item) => item.value === draft.certificateID)) {
    certificateOptions.push({ value: draft.certificateID, label: t('inbounds.ed.unavailable', { id: draft.certificateID }), disabled: true });
  }
  const exitOptions: SelectOption[] = [
    { value: '@direct', label: t('inbounds.exit.direct'), description: t('inbounds.ed.directHelp') },
    ...(peers ?? []).filter((peer) => peer.enabled && peer.direction !== 'inbound'
      && profiles?.some((profile) => profile.id === peer.xray_profile_id && profile.kind === 'vless')).map((peer) => ({
      value: peer.name, label: peer.display_name || peer.name, description: peer.node_id,
    })),
  ];
  if (draft.exitPeer && !exitOptions.some((item) => item.value === draft.exitPeer)) {
    exitOptions.push({ value: draft.exitPeer, label: t('inbounds.ed.currentExit', { name: draft.exitPeer }), disabled: true });
  }

  const updateAccount = (index: number, key: 'username' | 'secret' | 'email', value: string) => {
    set('accounts', draft.accounts.map((account, at) => at === index ? { ...account, [key]: value } : account));
  };
  const setSettingsMode = (value: string) => {
    const next = { ...draft, settingsMode: value as BlockMode };
    if (value === 'json' && draft.settingsMode === 'form') next.settingsJSON = JSON.stringify(structuredSettings(draft), null, 2);
    if (value === 'keep') { next.accounts = [blankAccount()]; next.settingsJSON = JSON.stringify(descriptor?.default_settings ?? {}, null, 2); }
    onChange(next);
  };
  const setStreamMode = (value: string) => {
    const next = { ...draft, streamMode: value as BlockMode };
    if (value === 'json' && draft.streamMode === 'form') next.streamJSON = JSON.stringify(structuredStream(draft), null, 2);
    if (value === 'keep') next.streamJSON = JSON.stringify(descriptor?.default_stream_settings ?? {}, null, 2);
    onChange(next);
  };

  return <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
    <FormGrid columns={2}>
      <Field label={t('inbounds.ed.name')}><Input value={draft.name} onValueChange={(value) => set('name', value)} fullWidth readOnly={legacy} placeholder={t('inbounds.ed.namePlaceholder')} maxLength={128} /></Field>
      <Field label={t('inbounds.ed.id')} required description={existing ? t('inbounds.ed.idFixed') : undefined}>
        <Input value={draft.id} onValueChange={(value) => set('id', value)} fullWidth readOnly={Boolean(existing)} placeholder="office-proxy" maxLength={64} />
      </Field>
    </FormGrid>
    {!existing && <Field label={t('inbounds.ed.purpose')} required group>
      <SegmentedControl label={t('inbounds.ed.purposeLabel')} value={draft.purpose} fullWidth
        items={[{ value: 'user', children: t('inbounds.purpose.user') }, { value: 'node', children: t('inbounds.purpose.node') }]}
        onValueChange={(value) => {
          const kind = value === 'node' ? 'vless' : 'socks';
          const reset = newInboundDraft(null, protocols.find((item) => item.name === kind));
          onChange({ ...reset, id: draft.id, name: draft.name, purpose: value as 'user' | 'node',
            listen: draft.listen, security: value === 'node' ? 'tls' : reset.security });
        }} />
    </Field>}
    {existing && <Row><Badge variant={isNode ? 'accent' : 'neutral'} size="sm">{isNode ? t('inbounds.purpose.node') : t('inbounds.purpose.user')}</Badge>
      {legacy && <Badge size="sm" variant="neutral">{t('inbounds.ed.managedProfile')}</Badge>}</Row>}
    <ProtocolPicker protocols={(isNode ? protocols.filter((item) => item.name === 'vless') : protocols).map((item) => ({
      id: item.name, label: item.label,
    }))} value={draft.protocol} onChange={(value) => {
      const selected = protocols.find((item) => item.name === value);
      if (selected) onChange(selectInboundProtocol(draft, selected));
    }} disabled={legacy || isNode} showFields={false} showDescription={false} required />
    {descriptor?.listen_required !== false && <Field label={t('inbounds.col.listen')} required>
      <AddressInput value={draft.listen} onChange={(value) => set('listen', value)} accept={['hostport']} placeholder="127.0.0.1:1080" fullWidth />
    </Field>}
    {!isNode && <Field label={t('inbounds.ed.exit')} description={draft.exitPeer ? t('inbounds.ed.exitTcpOnly') : undefined}>
      <Combobox value={draft.exitPeer || '@direct'} onChange={(value) => set('exitPeer', value === '@direct' ? '' : value ?? '')}
        options={legacy ? exitOptions.filter((option) => option.value !== '@direct') : exitOptions} fullWidth
        aria-label={t('inbounds.ed.exitLabel')} placeholder={t('inbounds.ed.selectExit')} />
    </Field>}
    {canManage && <Field label={t('inbounds.ed.userAccounts')} orientation="horizontal"
      description={managed ? t('inbounds.ed.managedOn') : t('inbounds.ed.managedOff')}>
      <Switch checked={managed} aria-label={t('inbounds.ed.managedLabel')} onCheckedChange={(value) => onChange({
        ...draft, managedUsers: value,
        // Managed settings are generated from the form; JSON must not carry accounts.
        settingsMode: value && existing ? 'form' : draft.settingsMode,
        method: value || !isSS2022(draft.method) ? draft.method : 'chacha20-ietf-poly1305',
      })} />
    </Field>}

    {isNode ? <>
      <InlineMessage variant="info">{t('inbounds.ed.nodeNote')}</InlineMessage>
      <Field label={t('inbounds.ed.security')} group><SegmentedControl label={t('inbounds.ed.nodeSecurity')} value={draft.security} fullWidth
        items={[{ value: 'tls', children: 'TLS' }, { value: 'none', children: t('inbounds.ed.privatePlaintext') }]}
        onValueChange={(value) => set('security', value as 'tls' | 'none')} /></Field>
      {draft.security === 'tls' && <Field label={t('inbounds.ed.serverCertificate')} required>
        <Combobox value={draft.certificateID || '@none'} onChange={(value) => set('certificateID', value === '@none' ? '' : value ?? '')}
          options={certificateOptions} aria-label={t('inbounds.ed.serverCertificateLabel')} fullWidth />
      </Field>}
      {draft.security === 'none' && <InlineMessage variant="warning">{t('inbounds.ed.plaintextWarning')}</InlineMessage>}
    </> : legacy ? <InlineMessage variant="info">
      {t('inbounds.ed.legacyNote', { profile: existing?.xray_profile_id || t('inbounds.notSet') })}
    </InlineMessage> : <>
      {existing && <InlineMessage variant="info">{t('inbounds.ed.writeOnly')}</InlineMessage>}
      {descriptor?.note && <InlineMessage variant="info">{descriptor.note}</InlineMessage>}
      <Tabs defaultValue="settings" variant="underline" keepMounted>
        <TabList aria-label={t('inbounds.ed.configuration')}>
          {blockLabels.map((item) => <Tab key={item.value} value={item.value}>{t(item.label)}</Tab>)}
        </TabList>
        <TabPanel value="settings">
          <Fieldset legend={t('inbounds.block.settings')} variant="plain">
            <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
              <SegmentedControl label={t('inbounds.ed.settingsSource')} value={draft.settingsMode} fullWidth items={choices(structured)} onValueChange={setSettingsMode} />
              {draft.settingsMode === 'keep' ? <InlineMessage variant="info">
                {existing?.native?.settings_configured ? t('inbounds.ed.settingsKept') : t('inbounds.ed.noSavedSettings')}
              </InlineMessage> : <>
                {existing && <InlineMessage variant="warning">{t('inbounds.ed.replaceSettingsWarning')}</InlineMessage>}
                {draft.settingsMode === 'json' ? <Field label={t('inbounds.ed.settingsJson')} required description={t('inbounds.ed.settingsJsonHelp')}>
                  <Textarea value={draft.settingsJSON} onValueChange={(value) => set('settingsJSON', value)} monospace fullWidth minRows={10} maxLength={131072}
                    spellCheck={false} autoComplete="off" />
                </Field> : <>
                  {managed && <InlineMessage variant="info">{t('inbounds.ed.managedNote')}</InlineMessage>}
                  {passwordAccounts && !managed && <Switch checked={draft.authenticate} onCheckedChange={(value) => set('authenticate', value)}>{t('inbounds.ed.requireAuth')}</Switch>}
                  {passwordAccounts && !managed && !draft.authenticate && <InlineMessage variant="warning">{t('inbounds.ed.openWarning')}</InlineMessage>}
                  {['socks', 'mixed', 'shadowsocks'].includes(draft.protocol) && <Switch checked={draft.udp} onCheckedChange={(value) => set('udp', value)}>{t('inbounds.ed.enableUdp')}</Switch>}
                  {draft.protocol === 'shadowsocks' && <Field label={t('inbounds.ed.method')} required>
                    <Combobox fullWidth aria-label={t('inbounds.ed.methodLabel')} value={draft.method} onChange={(value) => set('method', value ?? '')}
                      options={ssMethods.map((value) => ({ value, label: value }))} />
                  </Field>}
                  {draft.protocol === 'shadowsocks' && managed && isSS2022(draft.method) && <Field label={t('inbounds.ed.serverKey')} required
                    description={t('inbounds.ed.serverKeyHelp', { bytes: draft.method === '2022-blake3-aes-128-gcm' ? 16 : 32 })}>
                    <PasswordInput value={draft.serverKey} onValueChange={(value) => set('serverKey', value)} generateValue={serverKey}
                      onGenerate={(value) => set('serverKey', value)} generateLabel={t('inbounds.ed.generateKey')} revealOnGenerate autoComplete="off" fullWidth />
                  </Field>}
                  {usesAuth && draft.accounts.map((account, index) => <Fieldset key={index} legend={nativeAccounts ? t('inbounds.ed.accountN', { n: index + 1 }) : t('inbounds.ed.authentication')} variant="card" size="sm">
                    <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
                      {passwordAccounts ? <Field label={t('inbounds.ed.username')} required><Input value={account.username} onValueChange={(value) => updateAccount(index, 'username', value)} autoComplete="off" fullWidth /></Field>
                        : nativeAccounts && <Field label={t('inbounds.ed.accountLabel')}><Input value={account.email} onValueChange={(value) => updateAccount(index, 'email', value)} fullWidth placeholder={t('inbounds.ed.optional')} /></Field>}
                      <Field label={uuidAccounts ? 'UUID' : t('inbounds.ed.password')} required>
                        <PasswordInput value={account.secret} onValueChange={(value) => updateAccount(index, 'secret', value)}
                          onGenerate={(value) => updateAccount(index, 'secret', value)} generateValue={uuidAccounts ? () => crypto.randomUUID() : undefined}
                          generateLabel={uuidAccounts ? t('profiles.generateUuid') : t('profiles.generatePassword')} revealLabel={uuidAccounts ? t('profiles.showUuid') : t('profiles.showPassword')}
                          revealOnGenerate={false} autoComplete="new-password" fullWidth />
                      </Field>
                      {nativeAccounts && draft.accounts.length > 1 && <Button type="button" variant="ghost" size="sm" icon={<IconTrash />}
                        onClick={() => set('accounts', draft.accounts.filter((_, at) => at !== index))}>{t('inbounds.ed.removeAccount')}</Button>}
                    </div>
                  </Fieldset>)}
                  {nativeAccounts && usesAuth && <Button type="button" variant="subtle" size="sm" icon={<IconPlus />}
                    onClick={() => set('accounts', [...draft.accounts, blankAccount()])}>{t('inbounds.ed.addAccount')}</Button>}
                </>}
              </>}
            </div>
          </Fieldset>
        </TabPanel>
        <TabPanel value="transport">
          <Fieldset legend={t('inbounds.block.transportSettings')} variant="plain">
            <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
              <SegmentedControl label={t('inbounds.ed.transportSource')} value={draft.streamMode} fullWidth
                items={[...choices(!['hysteria', 'wireguard', 'tun'].includes(draft.protocol)), ...(!existing ? [{ value: 'keep', children: t('inbounds.ed.default') }] : [])]} onValueChange={setStreamMode} />
              {draft.streamMode === 'keep' ? <InlineMessage variant="info">{existing ? t('inbounds.ed.transportKept') : t('inbounds.ed.transportDefault')}</InlineMessage>
                : draft.streamMode === 'json' ? <>
                  {existing && <InlineMessage variant="warning">{t('inbounds.ed.transportReplaceWarning')}</InlineMessage>}
                  <Field label={t('inbounds.ed.streamJson')} description={t('inbounds.ed.streamJsonHelp')}>
                    <Textarea value={draft.streamJSON} onValueChange={(value) => set('streamJSON', value)} monospace fullWidth minRows={9} maxLength={131072} autoComplete="off" spellCheck={false} />
                  </Field>
                </> : <>
                  <Field label={t('inbounds.ed.transport')}><Combobox aria-label={t('inbounds.ed.xrayTransport')} value={draft.network} onChange={(value) => set('network', value ?? 'tcp')} fullWidth
                    options={[{ value: 'tcp', label: 'TCP' }, { value: 'ws', label: 'WebSocket' }, { value: 'grpc', label: 'gRPC' }]} /></Field>
                  {draft.network === 'ws' && <Field label={t('inbounds.ed.wsPath')}><Input value={draft.transportPath} onValueChange={(value) => set('transportPath', value)} fullWidth /></Field>}
                  {draft.network === 'grpc' && <Field label={t('inbounds.ed.grpcService')}><Input value={draft.serviceName} onValueChange={(value) => set('serviceName', value)} fullWidth /></Field>}
                  <Field label={t('inbounds.ed.security')} group><SegmentedControl label={t('inbounds.ed.clientSecurity')} value={draft.security} fullWidth
                    items={[{ value: 'none', children: t('inbounds.ed.none') }, { value: 'tls', children: 'TLS' }]} onValueChange={(value) => set('security', value as 'none' | 'tls')} /></Field>
                </>}
              <Field label={t('inbounds.ed.tlsCertificate')}><Combobox value={draft.certificateID || '@none'} onChange={(value) => set('certificateID', value === '@none' ? '' : value ?? '')}
                options={certificateOptions} aria-label={t('inbounds.ed.serverCertificateLabel')} fullWidth /></Field>
            </div>
          </Fieldset>
        </TabPanel>
        <TabPanel value="sniffing">
          <Fieldset legend={t('inbounds.ed.sniffing')} variant="plain">
            <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
              <SegmentedControl label={t('inbounds.ed.sniffingSource')} value={draft.sniffingMode} fullWidth
                items={[{ value: 'keep', children: existing ? t('inbounds.ed.keepSaved') : t('inbounds.ed.off') }, { value: 'json', children: existing ? t('inbounds.ed.replaceJson') : t('inbounds.ed.nativeJson') }]}
                onValueChange={(value) => set('sniffingMode', value as 'keep' | 'json')} />
              {draft.sniffingMode === 'keep' ? <InlineMessage variant="info">{existing ? t('inbounds.ed.sniffingKept') : t('inbounds.ed.sniffingOff')}</InlineMessage>
                : <Field label={t('inbounds.ed.sniffingJson')} description={t('inbounds.ed.sniffingJsonHelp')}>
                  <Textarea value={draft.sniffingJSON} onValueChange={(value) => set('sniffingJSON', value)} monospace fullWidth minRows={8} maxLength={131072} autoComplete="off" spellCheck={false} />
                </Field>}
            </div>
          </Fieldset>
        </TabPanel>
      </Tabs>
    </>}
  </div>;
}
