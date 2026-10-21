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

interface Props {
  existing: InboundConfig | null;
  draft: InboundDraft;
  onChange: (draft: InboundDraft) => void;
  protocols: InboundProtocol[];
  certificates: CertificateInfo[] | null;
  peers: PeerConfig[] | null;
  profiles: XrayProfile[] | null;
}

const blockLabels = [
  { value: 'settings', label: 'Protocol settings' },
  { value: 'transport', label: 'Transport' },
  { value: 'sniffing', label: 'Sniffing' },
] as const;

export function InboundEditor({ existing, draft, onChange, protocols, certificates, peers, profiles }: Props) {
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
    ...(existing ? [{ value: 'keep', children: 'Keep saved' }] : []),
    ...(availableForm ? [{ value: 'form', children: existing ? 'Replace (form)' : 'Form' }] : []),
    { value: 'json', children: existing ? 'Replace JSON' : 'Native JSON' },
  ];
  const certificateOptions: SelectOption[] = [
    { value: '@none', label: 'No managed certificate' },
    ...(certificates ?? []).filter((cert) => cert.has_private_key).map((cert) => ({
      value: cert.id, label: cert.name, description: cert.domains.join(', '),
    })),
  ];
  if (draft.certificateID && !certificateOptions.some((item) => item.value === draft.certificateID)) {
    certificateOptions.push({ value: draft.certificateID, label: draft.certificateID + ' (unavailable)', disabled: true });
  }
  const exitOptions: SelectOption[] = [
    { value: '@direct', label: 'Direct', description: 'Native Xray TCP and UDP' },
    ...(peers ?? []).filter((peer) => peer.enabled && peer.direction !== 'inbound'
      && profiles?.some((profile) => profile.id === peer.xray_profile_id && profile.kind === 'vless')).map((peer) => ({
      value: peer.name, label: peer.display_name || peer.name, description: peer.node_id,
    })),
  ];
  if (draft.exitPeer && !exitOptions.some((item) => item.value === draft.exitPeer)) {
    exitOptions.push({ value: draft.exitPeer, label: draft.exitPeer + ' (currently configured)', disabled: true });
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
      <Field label="Name"><Input value={draft.name} onValueChange={(value) => set('name', value)} fullWidth readOnly={legacy} placeholder="Office proxy" maxLength={128} /></Field>
      <Field label="Inbound ID" required description={existing ? 'Permanent identity' : undefined}>
        <Input value={draft.id} onValueChange={(value) => set('id', value)} fullWidth readOnly={Boolean(existing)} placeholder="office-proxy" maxLength={64} />
      </Field>
    </FormGrid>
    {!existing && <Field label="Purpose" required group>
      <SegmentedControl label="Inbound purpose" value={draft.purpose} fullWidth
        items={[{ value: 'user', children: 'Client proxy' }, { value: 'node', children: 'Node interconnect' }]}
        onValueChange={(value) => {
          const kind = value === 'node' ? 'vless' : 'socks';
          const reset = newInboundDraft(null, protocols.find((item) => item.name === kind));
          onChange({ ...reset, id: draft.id, name: draft.name, purpose: value as 'user' | 'node',
            listen: draft.listen, security: value === 'node' ? 'tls' : reset.security });
        }} />
    </Field>}
    {existing && <Row><Badge variant={isNode ? 'accent' : 'neutral'} size="sm">{isNode ? 'Node interconnect' : 'Client proxy'}</Badge>
      {legacy && <Badge size="sm" variant="neutral">Managed profile</Badge>}</Row>}
    <ProtocolPicker protocols={(isNode ? protocols.filter((item) => item.name === 'vless') : protocols).map((item) => ({
      id: item.name, label: item.label,
    }))} value={draft.protocol} onChange={(value) => {
      const selected = protocols.find((item) => item.name === value);
      if (selected) onChange(selectInboundProtocol(draft, selected));
    }} disabled={legacy || isNode} showFields={false} showDescription={false} required />
    {descriptor?.listen_required !== false && <Field label="Listen address" required>
      <AddressInput value={draft.listen} onChange={(value) => set('listen', value)} accept={['hostport']} placeholder="127.0.0.1:1080" fullWidth />
    </Field>}
    {!isNode && <Field label="Exit" description={draft.exitPeer ? 'Mesh exits carry TCP only. UDP is not forwarded through the mesh.' : undefined}>
      <Combobox value={draft.exitPeer || '@direct'} onChange={(value) => set('exitPeer', value === '@direct' ? '' : value ?? '')}
        options={legacy ? exitOptions.filter((option) => option.value !== '@direct') : exitOptions} fullWidth
        aria-label="Inbound exit" placeholder="Select an exit" />
    </Field>}
    {canManage && <Field label="User accounts" orientation="horizontal"
      description={managed ? 'Accounts come from the Users page.' : 'Off: accounts are written into this inbound.'}>
      <Switch checked={managed} aria-label="Accept accounts from the Users page" onCheckedChange={(value) => onChange({
        ...draft, managedUsers: value,
        // Managed settings are generated from the form; JSON must not carry accounts.
        settingsMode: value && existing ? 'form' : draft.settingsMode,
        method: value || !isSS2022(draft.method) ? draft.method : 'chacha20-ietf-poly1305',
      })} />
    </Field>}

    {isNode ? <>
      <InlineMessage variant="info">Only admitted peers can use this listener. Credentials and node routing are managed by X-Tier.</InlineMessage>
      <Field label="Security" group><SegmentedControl label="Node transport security" value={draft.security} fullWidth
        items={[{ value: 'tls', children: 'TLS' }, { value: 'none', children: 'Private plaintext' }]}
        onValueChange={(value) => set('security', value as 'tls' | 'none')} /></Field>
      {draft.security === 'tls' && <Field label="Server certificate" required>
        <Combobox value={draft.certificateID || '@none'} onChange={(value) => set('certificateID', value === '@none' ? '' : value ?? '')}
          options={certificateOptions} aria-label="Inbound server certificate" fullWidth />
      </Field>}
      {draft.security === 'none' && <InlineMessage variant="warning">Plaintext VLESS is for private, protected networks only.</InlineMessage>}
    </> : legacy ? <InlineMessage variant="info">
      Authentication remains in profile {existing?.xray_profile_id || 'not set'}. This edit preserves its saved configuration.
    </InlineMessage> : <>
      {existing && <InlineMessage variant="info">Saved configuration is write-only. Keep each block unless you intend to replace it.</InlineMessage>}
      {descriptor?.note && <InlineMessage variant="info">{descriptor.note}</InlineMessage>}
      <Tabs defaultValue="settings" variant="underline" keepMounted>
        <TabList aria-label="Inbound configuration">
          {blockLabels.map((item) => <Tab key={item.value} value={item.value}>{item.label}</Tab>)}
        </TabList>
        <TabPanel value="settings">
          <Fieldset legend="Protocol settings" variant="plain">
            <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
              <SegmentedControl label="Protocol settings source" value={draft.settingsMode} fullWidth items={choices(structured)} onValueChange={setSettingsMode} />
              {draft.settingsMode === 'keep' ? <InlineMessage variant="info">
                {existing?.native?.settings_configured ? 'Saved settings and credentials are kept.' : 'No saved protocol settings.'}
              </InlineMessage> : <>
                {existing && <InlineMessage variant="warning">This replaces the entire settings block. Enter all accounts and credentials to keep.</InlineMessage>}
                {draft.settingsMode === 'json' ? <Field label="Settings JSON" required description="The complete native Xray settings object, including credentials.">
                  <Textarea value={draft.settingsJSON} onValueChange={(value) => set('settingsJSON', value)} monospace fullWidth minRows={10} maxLength={131072}
                    spellCheck={false} autoComplete="off" />
                </Field> : <>
                  {managed && <InlineMessage variant="info">Each enabled user bound to this inbound is added automatically.</InlineMessage>}
                  {passwordAccounts && !managed && <Switch checked={draft.authenticate} onCheckedChange={(value) => set('authenticate', value)}>Require authentication</Switch>}
                  {passwordAccounts && !managed && !draft.authenticate && <InlineMessage variant="warning">Anyone who can reach this listener can use it. Bind it only on a trusted interface.</InlineMessage>}
                  {['socks', 'mixed', 'shadowsocks'].includes(draft.protocol) && <Switch checked={draft.udp} onCheckedChange={(value) => set('udp', value)}>Enable UDP</Switch>}
                  {draft.protocol === 'shadowsocks' && <Field label="Encryption method" required>
                    <Combobox fullWidth aria-label="Shadowsocks method" value={draft.method} onChange={(value) => set('method', value ?? '')}
                      options={ssMethods.map((value) => ({ value, label: value }))} />
                  </Field>}
                  {draft.protocol === 'shadowsocks' && managed && isSS2022(draft.method) && <Field label="Server key" required
                    description={`Base64, ${draft.method === '2022-blake3-aes-128-gcm' ? 16 : 32} bytes. Users get their own keys.`}>
                    <PasswordInput value={draft.serverKey} onValueChange={(value) => set('serverKey', value)} generateValue={serverKey}
                      onGenerate={(value) => set('serverKey', value)} generateLabel="Generate key" revealOnGenerate autoComplete="off" fullWidth />
                  </Field>}
                  {usesAuth && draft.accounts.map((account, index) => <Fieldset key={index} legend={nativeAccounts ? 'Account ' + (index + 1) : 'Authentication'} variant="card" size="sm">
                    <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
                      {passwordAccounts ? <Field label="Username" required><Input value={account.username} onValueChange={(value) => updateAccount(index, 'username', value)} autoComplete="off" fullWidth /></Field>
                        : nativeAccounts && <Field label="Account label"><Input value={account.email} onValueChange={(value) => updateAccount(index, 'email', value)} fullWidth placeholder="Optional" /></Field>}
                      <Field label={uuidAccounts ? 'UUID' : 'Password'} required>
                        <PasswordInput value={account.secret} onValueChange={(value) => updateAccount(index, 'secret', value)}
                          onGenerate={(value) => updateAccount(index, 'secret', value)} generateValue={uuidAccounts ? () => crypto.randomUUID() : undefined}
                          generateLabel={uuidAccounts ? 'Generate UUID' : 'Generate password'} revealLabel={uuidAccounts ? 'Show UUID' : 'Show password'}
                          revealOnGenerate={false} autoComplete="new-password" fullWidth />
                      </Field>
                      {nativeAccounts && draft.accounts.length > 1 && <Button type="button" variant="ghost" size="sm" icon={<IconTrash />}
                        onClick={() => set('accounts', draft.accounts.filter((_, at) => at !== index))}>Remove account</Button>}
                    </div>
                  </Fieldset>)}
                  {nativeAccounts && usesAuth && <Button type="button" variant="subtle" size="sm" icon={<IconPlus />}
                    onClick={() => set('accounts', [...draft.accounts, blankAccount()])}>Add account</Button>}
                </>}
              </>}
            </div>
          </Fieldset>
        </TabPanel>
        <TabPanel value="transport">
          <Fieldset legend="Transport settings" variant="plain">
            <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
              <SegmentedControl label="Transport settings source" value={draft.streamMode} fullWidth
                items={[...choices(!['hysteria', 'wireguard', 'tun'].includes(draft.protocol)), ...(!existing ? [{ value: 'keep', children: 'Default' }] : [])]} onValueChange={setStreamMode} />
              {draft.streamMode === 'keep' ? <InlineMessage variant="info">{existing ? 'Saved transport settings are kept.' : 'Use the protocol default transport.'}</InlineMessage>
                : draft.streamMode === 'json' ? <>
                  {existing && <InlineMessage variant="warning">Enter the complete replacement transport block.</InlineMessage>}
                  <Field label="Stream settings JSON" description="Use a managed certificate below for TLS. Private keys and local file paths do not belong in this block.">
                    <Textarea value={draft.streamJSON} onValueChange={(value) => set('streamJSON', value)} monospace fullWidth minRows={9} maxLength={131072} autoComplete="off" spellCheck={false} />
                  </Field>
                </> : <>
                  <Field label="Transport"><Combobox aria-label="Xray transport" value={draft.network} onChange={(value) => set('network', value ?? 'tcp')} fullWidth
                    options={[{ value: 'tcp', label: 'TCP' }, { value: 'ws', label: 'WebSocket' }, { value: 'grpc', label: 'gRPC' }]} /></Field>
                  {draft.network === 'ws' && <Field label="WebSocket path"><Input value={draft.transportPath} onValueChange={(value) => set('transportPath', value)} fullWidth /></Field>}
                  {draft.network === 'grpc' && <Field label="gRPC service name"><Input value={draft.serviceName} onValueChange={(value) => set('serviceName', value)} fullWidth /></Field>}
                  <Field label="Security" group><SegmentedControl label="Client transport security" value={draft.security} fullWidth
                    items={[{ value: 'none', children: 'None' }, { value: 'tls', children: 'TLS' }]} onValueChange={(value) => set('security', value as 'none' | 'tls')} /></Field>
                </>}
              <Field label="TLS certificate"><Combobox value={draft.certificateID || '@none'} onChange={(value) => set('certificateID', value === '@none' ? '' : value ?? '')}
                options={certificateOptions} aria-label="Inbound server certificate" fullWidth /></Field>
            </div>
          </Fieldset>
        </TabPanel>
        <TabPanel value="sniffing">
          <Fieldset legend="Traffic sniffing" variant="plain">
            <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
              <SegmentedControl label="Sniffing settings source" value={draft.sniffingMode} fullWidth
                items={[{ value: 'keep', children: existing ? 'Keep saved' : 'Off' }, { value: 'json', children: existing ? 'Replace JSON' : 'Native JSON' }]}
                onValueChange={(value) => set('sniffingMode', value as 'keep' | 'json')} />
              {draft.sniffingMode === 'keep' ? <InlineMessage variant="info">{existing ? 'Saved sniffing settings are kept.' : 'Sniffing is off by default.'}</InlineMessage>
                : <Field label="Sniffing JSON" description="This replaces the complete sniffing block. Use {} to clear it.">
                  <Textarea value={draft.sniffingJSON} onValueChange={(value) => set('sniffingJSON', value)} monospace fullWidth minRows={8} maxLength={131072} autoComplete="off" spellCheck={false} />
                </Field>}
            </div>
          </Fieldset>
        </TabPanel>
      </Tabs>
    </>}
  </div>;
}
