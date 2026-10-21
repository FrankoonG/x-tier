import { useState, type FormEvent } from 'react';
import { Button, Code, CopyButton, Field, FormActions, FormGrid, InlineMessage, Input, SegmentedControl, Select } from '@stratum/ui';
import { getUserShare, type ManagedInbound, type PublicUser } from '../../api/users';
import { describeFailure } from '../../api/errors';
import { QrCode } from '../../components/QrCode';

/** Port of a `host:port` / `[v6]:port` listen address, or null. */
function listenPort(listen: string | undefined): number | null {
  const match = listen?.match(/:(\d{1,5})$/);
  return match ? Number(match[1]) : null;
}

export function UserShare({ user, inbounds }: { user: PublicUser; inbounds: ManagedInbound[] }) {
  const own = inbounds.filter((inbound) => user.inbound_ids.includes(inbound.id));
  const [inboundId, setInboundId] = useState(own[0]?.id ?? '');
  const inbound = own.find((item) => item.id === inboundId);
  const [host, setHost] = useState(window.location.hostname);
  const [port, setPort] = useState(String(listenPort(own[0]?.listen) ?? ''));
  const [format, setFormat] = useState<'url' | 'client-json'>('url');
  const [share, setShare] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const reveal = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setShare(null);
    const portNumber = Number(port);
    if (!inbound) return setError('Choose an inbound.');
    if (!host.trim()) return setError('Enter the address clients connect to.');
    if (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535) return setError('Enter a port from 1 to 65535.');
    setLoading(true);
    try {
      const read = await getUserShare({ id: user.id, inbound_id: inbound.id, host: host.trim(), port: portNumber, format, name: user.username });
      setShare(read.share);
    } catch (failure) {
      setError(describeFailure(failure).title);
    } finally {
      setLoading(false);
    }
  };

  if (!own.length) return <InlineMessage variant="info">This user is not bound to an inbound that accepts accounts.</InlineMessage>;
  return (
    <form onSubmit={reveal} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      <Field label="Inbound">
        <Select aria-label="Inbound to share" fullWidth value={inboundId} options={own.map((item) => ({ value: item.id, label: item.name || item.id, description: item.protocol }))}
          onChange={(value) => { setInboundId(value ?? ''); setPort(String(listenPort(own.find((item) => item.id === value)?.listen) ?? '')); setShare(null); }} />
      </Field>
      <FormGrid columns={2}>
        <Field label="Server address" description="What clients connect to.">
          <Input value={host} fullWidth spellCheck={false} onChange={(event) => { setHost(event.currentTarget.value); setShare(null); }} />
        </Field>
        <Field label="Port">
          <Input value={port} fullWidth inputMode="numeric" onChange={(event) => { setPort(event.currentTarget.value); setShare(null); }} />
        </Field>
      </FormGrid>
      <SegmentedControl label="Share format" value={format} onValueChange={(value) => { setFormat(value as typeof format); setShare(null); }}
        items={[{ value: 'url', children: 'Link' }, { value: 'client-json', children: 'Client config' }]} />
      <FormActions>
        <Button type="submit" variant="primary" loading={loading}>Show {format === 'url' ? 'link' : 'config'}</Button>
      </FormActions>
      {error && <InlineMessage variant="danger" role="alert">{error}</InlineMessage>}
      {share && <>
        <InlineMessage variant="warning">Contains the password. Share it only with this user.</InlineMessage>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: 'var(--stratum-space-4)' }}>
            <Code variant="subtle" style={{ display: "block", padding: "var(--stratum-space-4)", flex: 1, minInlineSize: 0, wordBreak: 'break-all', whiteSpace: 'pre-wrap', maxBlockSize: '16rem', overflow: 'auto' }}>{share}</Code>
            <CopyButton value={share} size="sm" variant="ghost" aria-label="Copy" />
          </div>
          {format === 'url' && <QrCode value={share} label={`QR code for ${user.username}`} />}
        </div>
      </>}
    </form>
  );
}
