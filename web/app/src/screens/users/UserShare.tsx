import { useState, type FormEvent } from 'react';
import { Button, Code, CopyButton, Field, FormActions, FormGrid, InlineMessage, Input, SegmentedControl, Select } from '@stratum/ui';
import { getUserShare, type ManagedInbound, type PublicUser } from '../../api/users';
import { describeFailure } from '../../api/errors';
import { QrCode } from '../../components/QrCode';
import { useT } from '../../i18n';

/** Port of a `host:port` / `[v6]:port` listen address, or null. */
function listenPort(listen: string | undefined): number | null {
  const match = listen?.match(/:(\d{1,5})$/);
  return match ? Number(match[1]) : null;
}

export function UserShare({ user, inbounds }: { user: PublicUser; inbounds: ManagedInbound[] }) {
  const { t } = useT();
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
    if (!inbound) return setError(t('users.share.err.inbound'));
    if (!host.trim()) return setError(t('users.share.err.host'));
    if (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535) return setError(t('users.share.err.port'));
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

  if (!own.length) return <InlineMessage variant="info">{t('users.share.noInbound')}</InlineMessage>;
  return (
    <form onSubmit={reveal} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      <Field label={t('users.share.inbound')}>
        <Select aria-label={t('users.share.inboundLabel')} fullWidth value={inboundId} options={own.map((item) => ({ value: item.id, label: item.name || item.id, description: item.protocol }))}
          onChange={(value) => { setInboundId(value ?? ''); setPort(String(listenPort(own.find((item) => item.id === value)?.listen) ?? '')); setShare(null); }} />
      </Field>
      <FormGrid columns={2}>
        <Field label={t('users.share.host')} description={t('users.share.hostHelp')}>
          <Input value={host} fullWidth spellCheck={false} onChange={(event) => { setHost(event.currentTarget.value); setShare(null); }} />
        </Field>
        <Field label={t('users.share.port')}>
          <Input value={port} fullWidth inputMode="numeric" onChange={(event) => { setPort(event.currentTarget.value); setShare(null); }} />
        </Field>
      </FormGrid>
      <SegmentedControl label={t('users.share.format')} value={format} onValueChange={(value) => { setFormat(value as typeof format); setShare(null); }}
        items={[{ value: 'url', children: t('users.share.link') }, { value: 'client-json', children: t('users.share.config') }]} />
      <FormActions>
        <Button type="submit" variant="primary" loading={loading}>{format === 'url' ? t('users.share.showLink') : t('users.share.showConfig')}</Button>
      </FormActions>
      {error && <InlineMessage variant="danger" role="alert">{error}</InlineMessage>}
      {share && <>
        <InlineMessage variant="warning">{t('users.share.secret')}</InlineMessage>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: 'var(--stratum-space-4)' }}>
            <Code variant="subtle" style={{ display: "block", padding: "var(--stratum-space-4)", flex: 1, minInlineSize: 0, wordBreak: 'break-all', whiteSpace: 'pre-wrap', maxBlockSize: '16rem', overflow: 'auto' }}>{share}</Code>
            <CopyButton value={share} size="sm" variant="ghost" aria-label={t('users.share.copy')} />
          </div>
          {format === 'url' && <QrCode value={share} label={t('users.share.qr', { name: user.username })} />}
        </div>
      </>}
    </form>
  );
}
