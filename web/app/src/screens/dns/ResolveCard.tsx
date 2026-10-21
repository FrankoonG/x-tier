import { useState, type FormEvent } from 'react';
import { Badge, Button, Card, CardBody, CardHeader, Code, InlineMessage, Input, Row } from '@stratum/ui';
import { resolveHost, type DNSResolveResponse } from '../../api/dns';
import { describeFailure, type FailureView } from '../../api/errors';
import { FailureNotice } from '../../components/FailureNotice';
import { Muted } from '../rules/Facts';
import { useT, type MessageKey } from '../../i18n';

const RESOLVE_FAILURE: Record<string, MessageKey> = {
  'dns.host_invalid': 'dns.resolve.fail.host',
  'dns.lookup_failed': 'dns.resolve.fail.lookup',
  'config.compile_failed': 'dns.resolve.fail.compile',
};

export function ResolveCard() {
  const { t } = useT();
  const [host, setHost] = useState('');
  const [result, setResult] = useState<DNSResolveResponse | null>(null);
  const [failure, setFailure] = useState<FailureView | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const run = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const name = host.trim();
    if (!name) {
      setFormError(t('dns.resolve.enterHost'));
      return;
    }
    setFormError(null);
    setFailure(null);
    setRunning(true);
    try {
      setResult(await resolveHost(name));
    } catch (error) {
      setResult(null);
      setFailure(describeFailure(error));
    } finally {
      setRunning(false);
    }
  };

  return (
    <Card variant="outlined" padding="none">
      <CardHeader title={t('dns.resolve.title')} headingLevel={2} padding="sm" description={t('dns.resolve.description')} />
      <CardBody padding="sm">
        <form onSubmit={run} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto', gap: 'var(--stratum-space-4)' }}>
            <Input value={host} placeholder="example.com" spellCheck={false} autoComplete="off" fullWidth aria-label={t('dns.resolve.hostLabel')}
              onChange={(event) => { setHost(event.currentTarget.value); setFormError(null); }} />
            <Button type="submit" variant="default" loading={running}>{t('dns.resolve.run')}</Button>
          </div>
          {formError && <InlineMessage variant="danger" size="sm">{formError}</InlineMessage>}
          {failure && <FailureNotice failure={{ ...failure, title: RESOLVE_FAILURE[failure.code] ? t(RESOLVE_FAILURE[failure.code]!) : failure.title }} variant="inline" />}
          {result && (
            <div role="status" style={{ display: 'grid', gap: 'var(--stratum-space-3)' }}>
              <Row gap="var(--stratum-space-3)" align="center">
                <strong style={{ overflowWrap: 'anywhere' }}>{result.host}</strong>
                <Badge size="xs" variant="neutral">{result.addresses.length === 1 ? t('dns.resolve.countOne') : t('dns.resolve.countMany', { count: result.addresses.length })}</Badge>
              </Row>
              {result.addresses.length
                ? <Row gap="var(--stratum-space-3)">{result.addresses.map((address) => <Code key={address} variant="subtle">{address}</Code>)}</Row>
                : <Muted>{t('dns.resolve.none')}</Muted>}
              <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>
                {t('dns.resolve.via', {
                  resolver: result.effective.mode === 'system' ? t('dns.resolve.system') : result.effective.nameservers.join(', '),
                  revision: result.revision,
                })}
              </span>
            </div>
          )}
        </form>
      </CardBody>
    </Card>
  );
}
