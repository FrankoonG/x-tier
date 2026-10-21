import { useState, type FormEvent } from 'react';
import { Badge, Button, Card, CardBody, CardHeader, Code, InlineMessage, Input, Row } from '@stratum/ui';
import { resolveHost, type DNSResolveResponse } from '../../api/dns';
import { describeFailure, type FailureView } from '../../api/errors';
import { FailureNotice } from '../../components/FailureNotice';
import { Muted } from '../rules/Facts';

const RESOLVE_FAILURE: Record<string, string> = {
  'dns.host_invalid': 'Not a valid host name',
  'dns.lookup_failed': 'The lookup failed',
  'config.compile_failed': 'The configured rules do not compile',
};

export function ResolveCard() {
  const [host, setHost] = useState('');
  const [result, setResult] = useState<DNSResolveResponse | null>(null);
  const [failure, setFailure] = useState<FailureView | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const run = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const name = host.trim();
    if (!name) {
      setFormError('Enter a host name.');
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
      <CardHeader title="Resolve" headingLevel={2} padding="sm" description="Look up a host as rules would." />
      <CardBody padding="sm">
        <form onSubmit={run} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto', gap: 'var(--stratum-space-4)' }}>
            <Input value={host} placeholder="example.com" spellCheck={false} autoComplete="off" fullWidth aria-label="Host to resolve"
              onChange={(event) => { setHost(event.currentTarget.value); setFormError(null); }} />
            <Button type="submit" variant="default" loading={running}>Resolve</Button>
          </div>
          {formError && <InlineMessage variant="danger" size="sm">{formError}</InlineMessage>}
          {failure && <FailureNotice failure={{ ...failure, title: RESOLVE_FAILURE[failure.code] ?? failure.title }} variant="inline" />}
          {result && (
            <div role="status" style={{ display: 'grid', gap: 'var(--stratum-space-3)' }}>
              <Row gap="var(--stratum-space-3)" align="center">
                <strong style={{ overflowWrap: 'anywhere' }}>{result.host}</strong>
                <Badge size="xs" variant="neutral">{result.addresses.length} {result.addresses.length === 1 ? 'address' : 'addresses'}</Badge>
              </Row>
              {result.addresses.length
                ? <Row gap="var(--stratum-space-3)">{result.addresses.map((address) => <Code key={address} variant="subtle">{address}</Code>)}</Row>
                : <Muted>No addresses.</Muted>}
              <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>
                Via {result.effective.mode === 'system' ? 'system resolver' : result.effective.nameservers.join(', ')} · revision {result.revision}
              </span>
            </div>
          )}
        </form>
      </CardBody>
    </Card>
  );
}
