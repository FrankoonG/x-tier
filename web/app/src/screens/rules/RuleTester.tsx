import { useEffect, useState, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, Field, InlineMessage, Input, NumberInput, Row, SegmentedControl, Select,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import { previewRule, type RulePreviewResponse, type RulesResponse } from '../../api/rules';
import { describeFailure, type FailureView } from '../../api/errors';
import { FailureNotice } from '../../components/FailureNotice';
import { ActionBadge, routeName } from './RuleCells';
import { buildPreviewRequest, newPreviewDraft, type PreviewDraft } from './ruleDraft';

const PREVIEW_FAILURE: Record<string, string> = {
  'rule.preview_request_invalid': 'The test connection is not valid',
  'dns.lookup_failed': 'The host could not be resolved',
  'config.geodata_unavailable': 'A rule reads geodata that is missing',
  'config.compile_failed': 'The configured rules do not compile',
};

interface Props {
  catalog: RulesResponse | null;
}

export function RuleTester({ catalog }: Props) {
  const [draft, setDraft] = useState<PreviewDraft>(() => newPreviewDraft({ user_inbounds: catalog?.user_inbounds ?? [] }));
  const [result, setResult] = useState<RulePreviewResponse | null>(null);
  const [failure, setFailure] = useState<FailureView | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const set = <K extends keyof PreviewDraft>(key: K, value: PreviewDraft[K]) => { setDraft((current) => ({ ...current, [key]: value })); setFormError(null); };

  // The first catalog read arrives after mount; pick its first inbound once.
  useEffect(() => {
    if (catalog && !draft.inboundId && catalog.user_inbounds[0]) set('inboundId', catalog.user_inbounds[0].id);
  }, [catalog]); // eslint-disable-line react-hooks/exhaustive-deps

  const inbounds: SelectOption[] = (catalog?.user_inbounds ?? []).map((inbound) => ({
    value: inbound.id, label: inbound.name || inbound.id, description: inbound.enabled ? inbound.protocol : `${inbound.protocol ?? ''} · disabled`,
  }));
  const users: SelectOption[] = [
    { value: '@none', label: 'No user' },
    ...(catalog?.users ?? []).map((user) => ({ value: user.id, label: user.username || user.id })),
  ];

  const run = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    let request;
    try {
      request = buildPreviewRequest(draft);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the fields.');
      return;
    }
    setRunning(true);
    setFailure(null);
    try {
      setResult(await previewRule(request));
    } catch (error) {
      setResult(null);
      setFailure(describeFailure(error));
    } finally {
      setRunning(false);
    }
  };

  const rule = result?.rule;
  const decision = result?.decision;
  const noInbounds = catalog !== null && catalog.user_inbounds.length === 0;

  return (
    <Card variant="outlined" padding="none">
      <CardHeader title="Test" headingLevel={2} padding="sm" description="Which rule a connection would match." />
      <CardBody padding="sm">
        <form onSubmit={run} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          {noInbounds && <InlineMessage variant="info" size="sm">Needs an inbound that accepts user accounts.</InlineMessage>}
          <div style={{
            display: 'grid', gap: 'var(--stratum-space-6)', alignItems: 'end',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 10rem), 1fr))',
          }}>
            <Field label="Inbound">
              <Select options={inbounds} value={draft.inboundId || null} placeholder="Choose…" aria-label="Test inbound" fullWidth
                emptyLabel="No user inbounds" onChange={(value) => set('inboundId', value ?? '')} />
            </Field>
            <Field label="User">
              <Select options={users} value={draft.userId || '@none'} aria-label="Test user" fullWidth
                onChange={(value) => set('userId', !value || value === '@none' ? '' : value)} />
            </Field>
            <Field label="Network">
              <SegmentedControl label="Test network" value={draft.network} fullWidth onValueChange={(value) => set('network', value as PreviewDraft['network'])}
                items={[{ value: 'tcp', children: 'TCP' }, { value: 'udp', children: 'UDP' }]} />
            </Field>
            <Field label="Host">
              <Input value={draft.host} placeholder="example.com or 1.2.3.4" spellCheck={false} autoComplete="off" fullWidth aria-label="Test host"
                onChange={(event) => set('host', event.currentTarget.value)} />
            </Field>
            <Field label="Port">
              <NumberInput value={draft.port} min={1} max={65535} hideStepper fullWidth aria-label="Test port" onValueChange={(value) => set('port', value)} />
            </Field>
            <div>
              <Button type="submit" variant="default" loading={running} disabled={!catalog || noInbounds} fullWidth>Test</Button>
            </div>
          </div>
          {formError && <InlineMessage variant="danger" size="sm">{formError}</InlineMessage>}
          {failure && <FailureNotice failure={{ ...failure, title: PREVIEW_FAILURE[failure.code] ?? failure.title }} variant="inline" />}
          {result && decision && (
            <div role="status" style={{
              display: 'grid', gap: 'var(--stratum-space-4)', padding: 'var(--stratum-space-6) var(--stratum-space-7)',
              border: '1px solid var(--stratum-border-subtle)', borderRadius: 'var(--stratum-radius-md)', background: 'var(--stratum-surface-sunken, transparent)',
            }}>
              {decision.matched ? (
                <Row gap="var(--stratum-space-4)" align="center">
                  <Badge size="sm" variant="success">Matched</Badge>
                  <strong>{rule?.name || decision.rule_id}</strong>
                  {rule && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>priority {rule.priority}</span>}
                  <span aria-hidden="true" style={{ color: 'var(--stratum-text-muted)' }}>→</span>
                  <ActionBadge action={decision.action ?? rule?.action ?? ''} routeName={routeName(catalog, decision.route_intent_id)} />
                </Row>
              ) : (
                <Row gap="var(--stratum-space-4)" align="center">
                  <Badge size="sm" variant="neutral">No match</Badge>
                  <span>No rule matched. The inbound's own route applies.</span>
                </Row>
              )}
              <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>
                {decision.resolved_ips?.length ? <>Resolved {decision.resolved_ips.map((ip, index) => <span key={ip}>{index ? ', ' : ''}<Code variant="plain">{ip}</Code></span>)} · </> : null}
                Configuration revision {decision.revision}
              </span>
            </div>
          )}
        </form>
      </CardBody>
    </Card>
  );
}
