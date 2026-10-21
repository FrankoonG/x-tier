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
import { useT, type MessageKey } from '../../i18n';

const PREVIEW_FAILURE: Record<string, MessageKey> = {
  'rule.preview_request_invalid': 'rules.test.fail.request',
  'dns.lookup_failed': 'rules.test.fail.lookup',
  'config.geodata_unavailable': 'rules.test.fail.geodata',
  'config.compile_failed': 'rules.test.fail.compile',
};

interface Props {
  catalog: RulesResponse | null;
}

export function RuleTester({ catalog }: Props) {
  const { t } = useT();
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
    value: inbound.id, label: inbound.name || inbound.id, description: inbound.enabled ? inbound.protocol : `${inbound.protocol ?? ''} · ${t('rules.ed.disabled')}`,
  }));
  const users: SelectOption[] = [
    { value: '@none', label: t('rules.test.noUser') },
    ...(catalog?.users ?? []).map((user) => ({ value: user.id, label: user.username || user.id })),
  ];

  const run = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    let request;
    try {
      request = buildPreviewRequest(draft, t);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t('rules.test.checkFields'));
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
      <CardHeader title={t('rules.test.title')} headingLevel={2} padding="sm" description={t('rules.test.description')} />
      <CardBody padding="sm">
        <form onSubmit={run} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          {noInbounds && <InlineMessage variant="info" size="sm">{t('rules.test.needsInbound')}</InlineMessage>}
          <div style={{
            display: 'grid', gap: 'var(--stratum-space-6)', alignItems: 'end',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 10rem), 1fr))',
          }}>
            <Field label={t('rules.test.inbound')}>
              <Select options={inbounds} value={draft.inboundId || null} placeholder={t('rules.test.choose')} aria-label={t('rules.test.inboundLabel')} fullWidth
                emptyLabel={t('rules.test.noInbounds')} onChange={(value) => set('inboundId', value ?? '')} />
            </Field>
            <Field label={t('rules.test.user')}>
              <Select options={users} value={draft.userId || '@none'} aria-label={t('rules.test.userLabel')} fullWidth
                onChange={(value) => set('userId', !value || value === '@none' ? '' : value)} />
            </Field>
            <Field label={t('rules.test.network')}>
              <SegmentedControl label={t('rules.test.networkLabel')} value={draft.network} fullWidth onValueChange={(value) => set('network', value as PreviewDraft['network'])}
                items={[{ value: 'tcp', children: 'TCP' }, { value: 'udp', children: 'UDP' }]} />
            </Field>
            <Field label={t('rules.test.host')}>
              <Input value={draft.host} placeholder={t('rules.test.hostPlaceholder')} spellCheck={false} autoComplete="off" fullWidth aria-label={t('rules.test.hostLabel')}
                onChange={(event) => set('host', event.currentTarget.value)} />
            </Field>
            <Field label={t('rules.test.port')}>
              <NumberInput value={draft.port} min={1} max={65535} hideStepper fullWidth aria-label={t('rules.test.portLabel')} onValueChange={(value) => set('port', value)} />
            </Field>
            <div>
              <Button type="submit" variant="default" loading={running} disabled={!catalog || noInbounds} fullWidth>{t('rules.test.run')}</Button>
            </div>
          </div>
          {formError && <InlineMessage variant="danger" size="sm">{formError}</InlineMessage>}
          {failure && <FailureNotice failure={{ ...failure, title: PREVIEW_FAILURE[failure.code] ? t(PREVIEW_FAILURE[failure.code]!) : failure.title }} variant="inline" />}
          {result && decision && (
            <div role="status" style={{
              display: 'grid', gap: 'var(--stratum-space-4)', padding: 'var(--stratum-space-6) var(--stratum-space-7)',
              border: '1px solid var(--stratum-border-subtle)', borderRadius: 'var(--stratum-radius-md)', background: 'var(--stratum-surface-sunken, transparent)',
            }}>
              {decision.matched ? (
                <Row gap="var(--stratum-space-4)" align="center">
                  <Badge size="sm" variant="success">{t('rules.test.matched')}</Badge>
                  <strong>{rule?.name || decision.rule_id}</strong>
                  {rule && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>{t('rules.test.priority', { priority: rule.priority })}</span>}
                  <span aria-hidden="true" style={{ color: 'var(--stratum-text-muted)' }}>→</span>
                  <ActionBadge action={decision.action ?? rule?.action ?? ''} routeName={routeName(catalog, decision.route_intent_id)} />
                </Row>
              ) : (
                <Row gap="var(--stratum-space-4)" align="center">
                  <Badge size="sm" variant="neutral">{t('rules.test.noMatch')}</Badge>
                  <span>{t('rules.test.noMatchHelp')}</span>
                </Row>
              )}
              <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>
                {decision.resolved_ips?.length ? <>{t('rules.test.resolved')} {decision.resolved_ips.map((ip, index) => <span key={ip}>{index ? ', ' : ''}<Code variant="plain">{ip}</Code></span>)} · </> : null}
                {t('rules.test.revision', { revision: decision.revision })}
              </span>
            </div>
          )}
        </form>
      </CardBody>
    </Card>
  );
}
