/* Table cells and the change summary for routing rules. */
import { Badge, Code, Row, Tag, Tooltip } from '@stratum/ui';
import type { RoutingRule, RulesResponse } from '../../api/rules';
import { Facts, Muted } from './Facts';
import { networkLabel, targetSummary } from './ruleDraft';
import { useT, type MessageKey } from '../../i18n';

const TYPE_LABEL: Record<string, MessageKey> = { all: 'rules.type.all', domain: 'rules.type.domain', ip: 'rules.type.ip' };

export function ActionBadge({ action, routeName }: { action: string; routeName?: string }) {
  const { t } = useT();
  if (action === 'block') return <Badge size="sm" variant="danger">{t('rules.action.block')}</Badge>;
  if (action === 'direct') return <Badge size="sm" variant="neutral">{t('rules.action.direct')}</Badge>;
  if (action === 'route') {
    return (
      <Row gap="var(--stratum-space-3)" wrap={false} align="center">
        <Badge size="sm" variant="accent">{t('rules.action.route')}</Badge>
        {routeName && <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{routeName}</span>}
      </Row>
    );
  }
  return <Badge size="sm" variant="unknown">{action || t('rules.action.unknown')}</Badge>;
}

export function MatchCell({ rule }: { rule: RoutingRule }) {
  const { t } = useT();
  const { shown, more } = targetSummary(rule.targets);
  return (
    <Row gap="var(--stratum-space-3)" align="center">
      <Badge size="xs" variant="neutral" outline>{TYPE_LABEL[rule.type] ? t(TYPE_LABEL[rule.type]!) : rule.type}</Badge>
      {rule.type === 'all'
        ? <Muted>{t('rules.anyDestination')}</Muted>
        : shown.map((target) => <Code key={target} variant="subtle" style={{ maxInlineSize: '16rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{target}</Code>)}
      {more > 0 && (
        <Tooltip trigger={<span tabIndex={0} style={{ display: 'inline-flex' }}><Tag size="sm">+{more}</Tag></span>}>
          <div style={{ display: 'grid', gap: 2, maxBlockSize: '16rem', overflow: 'auto' }}>
            {rule.targets.slice(shown.length).map((target) => <code key={target}>{target}</code>)}
          </div>
        </Tooltip>
      )}
    </Row>
  );
}

function names(ids: readonly string[] | undefined, lookup: (id: string) => string, all: string) {
  if (!ids?.length) return <Muted>{all}</Muted>;
  const shown = ids.slice(0, 2).map(lookup);
  return <span>{shown.join(', ')}{ids.length > 2 ? <Muted> +{ids.length - 2}</Muted> : null}</span>;
}

export function SelectorCell({ rule, catalog }: { rule: RoutingRule; catalog: RulesResponse }) {
  const { t } = useT();
  const inbound = (id: string) => catalog.user_inbounds.find((item) => item.id === id)?.name || id;
  const user = (id: string) => catalog.users.find((item) => item.id === id)?.username || id;
  return (
    <div style={{ display: 'grid', gap: 2, fontSize: 'var(--stratum-text-xs)', lineHeight: 1.45 }}>
      <span>{names(rule.ingress, inbound, t('rules.allInbounds'))}</span>
      <span>{names(rule.users, user, t('rules.allUsers'))} <Muted>· {networkLabel(rule.networks)}</Muted></span>
    </div>
  );
}

export function routeName(catalog: RulesResponse | null, id: string | undefined): string {
  const intent = catalog?.route_intents.find((item) => item.id === id);
  return intent?.name || id || '';
}

/** The daemon's proposed rule, from the dry run. */
export function RuleSummary({ payload, catalog }: { payload: unknown; catalog: RulesResponse | null }) {
  const { t } = useT();
  const rule = (payload as { result?: { rule?: RoutingRule } } | null)?.result?.rule;
  if (!rule) return <Muted>{t('rules.noRuleReturned')}</Muted>;
  const inbound = (id: string) => catalog?.user_inbounds.find((item) => item.id === id)?.name || id;
  const user = (id: string) => catalog?.users.find((item) => item.id === id)?.username || id;
  return (
    <Facts items={[
      { label: t('rules.f.rule'), value: <><strong>{rule.name}</strong> <Code variant="plain">{rule.id}</Code></> },
      { label: t('rules.f.priority'), value: rule.priority },
      { label: t('rules.f.match'), value: rule.type === 'all' ? t('rules.allTraffic') : <>{TYPE_LABEL[rule.type] ? t(TYPE_LABEL[rule.type]!) : rule.type}: {rule.targets.map((target, index) => <span key={target}>{index ? ', ' : ''}<Code variant="plain">{target}</Code></span>)}</> },
      { label: t('rules.f.inbounds'), value: rule.ingress?.length ? rule.ingress.map(inbound).join(', ') : <Muted>{t('rules.all')}</Muted> },
      { label: t('rules.f.users'), value: rule.users?.length ? rule.users.map(user).join(', ') : <Muted>{t('rules.all')}</Muted> },
      { label: t('rules.f.network'), value: networkLabel(rule.networks) },
      { label: t('rules.f.action'), value: <ActionBadge action={rule.action} routeName={routeName(catalog, rule.route_intent_id)} /> },
      { label: t('rules.f.enabled'), value: t(rule.enabled ? 'rules.yes' : 'rules.no') },
    ]} />
  );
}
