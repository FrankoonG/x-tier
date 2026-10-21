/* Table cells and the change summary for routing rules. */
import { Badge, Code, Row, Tag, Tooltip } from '@stratum/ui';
import type { RoutingRule, RulesResponse } from '../../api/rules';
import { Facts, Muted } from './Facts';
import { networkLabel, targetSummary } from './ruleDraft';

const TYPE_LABEL: Record<string, string> = { all: 'All', domain: 'Domain', ip: 'IP' };

export function ActionBadge({ action, routeName }: { action: string; routeName?: string }) {
  if (action === 'block') return <Badge size="sm" variant="danger">Block</Badge>;
  if (action === 'direct') return <Badge size="sm" variant="neutral">Direct</Badge>;
  if (action === 'route') {
    return (
      <Row gap="var(--stratum-space-3)" wrap={false} align="center">
        <Badge size="sm" variant="accent">Route</Badge>
        {routeName && <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{routeName}</span>}
      </Row>
    );
  }
  return <Badge size="sm" variant="unknown">{action || 'unknown'}</Badge>;
}

export function MatchCell({ rule }: { rule: RoutingRule }) {
  const { shown, more } = targetSummary(rule.targets);
  return (
    <Row gap="var(--stratum-space-3)" align="center">
      <Badge size="xs" variant="neutral" outline>{TYPE_LABEL[rule.type] ?? rule.type}</Badge>
      {rule.type === 'all'
        ? <Muted>Any destination</Muted>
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
  const inbound = (id: string) => catalog.user_inbounds.find((item) => item.id === id)?.name || id;
  const user = (id: string) => catalog.users.find((item) => item.id === id)?.username || id;
  return (
    <div style={{ display: 'grid', gap: 2, fontSize: 'var(--stratum-text-xs)', lineHeight: 1.45 }}>
      <span>{names(rule.ingress, inbound, 'All inbounds')}</span>
      <span>{names(rule.users, user, 'All users')} <Muted>· {networkLabel(rule.networks)}</Muted></span>
    </div>
  );
}

export function routeName(catalog: RulesResponse | null, id: string | undefined): string {
  const intent = catalog?.route_intents.find((item) => item.id === id);
  return intent?.name || id || '';
}

/** The daemon's proposed rule, from the dry run. */
export function RuleSummary({ payload, catalog }: { payload: unknown; catalog: RulesResponse | null }) {
  const rule = (payload as { result?: { rule?: RoutingRule } } | null)?.result?.rule;
  if (!rule) return <Muted>The daemon did not return the rule.</Muted>;
  const inbound = (id: string) => catalog?.user_inbounds.find((item) => item.id === id)?.name || id;
  const user = (id: string) => catalog?.users.find((item) => item.id === id)?.username || id;
  return (
    <Facts items={[
      { label: 'Rule', value: <><strong>{rule.name}</strong> <Code variant="plain">{rule.id}</Code></> },
      { label: 'Priority', value: rule.priority },
      { label: 'Match', value: rule.type === 'all' ? 'All traffic' : <>{TYPE_LABEL[rule.type] ?? rule.type}: {rule.targets.map((target, index) => <span key={target}>{index ? ', ' : ''}<Code variant="plain">{target}</Code></span>)}</> },
      { label: 'Inbounds', value: rule.ingress?.length ? rule.ingress.map(inbound).join(', ') : <Muted>All</Muted> },
      { label: 'Users', value: rule.users?.length ? rule.users.map(user).join(', ') : <Muted>All</Muted> },
      { label: 'Network', value: networkLabel(rule.networks) },
      { label: 'Action', value: <ActionBadge action={rule.action} routeName={routeName(catalog, rule.route_intent_id)} /> },
      { label: 'Enabled', value: rule.enabled ? 'Yes' : 'No' },
    ]} />
  );
}
