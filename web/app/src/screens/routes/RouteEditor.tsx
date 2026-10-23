/* The route editor (16 §6.2), top to bottom: name and what it carries; the
 * exit node, picked from the realm directory with its tier; the paths, one
 * automatic path by default and hand-written ones only when wanted; the
 * strategy, only once there are two paths. Which inbound and address each
 * hop uses is the daemon's derivation and is never typed in. */
import {
  Button, Checkbox, ChainBuilder, Code, Combobox, Field, Fieldset, FormGrid, IconPlus, IconTrash, InlineMessage, Input,
  Row, SegmentedControl,
} from '@stratum/ui';
import type { ChainOption, SelectOption } from '@stratum/ui';
import type { RouteExplainResponse, RouteIntentView, RoutesResponse } from '../../api/routes';
import { adviseCode } from '../../api/errors';
import { routeFailure, sharedFate } from './routeChain';
import { useT } from '../../i18n';
import { TierBadge } from '../../components/TierBadge';
import { tierText } from '../../components/tier';
import { STRATEGY_HINT, STRATEGY_LABEL, nextPathId, type RouteDraft, type RouteNode } from './routeDraft';

interface Props {
  existing: RouteIntentView | null;
  draft: RouteDraft;
  onChange: (draft: RouteDraft) => void;
  catalog: RoutesResponse;
  /** Nodes from the realm directory, or null when it could not be read. */
  nodes: RouteNode[] | null;
  /**
   * The daemon's derivation of the saved route, if it has one: where it
   * failed (shown on that path, 16 §6.2) and which paths share a transit
   * node (13 §9.4). It describes what was saved, not the draft.
   */
  explain?: RouteExplainResponse | null;
}

const grid = { display: 'grid', gap: 'var(--stratum-space-7)' } as const;

export function RouteEditor({ existing, draft, onChange, catalog, nodes, explain = null }: Props) {
  const { t } = useT();
  const failure = routeFailure(explain);
  const failureText = (nodeId?: string) => failure ? `${adviseCode(failure.code).title}${nodeId ? ` (${nodes?.find((node) => node.nodeId === nodeId)?.name || nodeId.slice(17, 25)})` : ''}` : '';
  const savedPathIds = new Set(existing?.paths.map((path) => path.id) ?? []);
  const sharedPaths = sharedFate(explain).filter((ids) => ids.every((id) => draft.paths.some((path) => path.id === id)));
  const set = <K extends keyof RouteDraft>(key: K, value: RouteDraft[K]) => onChange({ ...draft, [key]: value });
  const label = (node: RouteNode) => node.name || node.nodeId.slice(17, 25);
  const tierWord = (node: RouteNode) => {
    const text = tierText({ tier: node.tier, first_hop_realm: node.firstHopRealm }, nodes?.find((item) => item.realmId === node.firstHopRealm)?.realmName);
    return text ? t(text.label, text.vars) : '';
  };
  const exitOptions: SelectOption[] = (nodes ?? []).map((node) => ({
    value: node.nodeId, label: label(node), group: node.realmName,
    description: `${tierWord(node)}${node.online ? '' : ` · ${t('realm.offline')}`}`,
  }));
  // A node no longer in the directory still shows as what it is.
  if (draft.terminalNodeId && !exitOptions.some((option) => option.value === draft.terminalNodeId)) {
    exitOptions.unshift({ value: draft.terminalNodeId, label: draft.terminalNodeId.slice(17, 25), description: t('routes.ed.notInDirectory') });
  }
  const terminal = nodes?.find((node) => node.nodeId === draft.terminalNodeId) ?? null;
  const viaOptions = (chain: readonly string[]): ChainOption[] => (nodes ?? [])
    .filter((node) => node.nodeId !== draft.terminalNodeId)
    .map((node) => ({
      value: node.nodeId, label: label(node), group: node.realmName, description: tierWord(node),
      disabled: chain.includes(node.nodeId), disabledReason: t('routes.ed.alreadyInPath'),
    }));
  const setPath = (index: number, via: string[]) => set('paths', draft.paths.map((path, at) => at === index ? { ...path, via } : path));

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend={t('routes.ed.route')}>
        <div style={grid}>
          <FormGrid columns={2}>
            <Field label={t('routes.ed.id')} required={!existing} description={existing ? t('routes.ed.idFixed') : undefined}>
              <Input value={draft.id} disabled={!!existing} fullWidth autoComplete="off" spellCheck={false} placeholder="via-tokyo"
                onChange={(event) => set('id', event.currentTarget.value)} />
            </Field>
            <Field label={t('routes.ed.name')} required>
              <Input value={draft.name} fullWidth onChange={(event) => set('name', event.currentTarget.value)} />
            </Field>
          </FormGrid>
          <Field label={t('routes.ed.carries')} group>
            <Row gap="var(--stratum-space-8)">
              <Checkbox checked={draft.tcp} onCheckedChange={(value) => set('tcp', value === true)}>TCP</Checkbox>
              <Checkbox checked={draft.udp} onCheckedChange={(value) => set('udp', value === true)}>UDP</Checkbox>
            </Row>
          </Field>
        </div>
      </Fieldset>

      <Fieldset legend={t('routes.ed.exit')}>
        <div style={grid}>
          {nodes !== null && nodes.length === 0 && <InlineMessage variant="info">{t('routes.ed.noNodes')}</InlineMessage>}
          <Field label={t('routes.ed.exitNode')} required description={t('routes.ed.exitNodeHelp')}>
            <Combobox options={exitOptions} value={draft.terminalNodeId || null} fullWidth aria-label={t('routes.ed.exitNode')}
              placeholder={t('routes.ed.chooseExit')} loading={nodes === null} emptyLabel={t('routes.ed.noNodes')}
              onChange={(value) => onChange({ ...draft, terminalNodeId: value ?? '', paths: draft.paths.map((path) => ({ ...path, via: path.via.filter((node) => node !== value) })) })} />
          </Field>
          {terminal && (
            <Row gap="var(--stratum-space-4)">
              <TierBadge fields={{ tier: terminal.tier, first_hop_realm: terminal.firstHopRealm }}
                firstHopName={nodes?.find((node) => node.realmId === terminal.firstHopRealm)?.realmName} />
              {terminal.tier === 'via_forward' && (
                <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>
                  {t('routes.ed.handoff', { realm: nodes?.find((node) => node.realmId === terminal.firstHopRealm)?.realmName ?? terminal.firstHopRealm ?? '' })}
                </span>
              )}
            </Row>
          )}
        </div>
      </Fieldset>

      <Fieldset legend={t('routes.ed.paths')}>
        <div style={grid}>
          {draft.paths.map((path, index) => (
            <Fieldset key={path.id} legend={index === 0 && path.via.length === 0 ? t('routes.ed.autoPath') : t('routes.ed.pathN', { n: index + 1 })} variant="card" size="sm">
              <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
                {/* The automatic path names only the exit: the daemon goes direct
                  * first and through transit if it must. A hand-written path lists
                  * the nodes to pass. */}
                {index === 0 && path.via.length === 0
                  ? <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>{t('routes.ed.autoPathHelp')}</span>
                  : <ChainBuilder size="sm" label={t('routes.ed.viaNodes')} steps={path.via} onStepsChange={(via) => setPath(index, via)}
                    resolveOptions={(chain) => viaOptions(chain)} maxSteps={Math.max(1, catalog.limits.max_hops - 1)} minSteps={1}
                    placeholder={t('routes.ed.chooseVia')} labelAdd={t('routes.ed.addVia')} labelEmptyChain={t('routes.ed.noVia')}
                    showPreview={false} />}
                {/* The daemon refused this saved path: why, on the path itself. */}
                {failure?.pathId === path.id && savedPathIds.has(path.id) && (
                  <InlineMessage variant="danger">{failureText(failure.nodeId)} <Code variant="plain">{failure.code}</Code></InlineMessage>
                )}
                <Row gap="var(--stratum-space-4)" justify="space-between">
                  <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
                    {t('routes.ed.endsAtExit', { node: terminal ? label(terminal) : t('routes.ed.notSet') })}
                  </span>
                  {draft.paths.length > 1 && <Button type="button" size="sm" variant="ghost" icon={<IconTrash />}
                    onClick={() => set('paths', draft.paths.filter((_, at) => at !== index))}>{t('routes.ed.removePath')}</Button>}
                </Row>
              </div>
            </Fieldset>
          ))}
          <Row gap="var(--stratum-space-6)">
            <Button type="button" size="sm" variant="subtle" icon={<IconPlus />} disabled={draft.paths.length >= catalog.limits.max_paths}
              onClick={() => set('paths', [...draft.paths, { id: nextPathId(draft), via: [''] }])}>{t('routes.ed.addPath')}</Button>
          </Row>
          {draft.paths.length > 1 && (
            <Field label={t('routes.ed.strategy')} group description={t(STRATEGY_HINT[draft.strategy])}>
              <SegmentedControl label={t('routes.ed.pathStrategy')} value={draft.strategy} fullWidth onValueChange={(value) => set('strategy', value as RouteDraft['strategy'])}
                items={catalog.limits.strategies.map((value) => ({ value, children: t(STRATEGY_LABEL[value]) }))} />
            </Field>
          )}
          {draft.paths.length > 1 && draft.strategy === 'bond' && sharedPaths.length > 0 && (
            <InlineMessage variant="warning">{t('routes.ed.bondSharedRelay', { paths: sharedPaths.map((ids) => ids.join(t('bulk.separator'))).join('; ') })}</InlineMessage>
          )}
          {failure && !failure.pathId && <InlineMessage variant="danger">{failureText(failure.nodeId)} <Code variant="plain">{failure.code}</Code></InlineMessage>}
        </div>
      </Fieldset>
    </div>
  );
}
