import {
  Badge, Button, Checkbox, Code, Combobox, Field, Fieldset, FormGrid, IconPlus, IconTrash, InlineMessage, Input,
  MultiSelect, Row, SegmentedControl, Select, Switch, Tooltip,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { PeerConfig } from '../../api/types';
import type { RouteIntentView, RoutesResponse, RouteStrategy } from '../../api/routes';
import { useT } from '../../i18n';
import { bindingForPeer, blankHop, peerLocator, STRATEGY_HINT, STRATEGY_LABEL, type HopDraft, type PathDraft, type RouteDraft } from './routeDraft';

interface Props {
  existing: RouteIntentView | null;
  draft: RouteDraft;
  onChange: (draft: RouteDraft) => void;
  catalog: RoutesResponse;
  /** Saved peer addresses, to prefill locators. Null when not read. */
  peerAddresses: PeerConfig[] | null;
}

const grid = { display: 'grid', gap: 'var(--stratum-space-7)' } as const;

export function RouteEditor({ existing, draft, onChange, catalog, peerAddresses }: Props) {
  const { t, tx } = useT();
  const set = <K extends keyof RouteDraft>(key: K, value: RouteDraft[K]) => onChange({ ...draft, [key]: value });
  const peerName = (nodeId: string) => {
    const peer = catalog.peers.find((item) => item.node_id === nodeId);
    return peer ? peer.display_name || peer.name : null;
  };
  const addressOf = (nodeId: string) => {
    const peer = catalog.peers.find((item) => item.node_id === nodeId);
    return peerLocator(peerAddresses?.find((item) => item.name === peer?.name)?.addr);
  };
  const dialable = catalog.peers.filter((peer) => peer.can_dial_outbound);
  const terminalOptions: SelectOption[] = catalog.peers.map((peer) => ({
    value: peer.node_id,
    label: peer.display_name || peer.name,
    description: peer.can_dial_outbound ? (peer.enabled ? peer.node_id.slice(0, 28) + '…' : t('routes.ed.peerDisabled')) : t('routes.ed.peerNoDial'),
    disabled: !peer.can_dial_outbound,
  }));
  const nodeOptions = catalog.peers.map((peer) => ({ value: peer.node_id, label: peer.display_name || peer.name, description: peer.node_id }));

  const setPath = (index: number, path: PathDraft) => set('paths', draft.paths.map((item, at) => at === index ? path : item));
  const setHop = (pathIndex: number, hopIndex: number, patch: Partial<HopDraft>) => {
    const path = draft.paths[pathIndex]!;
    const hops = path.hops.map((hop, at) => at === hopIndex ? { ...hop, ...patch } : hop);
    setPath(pathIndex, { ...path, hops });
  };
  // Choosing a known peer fills what its configuration already says.
  const chooseHopNode = (pathIndex: number, hopIndex: number, nodeId: string) => {
    const peer = catalog.peers.find((item) => item.node_id === nodeId);
    const patch: Partial<HopDraft> = { nodeId };
    const locator = addressOf(nodeId);
    if (locator && !draft.paths[pathIndex]!.hops[hopIndex]!.locator) patch.locator = locator;
    if (hopIndex === 0) {
      const binding = bindingForPeer(peer, catalog);
      if (binding?.remote_inbound_id) patch.inboundId = binding.remote_inbound_id;
    }
    setHop(pathIndex, hopIndex, patch);
  };
  const pinnedRuntime = (path: PathDraft) => {
    const binding = bindingForPeer(catalog.peers.find((peer) => peer.node_id === path.hops[0]?.nodeId), catalog);
    return path.hops.length === 1 ? binding?.expected_runtime_instance_id ?? '' : '';
  };
  const nextPathId = () => {
    for (let n = draft.paths.length + 1; ; n++) if (!draft.paths.some((path) => path.id === `path-${n}`)) return `path-${n}`;
  };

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
          <FormGrid columns={2}>
            <Field label={t('routes.ed.carries')} group>
              <Row gap="var(--stratum-space-8)">
                <Checkbox checked={draft.tcp} onCheckedChange={(value) => set('tcp', value === true)}>TCP</Checkbox>
                <Checkbox checked={draft.udp} onCheckedChange={(value) => set('udp', value === true)}>UDP</Checkbox>
              </Row>
            </Field>
            <Field label={t('routes.ed.enabled')} orientation="horizontal">
              <Switch checked={draft.enabled} aria-label={t('routes.ed.enabledLabel')} onCheckedChange={(enabled) => set('enabled', enabled)} />
            </Field>
          </FormGrid>
        </div>
      </Fieldset>

      <Fieldset legend={t('routes.ed.exit')}>
        <div style={grid}>
          <SegmentedControl label={t('routes.ed.kind')} value={draft.mode} fullWidth onValueChange={(value) => set('mode', value as RouteDraft['mode'])} items={[
            { value: 'direct', children: t('routes.ed.kindDirect') },
            { value: 'paths', children: t('routes.ed.kindPaths') },
          ]} />
          {draft.mode === 'direct' ? <>
            {!dialable.length && <InlineMessage variant="info">{t('routes.ed.noDialable')}</InlineMessage>}
            <Field label={t('routes.ed.peer')} required description={t('routes.ed.peerHelp')}>
              <Select options={terminalOptions} value={draft.terminalNodeId || null} aria-label={t('routes.ed.exitPeer')} fullWidth placeholder={t('routes.ed.choosePeer')}
                onChange={(value) => onChange({ ...draft, terminalNodeId: value ?? '', locator: draft.locator || addressOf(value ?? '') })} />
            </Field>
            <FormGrid columns={2}>
              <Field label={t('routes.ed.address')} required description={t('routes.ed.addressHelp')}>
                <Input value={draft.locator} fullWidth spellCheck={false} placeholder="203.0.113.5:443"
                  onChange={(event) => set('locator', event.currentTarget.value)} />
              </Field>
              <Field label={t('routes.ed.sourceAddress')} optional description={t('routes.ed.sourceAddressHelp')}>
                <Input value={draft.sourceIp} fullWidth spellCheck={false} onChange={(event) => set('sourceIp', event.currentTarget.value)} />
              </Field>
            </FormGrid>
          </> : <>
            <Field label={t('routes.ed.strategy')} group description={t(STRATEGY_HINT[draft.strategy])}>
              <SegmentedControl label={t('routes.ed.pathStrategy')} value={draft.strategy} fullWidth onValueChange={(value) => set('strategy', value as RouteStrategy)}
                items={catalog.limits.v2_strategies.map((value) => ({ value, children: t(STRATEGY_LABEL[value]) }))} />
            </Field>
            {draft.paths.map((path, index) => {
              const pinned = pinnedRuntime(path);
              return (
                <Fieldset key={index} legend={<Row gap="var(--stratum-space-4)" wrap={false}>
                  <span>{t('routes.ed.pathN', { n: index + 1 })}</span>
                  {draft.strategy === 'peak' && draft.peakTargets.includes(path.id) && <Badge size="xs" variant="accent">{t('routes.strategy.peak')}</Badge>}
                </Row>} variant="card" size="sm">
                  <div style={grid}>
                    <FormGrid columns={2}>
                      <Field label={t('routes.ed.pathId')} required>
                        <Input value={path.id} fullWidth spellCheck={false} onChange={(event) => {
                          const id = event.currentTarget.value;
                          onChange({ ...draft, paths: draft.paths.map((item, at) => at === index ? { ...item, id } : item),
                            peakTargets: draft.peakTargets.map((target) => target === path.id ? id : target) });
                        }} />
                      </Field>
                      <Field label={t('routes.ed.runtime')} required description={pinned ? t('routes.ed.runtimePinned') : t('routes.ed.runtimeHelp')}>
                        <Row gap="var(--stratum-space-4)" wrap={false}>
                          <Input value={path.expectedRuntime} fullWidth spellCheck={false} style={{ fontFamily: 'var(--stratum-font-mono)' }}
                            onChange={(event) => setPath(index, { ...path, expectedRuntime: event.currentTarget.value })} />
                          {pinned && pinned !== path.expectedRuntime && <Button type="button" size="sm" variant="subtle"
                            onClick={() => setPath(index, { ...path, expectedRuntime: pinned })}>{t('routes.ed.usePinned')}</Button>}
                        </Row>
                      </Field>
                    </FormGrid>
                    {path.hops.map((hop, at) => {
                      const known = peerName(hop.nodeId);
                      return (
                        <div key={at} style={{ display: 'grid', gap: 'var(--stratum-space-5)', paddingInlineStart: 'var(--stratum-space-6)', borderInlineStart: '2px solid var(--stratum-border-subtle)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 'var(--stratum-space-4)' }}>
                            <strong style={{ fontSize: 'var(--stratum-text-sm)' }}>
                              {at === 0 ? t('routes.ed.firstHop') : at === path.hops.length - 1 ? t('routes.ed.exitHop') : t('routes.ed.relayN', { n: at })}
                              {known && <span style={{ color: 'var(--stratum-text-muted)', fontWeight: 'normal' }}> · {known}</span>}
                            </strong>
                            {path.hops.length > 1 && <Tooltip trigger={<Button type="button" size="xs" variant="ghost" iconOnly icon={<IconTrash />} aria-label={t('routes.ed.removeHopLabel', { hop: at + 1, path: index + 1 })}
                              onClick={() => setPath(index, { ...path, hops: path.hops.filter((_, i) => i !== at) })} />}>{t('routes.ed.removeHop')}</Tooltip>}
                          </div>
                          <Field label={t('routes.ed.node')} required>
                            <Combobox options={at === 0 ? nodeOptions.filter((option) => dialable.some((peer) => peer.node_id === option.value)) : nodeOptions}
                              value={hop.nodeId || null} allowCustomValue fullWidth aria-label={t('routes.ed.nodeOfHop', { hop: at + 1 })} placeholder={t('routes.ed.nodePlaceholder')}
                              onChange={(value) => chooseHopNode(index, at, value ?? '')} />
                          </Field>
                          <FormGrid columns={at === 0 ? 3 : 2}>
                            <Field label={t('routes.ed.inbound')} required description={at === 0 ? t('routes.ed.inboundFirst') : t('routes.ed.inboundRelay')}>
                              <Input value={hop.inboundId} fullWidth spellCheck={false} onChange={(event) => setHop(index, at, { inboundId: event.currentTarget.value })} />
                            </Field>
                            <Field label={t('routes.ed.address')} required>
                              <Input value={hop.locator} fullWidth spellCheck={false} placeholder={t('routes.ed.addressPlaceholder')} onChange={(event) => setHop(index, at, { locator: event.currentTarget.value })} />
                            </Field>
                            {at === 0 && <Field label={t('routes.ed.source')} optional>
                              <Input value={hop.sourceIp} fullWidth spellCheck={false} onChange={(event) => setHop(index, at, { sourceIp: event.currentTarget.value })} />
                            </Field>}
                          </FormGrid>
                        </div>
                      );
                    })}
                    <Row gap="var(--stratum-space-6)">
                      <Button type="button" size="sm" variant="subtle" icon={<IconPlus />} disabled={path.hops.length >= catalog.limits.max_hops}
                        onClick={() => setPath(index, { ...path, hops: [...path.hops, blankHop()] })}>{t('routes.ed.addHop')}</Button>
                      {draft.paths.length > 1 && <Button type="button" size="sm" variant="ghost" icon={<IconTrash />}
                        onClick={() => onChange({ ...draft, paths: draft.paths.filter((_, i) => i !== index), peakTargets: draft.peakTargets.filter((target) => target !== path.id) })}>{t('routes.ed.removePath')}</Button>}
                    </Row>
                  </div>
                </Fieldset>
              );
            })}
            <Row gap="var(--stratum-space-6)">
              <Button type="button" size="sm" variant="subtle" icon={<IconPlus />} disabled={draft.paths.length >= catalog.limits.max_paths}
                onClick={() => set('paths', [...draft.paths, { id: nextPathId(), expectedRuntime: draft.paths[0]?.expectedRuntime ?? '', hops: [blankHop()] }])}>{t('routes.ed.addPath')}</Button>
              {draft.paths.length > 0 && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
                {tx('routes.ed.endsAt', { node: <Code variant="plain">{peerName(draft.paths[0]!.hops.at(-1)?.nodeId ?? '') ?? (draft.paths[0]!.hops.at(-1)?.nodeId.slice(0, 24) || t('routes.ed.notSet'))}</Code> })}
              </span>}
            </Row>
            {draft.strategy === 'peak' && <Field label={t('routes.ed.peakPaths')} description={t('routes.ed.peakPathsHelp')}>
              <MultiSelect options={draft.paths.filter((path) => path.id).map((path) => ({ value: path.id, label: path.id }))} value={draft.peakTargets}
                aria-label={t('routes.ed.peakPaths')} fullWidth onChange={(values) => set('peakTargets', values)} />
            </Field>}
          </>}
        </div>
      </Fieldset>
    </div>
  );
}
