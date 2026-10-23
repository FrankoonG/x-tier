/* The bar's "which node am I managing" switch (16 §2.3): this node, or any
 * node this node is a member of the realm of or has full control over,
 * grouped by realm and searchable. While another node is managed the field
 * is tinted and says so in words; when that node cannot be reached it says
 * that instead and stays on it, so nothing is changed on the wrong machine.
 *
 * The candidates come from this node's realm tree view, whose tier is the
 * daemon's decision (16 §1.4); realm routes always answer for this node, so
 * the list is the same whichever node is managed. */
import { useEffect, useMemo, useState } from 'react';
import { Combobox, type ComboboxOption } from '@stratum/ui';
import { getRealmTrees, type TreeList } from '../api/realms';
import { currentTargetHealth, subscribeTargetHealth, type TargetHealth } from '../api/control';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useTarget } from '../state/target';
import { useT } from '../i18n';
import { manageableNodes, shortNodeId } from '../screens/realms/realmView';

const LOCAL = 'local';

/** Codes that mean the managed node did not answer at all. */
const UNREACHABLE = new Set(['domain.remote_unreachable', 'domain.remote_unavailable']);
/** Codes that mean this node may no longer manage it. */
const REFUSED = new Set(['domain.remote_target_forbidden', 'domain.remote_forbidden']);

export function TargetSwitch() {
  const { t } = useT();
  const { target, manage } = useTarget();
  const { epoch, local, localError } = useControl();
  const trees = useDomainRead<TreeList>('target-trees', () => getRealmTrees(), [epoch]);
  const nodes = useMemo(() => manageableNodes(trees.data), [trees.data]);

  const options: ComboboxOption[] = useMemo(() => {
    const list: ComboboxOption[] = [{ value: LOCAL, label: t('target.thisNode'), description: target ? undefined : local?.display_name || undefined }];
    for (const node of nodes) list.push({ value: node.node_id, label: node.name, description: shortNodeId(node.node_id), group: node.realm_name });
    // The managed node stays listed while the tree is read, or after it
    // left the view, so the field still names it.
    if (target && !nodes.some((node) => node.node_id === target.node_id)) {
      list.push({ value: target.node_id, label: target.name || shortNodeId(target.node_id), description: shortNodeId(target.node_id), group: target.realm_name || undefined });
    }
    return list;
  }, [nodes, target, local, t]);

  // Any request's answer about the managed node, not only the status poll's.
  const [health, setHealth] = useState<TargetHealth | null>(currentTargetHealth);
  useEffect(() => subscribeTargetHealth(setHealth), []);
  const state = !target ? null
    : health === 'unreachable' || (health === null && localError && UNREACHABLE.has(localError)) ? 'unreachable'
      : health === 'refused' || (health === null && localError && REFUSED.has(localError)) ? 'refused' : 'managing';

  return (
    <Combobox size="sm" className="xtier-target" aria-label={t('target.label')} options={options}
      value={target?.node_id ?? LOCAL}
      onChange={(value) => {
        if (!value || value === LOCAL) { if (target) manage(null); return; }
        if (value === target?.node_id) return;
        const node = nodes.find((item) => item.node_id === value);
        if (node) manage({ node_id: node.node_id, name: node.name, realm_name: node.realm_name });
      }}
      prefix={t(state === 'unreachable' ? 'target.unreachable' : state === 'refused' ? 'target.refused' : 'target.managing')}
      tone={state === 'managing' ? 'accent' : state ? 'danger' : 'neutral'}
      loading={trees.pristine && trees.loading}
      emptyLabel={t('target.none')} labelLoading={t('target.loading')} />
  );
}
