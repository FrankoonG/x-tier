/* ===========================================================================
 * THE NODE DRAWER (16 §3.7)
 *
 * Everything this node knows about one node of a realm, shared by the map
 * and the members table: opened from the table it is a modal sheet; opened
 * from the map it docks beside the map (`modal={false}`) so another card
 * can be clicked without closing it.
 *
 * It has one button, Manage this node, and only for a node this node may
 * manage (tier member or full control, the daemon's word, 16 §1.4). It
 * switches the panel's managed node (16 §2.3) and goes to its overview.
 * Kicking lives in the members table and routes on the routes page (R1, R8).
 * ======================================================================== */
import {
  Badge, Button, CapabilityGrid, Drawer, PageHeader, PathChain, Row, StateMatrix, StatusDot, Table,
} from '@stratum/ui';
import type { CapabilityValue, PathHop } from '@stratum/ui';
import type { AddressView, LinkView, RealmSummary, TransitOffer } from '../api/realms';
import { useT } from '../i18n';
import { NodeId } from './NodeId';
import { Absent } from './Absent';
import { TierBadge } from './TierBadge';
import { CAPABILITIES, capabilities, canOperate, reportedTier } from './tier';
import { LinkCell } from '../screens/realms/memberCells';

/** What the drawer shows of a node: a member row or a tree node, normalised. */
export interface NodeFacts {
  node_id: string;
  display_name?: string;
  self?: boolean;
  /** null: no directory view, so presence is not observed. */
  online: boolean | null;
  behind: boolean;
  epoch?: number;
  public_address: boolean | null;
  addresses: AddressView[];
  transit?: TransitOffer;
  link: LinkView;
  /** How many of this node's routes use it; absent where not reported. */
  routes_using?: number;
}

interface Props {
  node: NodeFacts | null;
  /** The realm the node is in: its tier is the node's tier for this node. */
  realm: RealmSummary | null;
  /** false: docked beside the content (the map); true: a modal sheet (the members table). */
  modal: boolean;
  nameOf: (nodeId: string) => string | undefined;
  /** Display name of the realm's `first_hop_realm`, for via forwarding. */
  firstHopName?: string;
  /** Present where the panel may switch to managing another node. */
  onManage?: (node: NodeFacts) => void;
  onClose: () => void;
}

/**
 * The way to the node as a chain from this node. A hand-off the daemon names
 * no member for (it picks one per session) goes through the first-hop realm,
 * named as the hop before the ⇒.
 */
function linkHops(node: NodeFacts, selfLabel: string, nameOf: Props['nameOf'], firstHopName?: string): PathHop[] {
  const link = node.link;
  const status = link.healthy === false ? 'degraded' : link.healthy === true ? 'ok' : 'unknown';
  const name = node.display_name || nameOf(node.node_id) || node.node_id.slice(-8);
  const via = link.via ? nameOf(link.via) || link.via.slice(-8) : undefined;
  const self: PathHop = { id: 'self', label: selfLabel, status: 'ok' };
  switch (link.shape) {
    case 'direct':
      return [self, { id: node.node_id, label: name, status }];
    case 'mapped':
    case 'nested':
      return via ? [self, { id: 'via', label: via, status }, { id: node.node_id, label: name, status, joint: 'transit' }] : [self, { id: node.node_id, label: name, status }];
    case 'handoff': {
      const carrier = via ?? firstHopName;
      return carrier ? [self, { id: 'via', label: carrier, status: via ? status : 'unknown' }, { id: node.node_id, label: name, status: 'unknown', joint: 'handoff' }]
        : [self, { id: node.node_id, label: name, status: 'unknown', joint: 'handoff' }];
    }
    default:
      return [];
  }
}

export function NodeDrawer({ node, realm, modal, nameOf, firstHopName, onManage, onClose }: Props) {
  const { t } = useT();
  const name = node ? node.display_name || nameOf(node.node_id) || t('realm.member.unnamed') : '';
  const tier = reportedTier(realm);
  const answers = tier ? capabilities(tier) : null;
  const cell = (answer: string): CapabilityValue => answer === 'yes' ? 'confirmed' : answer === 'no' ? 'unsupported'
    : { state: 'confirmed', note: t('tier.cap.viaFirstHop', { realm: firstHopName ?? realm?.first_hop_realm ?? '' }) };
  const manageable = node && !node.self && onManage && canOperate(realm);
  const hops = node && !node.self ? linkHops(node, t('realm.member.thisNode'), nameOf, firstHopName) : [];
  const yesNo = (value: boolean | null | undefined, yes: Parameters<typeof t>[0], no: Parameters<typeof t>[0]) =>
    value === null || value === undefined ? null : t(value ? yes : no);

  return (
    <Drawer open={node !== null} onOpenChange={(open) => !open && onClose()} side="right" size="md" modal={modal}
      title={<Row gap="var(--stratum-space-4)" wrap={false}>
        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{name}</span>
        {node?.self && <Badge size="sm" variant="accent">{t('realm.member.thisNode')}</Badge>}
      </Row>}
      description={node ? <NodeId value={node.node_id} /> : undefined}
      actions={manageable ? <Button size="sm" variant="default" onClick={() => onManage!(node!)}>{t('node.manage')}</Button> : undefined}>
      {node && (
        <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
          <Row gap="var(--stratum-space-5)">
            {node.self
              ? <StatusDot status="ok" size="sm" labelVisible label={t('realm.member.thisNode')} />
              : node.online === null
                ? <Absent>{t('realm.notObserved')}</Absent>
                : <StatusDot status={node.online ? 'ok' : 'inactive'} size="sm" labelVisible label={t(node.online ? 'realm.online' : 'realm.offline')} />}
            {realm && !node.self && <TierBadge fields={realm} firstHopName={firstHopName} />}
          </Row>

          <StateMatrix layout="grid" size="sm" label={t('realm.member.state')} unobservedLabel={t('realm.notObserved')} dimensions={[
            { key: 'realm', label: t('realm.col.realm'), value: realm?.name || null, status: 'info' },
            { key: 'epoch', label: t('realm.col.epoch'), value: node.behind ? t('realm.member.behind') : node.epoch !== undefined ? t('realm.member.current', { epoch: node.epoch }) : t('realm.member.currentPlain'),
              status: node.behind ? 'degraded' : 'ok', note: node.behind ? t('realm.member.behindHelp') : undefined },
            { key: 'public', label: t('realm.member.public'), value: yesNo(node.public_address, 'realm.yes', 'realm.no'), status: node.public_address ? 'ok' : 'info' },
            { key: 'mapping', label: t('realm.member.portMapping'), value: yesNo(node.transit?.port_mapping, 'realm.member.offers', 'realm.member.notOffered'), status: node.transit?.port_mapping ? 'ok' : 'info' },
            { key: 'transit', label: t('realm.member.transit'), value: yesNo(node.transit?.serve, 'realm.member.willing', 'realm.member.notWilling'), status: node.transit?.serve ? 'ok' : 'info' },
          ]} />

          {!node.self && <section style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
            <PageHeader level={2} size="sm" title={t('node.link')} description={t(node.link.shape === 'handoff' ? 'node.linkHelpHandoff' : 'node.linkHelp')} />
            <Row gap="var(--stratum-space-6)">
              <LinkCell link={node.link} offline={node.online === false} viaName={node.link.via ? nameOf(node.link.via) : undefined} handoffRealm={firstHopName} />
              {hops.length > 0 && node.online !== false && <PathChain hops={hops} size="sm" separator="→" />}
            </Row>
            {node.routes_using !== undefined && (
              <span style={{ color: 'var(--stratum-text-secondary)', fontSize: 'var(--stratum-text-sm)' }}>
                {node.routes_using > 0 ? t('node.usedBy', { count: node.routes_using }) : t('node.unused')}
              </span>
            )}
          </section>}

          <section style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
            <PageHeader level={2} size="sm" title={t('realm.member.addresses')} description={t('realm.member.addressesHelp')} />
            <Table<AddressView> data={node.addresses} rowKey={(row) => `${row.inbound_id}|${row.address}`} density="compact" edge="flush"
              aria-label={t('realm.member.addresses')}
              emptyState={node.public_address === null ? t('realm.notObserved') : t('realm.member.noAddresses')}
              columns={[
                { key: 'address', header: t('realm.col.address'), cell: (row) => <span style={{ fontFamily: 'var(--stratum-font-mono)' }}>{row.address}</span> },
                { key: 'protocol', header: t('realm.col.protocol'), cell: (row) => row.protocol },
                { key: 'scope', header: t('realm.col.scope'), cell: (row) => <Badge size="xs" variant={row.public ? 'info' : 'neutral'}>{t(row.public ? 'realm.reach.publicShort' : 'realm.reach.private')}</Badge> },
              ]} />
          </section>

          {tier && answers && !node.self && (
            <section style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
              <PageHeader level={2} size="sm" title={t('tier.capabilities')} />
              <CapabilityGrid size="sm" layout="detailed" showLegend={false} label={t('tier.capabilities')} subjectHeader={t('tier.capability')}
                labelConfirmed={t('tier.cap.yes')} labelUnsupported={t('tier.cap.no')} labelUnconfirmed={t('tier.cap.unknown')} labelNotApplicable={t('tier.cap.na')}
                columns={[{ id: 'tier', label: name }]}
                subjects={CAPABILITIES.map((key) => ({ id: key, label: t(`tier.cap.${key}`), capabilities: { tier: cell(answers[key]) } }))} />
            </section>
          )}
        </div>
      )}
    </Drawer>
  );
}
