/* The node drawer (16 §3.7), opened from the members table: everything this
 * node knows about one member. It holds no actions: kicking is the members
 * table's selection, and routes are built on the routes page (R1). Managing
 * the node remotely arrives with remote full control (14 WP2.10). */
import { Badge, CapabilityGrid, DescriptionList, Drawer, PageHeader, Row, Table } from '@stratum/ui';
import type { CapabilityValue } from '@stratum/ui';
import type { AddressView, MemberView, RealmSummary } from '../../api/realms';
import { useT } from '../../i18n';
import { NodeId } from '../../components/NodeId';
import { Absent } from '../../components/Absent';
import { TierBadge } from '../../components/TierBadge';
import { CAPABILITIES, capabilities, reportedTier } from '../../components/tier';
import { EpochCell, LinkCell, OnlineCell } from './memberCells';

interface Props {
  member: MemberView | null;
  realm: RealmSummary;
  nameOf: (nodeId: string) => string | undefined;
  onClose: () => void;
}

export function MemberDrawer({ member, realm, nameOf, onClose }: Props) {
  const { t } = useT();
  const name = member ? member.display_name || nameOf(member.node_id) || t('realm.member.unnamed') : '';
  const tier = reportedTier(realm);
  const answers = tier ? capabilities(tier) : null;
  const cell = (answer: string): CapabilityValue => answer === 'yes' ? 'confirmed' : answer === 'no' ? 'unsupported' : 'confirmed';

  return (
    <Drawer open={member !== null} onOpenChange={(open) => !open && onClose()} side="right" size="md"
      title={<Row gap="var(--stratum-space-4)" wrap={false}><span>{name}</span>{member?.self && <Badge size="sm" variant="accent">{t('realm.member.thisNode')}</Badge>}</Row>}
      description={member ? <NodeId value={member.node_id} /> : undefined}>
      {member && (
        <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <DescriptionList layout="inline" labelWidth="9rem" items={[
            { key: 'realm', label: t('realm.col.realm'), value: <Row gap="var(--stratum-space-3)" wrap={false}><span>{realm.name}</span>{!member.self && <TierBadge fields={realm} compact size="xs" />}</Row> },
            { key: 'online', label: t('realm.col.online'), value: <OnlineCell member={member} /> },
            { key: 'epoch', label: t('realm.col.epoch'), value: <EpochCell member={member} /> },
            { key: 'public', label: t('realm.member.public'), value: member.public_address === null ? <Absent /> : t(member.public_address ? 'realm.yes' : 'realm.no') },
            { key: 'mapping', label: t('realm.member.portMapping'), value: member.transit ? t(member.transit.port_mapping ? 'realm.member.offers' : 'realm.member.notOffered') : <Absent /> },
            { key: 'transit', label: t('realm.member.transit'), value: member.transit ? t(member.transit.serve ? 'realm.member.willing' : 'realm.member.notWilling') : <Absent /> },
            { key: 'link', label: t('realm.col.link'), value: <LinkCell link={member.link} self={member.self} viaName={member.link.via ? nameOf(member.link.via) : undefined} /> },
            { key: 'routes', label: t('realm.col.routesUsing'), value: member.self ? <Absent /> : t('realm.member.routesUsing', { count: member.routes_using }) },
          ]} />

          <PageHeader level={2} size="sm" title={t('realm.member.addresses')} description={t('realm.member.addressesHelp')} />
          <Table<AddressView> data={member.addresses} rowKey={(row) => `${row.inbound_id}|${row.address}`} density="compact"
            aria-label={t('realm.member.addresses')}
            emptyState={member.public_address === null ? t('realm.notObserved') : t('realm.member.noAddresses')}
            columns={[
              { key: 'address', header: t('realm.col.address'), cell: (row) => <span style={{ fontFamily: 'var(--stratum-font-mono)' }}>{row.address}</span> },
              { key: 'protocol', header: t('realm.col.protocol'), cell: (row) => row.protocol },
              { key: 'scope', header: t('realm.col.scope'), cell: (row) => <Badge size="xs" variant={row.public ? 'info' : 'neutral'}>{t(row.public ? 'realm.reach.publicShort' : 'realm.reach.private')}</Badge> },
            ]} />

          {tier && answers && !member.self && <>
            <PageHeader level={2} size="sm" title={t('tier.capabilities')} />
            <CapabilityGrid size="sm" layout="detailed" showLegend={false} label={t('tier.capabilities')} subjectHeader={t('tier.capability')}
              labelConfirmed={t('tier.cap.yes')} labelUnsupported={t('tier.cap.no')} labelUnconfirmed={t('tier.cap.unknown')} labelNotApplicable={t('tier.cap.na')}
              columns={[{ id: 'tier', label: name }]}
              subjects={CAPABILITIES.map((key) => ({ id: key, label: t(`tier.cap.${key}`), capabilities: { tier: cell(answers[key]) } }))} />
          </>}
        </div>
      )}
    </Drawer>
  );
}
