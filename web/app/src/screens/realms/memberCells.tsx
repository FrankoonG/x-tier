/* How one member's state reads, shared by the members table and the member
 * drawer: online, epoch, reachability and the current link. Unobserved is
 * never shown as offline or idle (A-004). */
import { Badge, HealthBar, Latency, Row, StatusDot, Tooltip } from '@stratum/ui';
import type { BadgeVariant } from '@stratum/ui';
import type { LinkView, MemberView, RealmSummary } from '../../api/realms';
import type { MessageKey } from '../../i18n';
import { useT } from '../../i18n';
import { Absent } from '../../components/Absent';
import { epochState } from './realmView';

/** A realm's members online out of all, with a small bar; "—" when not observed or removed. */
export function RealmMembersCell({ realm }: { realm: RealmSummary }) {
  const { t } = useT();
  if (realm.status === 'kicked' || realm.status === 'left') return <Absent />;
  const online = realm.members_online;
  return (
    <Row gap="var(--stratum-space-5)" wrap={false}>
      <span style={{ fontVariantNumeric: 'tabular-nums', minInlineSize: '3.2em' }}>
        {online === null ? <Absent /> : online}<span style={{ color: 'var(--stratum-text-muted)' }}> / {realm.members}</span>
      </span>
      {online !== null && realm.members > 0 && (
        <div style={{ inlineSize: 72 }}>
          <HealthBar size="sm" showLegend={false} total={realm.members} label={t('realm.membersOnline', { online, total: realm.members })}
            segments={[{ id: 'online', label: t('realm.online'), count: online, status: 'ok' },
              { id: 'offline', label: t('realm.offline'), count: realm.members - online, status: 'inactive' }]} />
        </div>
      )}
    </Row>
  );
}

/** A realm's epoch and whether its members agree on it; the step for a realm this node was removed from. */
export function RealmEpochCell({ realm }: { realm: RealmSummary }) {
  const { t } = useT();
  if (realm.status === 'kicked' || realm.status === 'left') {
    const rotation = realm.last_rotation;
    return rotation ? <span style={{ fontVariantNumeric: 'tabular-nums' }}>{rotation.from_epoch} → {rotation.to_epoch}</span> : <Absent />;
  }
  const state = epochState(realm);
  if (!state) return <Absent />;
  return (
    <Row gap="var(--stratum-space-3)" wrap={false}>
      <span style={{ fontVariantNumeric: 'tabular-nums' }}>{realm.epoch}</span>
      {realm.members_behind > 0
        ? <Badge size="xs" variant="warning">{t(state.key, state.vars)}</Badge>
        : <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{t(state.key, state.vars)}</span>}
    </Row>
  );
}

export function OnlineCell({ member }: { member: MemberView }) {
  const { t } = useT();
  if (member.self) return <StatusDot status="ok" label={t('realm.member.thisNode')} labelVisible size="sm" />;
  if (member.online === null) return <Absent>{t('realm.notObserved')}</Absent>;
  return <StatusDot status={member.online ? 'ok' : 'inactive'} label={t(member.online ? 'realm.online' : 'realm.offline')} labelVisible size="sm" />;
}

export function EpochCell({ member }: { member: MemberView }) {
  const { t } = useT();
  if (member.behind) {
    return <Tooltip trigger={<Badge size="sm" variant="warning">{t('realm.member.behind')}</Badge>}>{t('realm.member.behindHelp')}</Tooltip>;
  }
  return <span style={{ color: 'var(--stratum-text-secondary)' }}>{member.epoch !== undefined ? t('realm.member.current', { epoch: member.epoch }) : t('realm.member.currentPlain')}</span>;
}

export function ReachCell({ member }: { member: MemberView }) {
  const { t } = useT();
  if (member.public_address === null) return <Absent>{t('realm.notObserved')}</Absent>;
  const main = member.addresses.find((address) => address.public) ?? member.addresses[0];
  return (
    <Row gap="var(--stratum-space-3)" wrap={false}>
      <Badge size="xs" variant={member.public_address ? 'info' : 'neutral'}>{t(member.public_address ? 'realm.reach.public' : 'realm.reach.relayOnly')}</Badge>
      {main && <span style={{ fontFamily: 'var(--stratum-font-mono)', fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>{main.address}</span>}
    </Row>
  );
}

const LINK: Record<string, { key: MessageKey; variant: BadgeVariant }> = {
  direct: { key: 'realm.link.direct', variant: 'success' },
  mapped: { key: 'realm.link.mapped', variant: 'info' },
  nested: { key: 'realm.link.nested', variant: 'info' },
  handoff: { key: 'realm.link.handoff', variant: 'accent' },
};

/**
 * How this node reaches a member, as the daemon reports it. A hand-off
 * without a named member (the daemon chooses one per session) names the
 * realm that carries it, `handoffRealm`, the realm's first-hop realm.
 *
 * A member the directory shows offline has no current link, whatever the
 * last sample said: a stopped daemon's port can still complete a TCP
 * handshake in the kernel, and a "Direct 0.2 ms" beside "Offline" read as a
 * live link (web/kicked-and-behind). It says "Not connected", as its map
 * card says "Offline" in place of the way to it (16 §4.4).
 */
export function LinkCell({ link, self, offline, viaName, handoffRealm }: { link: LinkView; self?: boolean; offline?: boolean; viaName?: string; handoffRealm?: string }) {
  const { t } = useT();
  if (self) return <Absent />;
  if (offline) return <span style={{ color: 'var(--stratum-text-muted)' }}>{t('realm.link.none')}</span>;
  if (link.shape === 'unobserved') return <Absent>{t('realm.notObserved')}</Absent>;
  const known = LINK[link.shape];
  if (!known) return <span style={{ color: 'var(--stratum-text-muted)' }}>{t('realm.link.none')}</span>;
  const via = viaName ?? link.via;
  const word = link.shape === 'handoff' && !via
    ? (handoffRealm ? t('map.handoffAt', { realm: handoffRealm }) : t('realm.link.handoffAny'))
    : t(known.key, { via: via ?? '' });
  return (
    <Row gap="var(--stratum-space-3)" wrap={false}>
      <Badge size="xs" variant={link.healthy === false ? 'warning' : known.variant}>{word}</Badge>
      {link.latency_ms !== undefined && <Latency ms={link.latency_ms} size="sm" />}
    </Row>
  );
}
