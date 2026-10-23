/* How one member's state reads, shared by the members table and the member
 * drawer: online, epoch, reachability and the current link. Unobserved is
 * never shown as offline or idle (A-004). */
import { Badge, Latency, Row, StatusDot, Tooltip } from '@stratum/ui';
import type { BadgeVariant } from '@stratum/ui';
import type { LinkView, MemberView } from '../../api/realms';
import type { MessageKey } from '../../i18n';
import { useT } from '../../i18n';
import { Absent } from '../../components/Absent';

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

export function LinkCell({ link, self, viaName }: { link: LinkView; self?: boolean; viaName?: string }) {
  const { t } = useT();
  if (self) return <Absent />;
  if (link.shape === 'unobserved') return <Absent>{t('realm.notObserved')}</Absent>;
  const known = LINK[link.shape];
  if (!known) return <span style={{ color: 'var(--stratum-text-muted)' }}>{t('realm.link.none')}</span>;
  return (
    <Row gap="var(--stratum-space-3)" wrap={false}>
      <Badge size="xs" variant={link.healthy === false ? 'warning' : known.variant}>
        {t(known.key, { via: viaName ?? link.via ?? '' })}
      </Badge>
      {link.latency_ms !== undefined && <Latency ms={link.latency_ms} size="sm" />}
    </Row>
  );
}
