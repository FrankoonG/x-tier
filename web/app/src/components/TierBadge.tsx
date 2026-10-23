/* ===========================================================================
 * TIER BADGE
 *
 * The one way the panel says how this node relates to a realm or a node:
 * member, full control, direct forward, via forward (first hop C) or visible
 * (16 §3.10). The words and the capability table come from the daemon's tier
 * fields and the fixed table of 10 §4.3; nothing here works a tier out.
 *
 * The full form adds an info button that opens the explanation: a one-line
 * definition, the four capabilities and, for via forwarding, the sentence
 * about the first hop. The compact form (panel navigation, dense rows) is the
 * badge alone.
 * ======================================================================== */
import { Badge, Button, CapabilityGrid, IconInfo, Popover } from '@stratum/ui';
import type { CapabilityValue } from '@stratum/ui';
import type { TierFields } from '../api/realms';
import { useT } from '../i18n';
import { CAPABILITIES, capabilities, reportedTier, tierText, tierVariant } from './tier';

interface TierBadgeProps {
  fields: TierFields;
  /** Display name of the daemon's `first_hop_realm`, when the caller knows it. */
  firstHopName?: string;
  /** Badge only, no explanation (navigation, map headers). */
  compact?: boolean;
  size?: 'xs' | 'sm';
}

export function TierBadge({ fields, firstHopName, compact, size = 'sm' }: TierBadgeProps) {
  const { t } = useT();
  const tier = reportedTier(fields);
  const text = tierText(fields, firstHopName);
  if (!tier || !text) return null;
  const label = t(text.label, text.vars);
  const badge = <Badge size={size} variant={tierVariant(tier)}>{label}</Badge>;
  if (compact) return badge;

  const answers = capabilities(tier);
  const realm = text.vars?.realm ?? '';
  const cell = (answer: string): CapabilityValue => answer === 'yes' ? 'confirmed'
    : answer === 'no' ? 'unsupported'
      : { state: 'confirmed', note: t('tier.cap.viaFirstHop', { realm }) };

  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-1)', verticalAlign: 'middle' }}>
      {badge}
      <Popover placement="bottom-start" aria-label={t('tier.about', { tier: label })}
        trigger={<Button size="xs" variant="ghost" iconOnly icon={<IconInfo />} aria-label={t('tier.about', { tier: label })} />}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-5)', maxInlineSize: '26rem' }}>
          <strong>{label}</strong>
          <span style={{ color: 'var(--stratum-text-secondary)', fontSize: 'var(--stratum-text-sm)' }}>{t(text.definition)}</span>
          {text.firstHop && <span style={{ fontSize: 'var(--stratum-text-sm)' }}>{t(text.firstHop, { realm })}</span>}
          <CapabilityGrid size="sm" layout="detailed" showLegend={false} label={t('tier.capabilities')}
            subjectHeader={t('tier.capability')}
            labelConfirmed={t('tier.cap.yes')} labelUnsupported={t('tier.cap.no')}
            labelUnconfirmed={t('tier.cap.unknown')} labelNotApplicable={t('tier.cap.na')}
            columns={[{ id: 'tier', label }]}
            subjects={CAPABILITIES.map((key) => ({ id: key, label: t(`tier.cap.${key}`), capabilities: { tier: cell(answers[key]) } }))} />
        </div>
      </Popover>
    </span>
  );
}
