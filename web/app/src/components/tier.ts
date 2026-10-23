/* What a tier means, from the daemon's tier fields only (16 §1.4, §3.10).
 *
 * The panel never decides who may do what to whom: the daemon's tier
 * decision is the one source (10 §4.2). This module only names a reported
 * tier and spells out the fixed capability table of 10 §4.3 for it. A first
 * hop realm is the daemon's `first_hop_realm`, put into fixed wording. Pure,
 * so the rules are unit-tested. */
import type { MessageKey } from '../i18n/en.ts';
import type { Tier, TierFields } from '../api/realms.ts';

export const TIERS: readonly Tier[] = ['member', 'full_control', 'direct_forward', 'via_forward', 'visible'];

export type TierVariant = 'accent' | 'success' | 'info' | 'warning' | 'neutral';

/** The capabilities of 10 §4.3, in the order the popover lists them. */
export const CAPABILITIES = ['manage', 'egress', 'transit', 'operate'] as const;
export type Capability = (typeof CAPABILITIES)[number];

/** yes, no, or yes only through the first hop realm (via forwarding). */
export type CapabilityAnswer = 'yes' | 'no' | 'via_first_hop';

const TABLE: Record<Tier, Record<Capability, CapabilityAnswer>> = {
  member: { manage: 'yes', egress: 'yes', transit: 'yes', operate: 'yes' },
  full_control: { manage: 'yes', egress: 'yes', transit: 'yes', operate: 'yes' },
  direct_forward: { manage: 'no', egress: 'yes', transit: 'yes', operate: 'no' },
  via_forward: { manage: 'no', egress: 'via_first_hop', transit: 'via_first_hop', operate: 'no' },
  visible: { manage: 'no', egress: 'no', transit: 'no', operate: 'no' },
};

export function isTier(value: unknown): value is Tier {
  return typeof value === 'string' && (TIERS as readonly string[]).includes(value);
}

/** The reported tier, or null when the daemon reported none. */
export function reportedTier(fields: TierFields | null | undefined): Tier | null {
  return fields && isTier(fields.tier) ? fields.tier : null;
}

export function capabilities(tier: Tier): Record<Capability, CapabilityAnswer> {
  return TABLE[tier];
}

/** Write operations on a realm appear only for a member or a full controller (16 §1.4). */
export function canOperate(fields: TierFields | null | undefined): boolean {
  const tier = reportedTier(fields);
  return tier === 'member' || tier === 'full_control';
}

export function tierVariant(tier: Tier): TierVariant {
  switch (tier) {
    case 'member': return 'accent';
    case 'full_control': return 'success';
    case 'direct_forward': return 'info';
    case 'via_forward': return 'warning';
    default: return 'neutral';
  }
}

export interface TierText {
  label: MessageKey;
  /** Placeholders the label takes; only via forwarding names a realm. */
  vars?: Record<string, string>;
  definition: MessageKey;
  /** The fixed sentence about the first hop, for via forwarding only. */
  firstHop?: MessageKey;
}

/**
 * The words for a tier. `firstHopName` resolves the daemon's
 * `first_hop_realm` to a display name; without one the realm ID is shown.
 */
export function tierText(fields: TierFields, firstHopName?: string): TierText | null {
  const tier = reportedTier(fields);
  if (!tier) return null;
  const definition = `tier.${tier}.definition` as MessageKey;
  if (tier === 'via_forward') {
    const realm = firstHopName || fields.first_hop_realm || '';
    return realm
      ? { label: 'tier.via_forward.labelVia', vars: { realm }, definition, firstHop: 'tier.via_forward.firstHop' }
      : { label: 'tier.via_forward.label', definition };
  }
  return { label: `tier.${tier}.label` as MessageKey, definition };
}
