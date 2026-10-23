/* The tier badge says what the daemon reported and nothing it worked out
 * itself (16 §1.4, §3.10). */
import assert from 'node:assert/strict';
import test from 'node:test';
import { translate } from '../i18n/core.ts';
import { CAPABILITIES, canOperate, capabilities, reportedTier, tierText, tierVariant, TIERS } from './tier.ts';

const en = (key: Parameters<typeof translate>[1], vars?: Record<string, string>) => translate('en', key, vars);

test('only a tier the daemon reports is named', () => {
  assert.equal(reportedTier({}), null);
  assert.equal(reportedTier({ tier: 'invisible' as never }), null);
  assert.equal(tierText({}), null);
  for (const tier of TIERS) assert.equal(reportedTier({ tier }), tier);
});

test('a same-realm member reads as member, not full control', () => {
  assert.equal(en(tierText({ tier: 'member' })!.label), 'Member');
  assert.equal(en(tierText({ tier: 'full_control' })!.label), 'Full control');
  assert.equal(tierVariant('member'), 'accent');
});

test('via forwarding names the first hop the daemon gave, in fixed words', () => {
  const named = tierText({ tier: 'via_forward', first_hop_realm: 'realm-cccccccccccccccccccccccccc' }, 'C');
  assert.equal(en(named!.label, named!.vars), 'Via forward (first hop C)');
  assert.equal(en(named!.firstHop!, named!.vars), 'C is marked as a last layer: to use nodes above C, the first hop must be a member of C.');
  // Without a resolved name the daemon's ID stands in; it is never guessed.
  const unnamed = tierText({ tier: 'via_forward', first_hop_realm: 'realm-cccccccccccccccccccccccccc' });
  assert.equal(unnamed!.vars!.realm, 'realm-cccccccccccccccccccccccccc');
  // No first hop reported: no sentence about one.
  assert.equal(tierText({ tier: 'via_forward' })!.firstHop, undefined);
  // A first hop on another tier is ignored.
  assert.equal(tierText({ tier: 'direct_forward', first_hop_realm: 'realm-cccccccccccccccccccccccccc' })!.vars, undefined);
});

test('the capability table is 10 §4.3', () => {
  assert.deepEqual(CAPABILITIES, ['manage', 'egress', 'transit', 'operate']);
  assert.deepEqual(capabilities('member'), { manage: 'yes', egress: 'yes', transit: 'yes', operate: 'yes' });
  assert.deepEqual(capabilities('full_control'), capabilities('member'));
  assert.deepEqual(capabilities('direct_forward'), { manage: 'no', egress: 'yes', transit: 'yes', operate: 'no' });
  assert.deepEqual(capabilities('via_forward'), { manage: 'no', egress: 'via_first_hop', transit: 'via_first_hop', operate: 'no' });
  assert.deepEqual(capabilities('visible'), { manage: 'no', egress: 'no', transit: 'no', operate: 'no' });
});

test('realm actions appear only for a member or a full controller', () => {
  assert.equal(canOperate({ tier: 'member' }), true);
  assert.equal(canOperate({ tier: 'full_control' }), true);
  for (const tier of ['direct_forward', 'via_forward', 'visible'] as const) assert.equal(canOperate({ tier }), false);
  assert.equal(canOperate({}), false);
  assert.equal(canOperate(null), false);
});

test('every tier has words in every language', () => {
  for (const locale of ['en', 'zh', 'ko'] as const) {
    for (const tier of TIERS) {
      const text = tierText({ tier, first_hop_realm: 'realm-cccccccccccccccccccccccccc' }, 'C')!;
      assert.ok(translate(locale, text.label, text.vars).length > 0);
      assert.ok(translate(locale, text.definition).length > 0);
    }
  }
});
