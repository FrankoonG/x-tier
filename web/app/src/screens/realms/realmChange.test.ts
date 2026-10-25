import assert from 'node:assert/strict';
import test from 'node:test';
import type { RealmChange } from '../../api/realms.ts';
import { en } from '../../i18n/en.ts';
import { effectKey } from './realmChange.ts';

const change = (fields: Partial<RealmChange>): RealmChange => ({ action: 'realm-kick', dry_run: true, ...fields });

test('a rotation names the epoch step only when both ends are known', () => {
  assert.equal(effectKey(change({ from_epoch: 2, to_epoch: 3 }), 'rotation'), 'realm.effect.rotation');
  // A leave is rotated by another member: the daemon gives only where it starts.
  const leave = change({ action: 'realm-leave', from_epoch: 2, leave: 'request_rotation' });
  assert.equal(effectKey(leave, 'rotation'), 'realm.effect.rotationReplaces');
  assert.equal(effectKey(change({}), 'rotation'), 'realm.effect.rotationUnstepped');
});

test('no rotation sentence is left with an empty epoch slot', () => {
  const fill = (text: string, vars: Record<string, string | number>) => text.replace(/\{(\w+)\}/g, (_, name: string) => String(vars[name] ?? ''));
  for (const fields of [{ from_epoch: 2, to_epoch: 3 }, { from_epoch: 2 }, {}] as Partial<RealmChange>[]) {
    const subject = change(fields);
    const key = effectKey(subject, 'rotation')!;
    const text = fill(en[key], { from: subject.from_epoch ?? '', to: subject.to_epoch ?? '' });
    assert.doesNotMatch(text, /→\s*;|epoch\s*[;,]|→\s*$/, text);
  }
});

test('tree and forward effects keep their own wording', () => {
  assert.equal(effectKey(change({ action: 'realm-mark-last-layer' }), 'descendants_via_forward'), 'realm.effect.descendantsViaForwardLater');
  assert.equal(effectKey(change({ action: 'realm-release', deletes: ['r1'] }), 'keys_deleted'), 'realm.effect.keysDeletedOf');
  assert.equal(effectKey(change({ action: 'realm-leave' }), 'keys_deleted'), 'realm.effect.keysDeleted');
  assert.equal(effectKey(change({}), 'not_a_code'), undefined);
});
