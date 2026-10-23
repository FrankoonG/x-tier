/* R1 (16 §1.1): one action, one place. On every list page and realm page, a
 * review (a MutationDialog spec) or a dialog that leads to one is opened by
 * exactly one control. This reads the screens' source: each control handler
 * that opens a review or an editor may appear once per file. Opening the same
 * editor for a new object (the header) and for an existing one (the row) is
 * one action with different arguments, so the argument is part of the key. */
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';

const root = new URL('./', import.meta.url);
const files = (readdirSync(root, { recursive: true }) as string[])
  .map((name) => name.replaceAll('\\', '/'))
  .filter((name) => name.endsWith('.tsx'));

/** Handlers that open a review or a dialog leading to one. */
const OPENS = /\b(review\w*|bulk\w*|openEditor|setCreating|setImporting|setInviting|setRenaming|mutation\.open)\s*\(/;

function handlers(source: string): string[] {
  const out: string[] = [];
  const attribute = /\bon(?:Click|Select|CheckedChange|RowClick)=\{/g;
  for (let match = attribute.exec(source); match; match = attribute.exec(source)) {
    let depth = 1;
    let at = match.index + match[0].length;
    const start = at;
    while (at < source.length && depth > 0) {
      if (source[at] === '{') depth++;
      else if (source[at] === '}') depth--;
      at++;
    }
    const body = source.slice(start, at - 1).replace(/\s+/g, ' ').trim();
    if (OPENS.test(body)) out.push(body);
  }
  return out;
}

test('every review on a page is opened by one control', () => {
  let checked = 0;
  for (const name of files) {
    const seen = new Map<string, number>();
    for (const handler of handlers(readFileSync(new URL(name, root), 'utf8'))) {
      seen.set(handler, (seen.get(handler) ?? 0) + 1);
      checked++;
    }
    for (const [handler, count] of seen) assert.equal(count, 1, `${name}: "${handler}" opens the same review from ${count} controls`);
  }
  assert.ok(checked > 10, 'the guard found the handlers it is meant to check');
});

test('the realm page has each realm action in exactly one place', () => {
  const source = readFileSync(new URL('Realm.tsx', root), 'utf8');
  for (const action of ['reviewKick', 'reviewRotate', 'setRenaming(true)', 'setInviting(true)']) {
    const uses = source.split(action).length - 1;
    // Defined once (or a state setter) and used from one control.
    assert.ok(uses <= 2, `${action} appears ${uses} times`);
  }
  assert.equal(source.split('reviewLeave(false)').length - 1, 1);
  assert.equal(source.split('reviewLeave(true)').length - 1, 1);
});
