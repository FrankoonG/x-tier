import assert from 'node:assert/strict';
import test from 'node:test';
import { DICTIONARIES, initialLocale, translate } from './core.ts';

test('every locale has exactly the English keys, none empty', () => {
  const keys = Object.keys(DICTIONARIES.en).sort();
  for (const [locale, dictionary] of Object.entries(DICTIONARIES)) {
    assert.deepEqual(Object.keys(dictionary).sort(), keys, locale);
    for (const [key, text] of Object.entries(dictionary)) assert.ok(text.trim(), `${locale} ${key}`);
  }
});

test('placeholders survive translation', () => {
  for (const [key, text] of Object.entries(DICTIONARIES.en)) {
    const names = (text.match(/\{\w+\}/g) ?? []).sort();
    for (const dictionary of [DICTIONARIES.zh, DICTIONARIES.ko]) {
      assert.deepEqual(((dictionary as Record<string, string>)[key]!.match(/\{\w+\}/g) ?? []).sort(), names, key);
    }
  }
  assert.equal(translate('zh', 'shell.apiVersion', { version: 1 }), '控制 API v1');
});

test('the stored choice wins, then the browser, then English', () => {
  assert.equal(initialLocale('ko', ['zh-CN']), 'ko');
  assert.equal(initialLocale(null, ['fr-FR', 'zh-TW']), 'zh');
  assert.equal(initialLocale('xx', ['fr-FR']), 'en');
});
