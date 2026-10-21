import assert from 'node:assert/strict';
import test from 'node:test';
import { DICTIONARIES, translate, type Locale } from './core.ts';
import { STRATUM_DEFAULTS, buildStratumStrings } from './stratum/index.ts';
import { componentsASamples } from './stratum/components-a.ts';
import { componentsBSamples } from './stratum/components-b.ts';
import { dataSamples } from './stratum/data.ts';
import { networkSamples } from './stratum/network.ts';

type Groups = Record<string, Record<string, unknown>>;
type Fn = (...args: unknown[]) => string;

const defaults = STRATUM_DEFAULTS as unknown as Groups;
const samples = { ...componentsASamples, ...componentsBSamples, ...dataSamples, ...networkSamples } as unknown as Record<string, Record<string, unknown[][]>>;
const built = (locale: Locale) => buildStratumStrings((key, vars) => translate(locale, key, vars)) as unknown as Groups;

test('in English the panel supplies exactly the framework defaults', () => {
  const english = built('en');
  for (const [group, entries] of Object.entries(defaults)) {
    for (const [key, value] of Object.entries(entries)) {
      const name = `${group}.${key}`;
      if (typeof value === 'function') {
        const cases = samples[group]?.[key];
        assert.ok(cases && cases.length > 0, `${name} has no samples`);
        for (const args of cases) assert.equal((english[group]![key] as Fn)(...args), (value as Fn)(...args), `${name}(${JSON.stringify(args)})`);
      } else {
        assert.equal(english[group]![key], value, name);
      }
    }
  }
});

test('every stratum.* dictionary entry belongs to a framework string', () => {
  const leaves = new Set<string>();
  for (const [group, entries] of Object.entries(defaults)) for (const key of Object.keys(entries)) leaves.add(`stratum.${group}.${key}`);
  for (const key of Object.keys(DICTIONARIES.en).filter((k) => k.startsWith('stratum.'))) {
    const owner = key.split('.').slice(0, 3).join('.');
    assert.ok(leaves.has(owner), `${key} is not used`);
  }
});

test('Chinese and Korean fill every placeholder', () => {
  for (const locale of ['zh', 'ko'] as const) {
    const strings = built(locale);
    for (const [group, entries] of Object.entries(defaults)) {
      for (const [key, value] of Object.entries(entries)) {
        const outputs = typeof value === 'function'
          ? (samples[group]?.[key] ?? []).map((args) => (strings[group]![key] as Fn)(...args))
          : [strings[group]![key] as string];
        for (const text of outputs) {
          assert.equal(typeof text, 'string', `${locale} ${group}.${key}`);
          assert.ok(text.trim() && !/\{\w+\}/.test(text), `${locale} ${group}.${key}: ${text}`);
        }
      }
    }
  }
});
