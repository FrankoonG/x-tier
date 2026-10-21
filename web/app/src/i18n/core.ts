/* Pure i18n functions, separate from React so they run under the Node test runner. */
import { en, type MessageKey } from './en.ts';
import { zh } from './zh.ts';
import { ko } from './ko.ts';

export type Locale = 'en' | 'zh' | 'ko';
export const DICTIONARIES = { en, zh, ko } as const;

export function initialLocale(stored: string | null, browser: readonly string[]): Locale {
  if (stored === 'en' || stored === 'zh' || stored === 'ko') return stored;
  for (const language of browser) {
    const base = language.toLowerCase().split('-')[0];
    if (base === 'zh' || base === 'ko' || base === 'en') return base;
  }
  return 'en';
}

/* The locale the provider last chose, for text built outside React (the error
 * catalogue, pure helpers). English until the provider sets it. */
let current: Locale = 'en';

export function currentLocale(): Locale {
  return current;
}

export function setCurrentLocale(locale: Locale): void {
  current = locale;
}

export function translate(locale: Locale, key: MessageKey, vars?: Record<string, string | number>): string {
  const text: string = DICTIONARIES[locale][key] ?? en[key];
  return vars ? text.replace(/\{(\w+)\}/g, (all, name: string) => (name in vars ? String(vars[name]) : all)) : text;
}
