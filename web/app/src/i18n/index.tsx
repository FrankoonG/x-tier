/* Minimal i18n: typed flat dictionaries, `{name}` interpolation, the choice
 * kept in localStorage. Missing translations fall back to English. */
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { Select } from '@stratum/ui';
import type { MessageKey } from './en.ts';
import { initialLocale, translate, type Locale } from './core.ts';

export { initialLocale, translate, type Locale };
const STORAGE_KEY = 'xtier.locale';
export const LOCALES: { value: Locale; label: string }[] = [
  { value: 'en', label: 'English' },
  { value: 'zh', label: '中文' },
  { value: 'ko', label: '한국어' },
];

interface I18n {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: (key: MessageKey, vars?: Record<string, string | number>) => string;
}

const Context = createContext<I18n>({ locale: 'en', setLocale: () => {}, t: (key, vars) => translate('en', key, vars) });

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    let stored: string | null = null;
    try { stored = localStorage.getItem(STORAGE_KEY); } catch { /* storage unavailable */ }
    return initialLocale(stored, typeof navigator === 'undefined' ? [] : navigator.languages);
  });
  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    try { localStorage.setItem(STORAGE_KEY, next); } catch { /* storage unavailable */ }
    document.documentElement.lang = next === 'zh' ? 'zh-CN' : next;
  }, []);
  const value = useMemo<I18n>(() => ({ locale, setLocale, t: (key, vars) => translate(locale, key, vars) }), [locale, setLocale]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useT() {
  return useContext(Context);
}

export function LanguageSwitcher({ size = 'sm' }: { size?: 'sm' | 'md' }) {
  const { locale, setLocale, t } = useT();
  return (
    <Select size={size} aria-label={t('shell.language')} value={locale} options={LOCALES}
      onChange={(value) => value && setLocale(value as Locale)} style={{ inlineSize: '7.5rem' }} />
  );
}

export type { MessageKey };
