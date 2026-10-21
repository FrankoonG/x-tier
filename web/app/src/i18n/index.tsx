/* Minimal i18n: typed flat dictionaries, `{name}` interpolation, the choice
 * kept in localStorage. Missing translations fall back to English. */
import { createContext, Fragment, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { Select } from '@stratum/ui';
import { en, type MessageKey } from './en.ts';
import { currentLocale, initialLocale, setCurrentLocale, translate, type Locale } from './core.ts';

export { currentLocale, initialLocale, translate, type Locale };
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
  /** Like `t`, but placeholders may be React nodes (emphasis, links). */
  tx: (key: MessageKey, vars: Record<string, ReactNode>) => ReactNode;
  /** A daemon state token (`running`, `backed`, …) in words; unknown tokens pass through. */
  stateWord: (token: string) => string;
}

function interpolateNodes(text: string, vars: Record<string, ReactNode>): ReactNode {
  const parts = text.split(/(\{\w+\})/g);
  return parts.map((part, index) => {
    const name = /^\{(\w+)\}$/.exec(part)?.[1];
    return name && name in vars ? <Fragment key={index}>{vars[name]}</Fragment> : part;
  });
}

function stateKey(token: string): MessageKey | null {
  const key = `state.${token}`;
  return key in en ? (key as MessageKey) : null;
}

const Context = createContext<I18n>({
  locale: 'en', setLocale: () => {}, t: (key, vars) => translate('en', key, vars),
  tx: (key, vars) => interpolateNodes(translate('en', key), vars),
  stateWord: (token) => { const key = stateKey(token); return key ? translate('en', key) : token; },
});

/* Set before the re-render, not in an effect: screen readers and CJK font
 * selection read it, and the framework's date and number formatters default
 * to it, so the render that shows the new language must already see it. */
function applyDocumentLanguage(locale: Locale) {
  if (typeof document !== 'undefined') document.documentElement.lang = locale === 'zh' ? 'zh-CN' : locale;
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    let stored: string | null = null;
    try { stored = localStorage.getItem(STORAGE_KEY); } catch { /* storage unavailable */ }
    const first = initialLocale(stored, typeof navigator === 'undefined' ? [] : navigator.languages);
    applyDocumentLanguage(first);
    setCurrentLocale(first);
    return first;
  });
  const setLocale = useCallback((next: Locale) => {
    applyDocumentLanguage(next);
    setCurrentLocale(next);
    setLocaleState(next);
    try { localStorage.setItem(STORAGE_KEY, next); } catch { /* storage unavailable */ }
  }, []);
  const value = useMemo<I18n>(() => ({
    locale, setLocale,
    t: (key, vars) => translate(locale, key, vars),
    tx: (key, vars) => interpolateNodes(translate(locale, key), vars),
    stateWord: (token) => { const key = stateKey(token); return key ? translate(locale, key) : token; },
  }), [locale, setLocale]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useT() {
  return useContext(Context);
}

const SHORT: Record<Locale, string> = { en: 'EN', zh: '中', ko: '한' };

export function LanguageSwitcher({ size = 'sm', compact = false }: { size?: 'sm' | 'md'; compact?: boolean }) {
  const { locale, setLocale, t } = useT();
  return (
    <Select size={size} aria-label={t('shell.language')} value={locale} options={LOCALES}
      renderValue={compact ? (option) => (option ? SHORT[option.value as Locale] : '') : undefined}
      onChange={(value) => value && setLocale(value as Locale)} style={{ inlineSize: compact ? '3.75rem' : '7.5rem' }} />
  );
}

export type { MessageKey };
