import { translate } from '../i18n/core.ts';
import type { MessageKey } from '../i18n/en.ts';

type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;
const english: Translate = (key, vars) => translate('en', key, vars);

/** Account rules match the bridge; passwords are measured as UTF-8, never trimmed. */
export function usernameError(value: string, t: Translate = english): string | null {
  return /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$/.test(value)
    ? null
    : t('auth.username');
}

export function passwordError(value: string, t: Translate = english): string | null {
  const bytes = new TextEncoder().encode(value).length;
  return bytes >= 12 && bytes <= 72 ? null : t('auth.password');
}
