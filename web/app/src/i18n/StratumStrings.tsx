/* Hands the framework its built-in text in the operator's language. Sits
 * inside I18nProvider and outside every framework provider (toasts, tooltips),
 * so text those render follows the language too. */
import { useMemo, type ReactNode } from 'react';
import { StratumStringsProvider } from '@stratum/ui';
import { useT } from './index.tsx';
import { buildStratumStrings } from './stratum/index.ts';

export function StratumStringsBridge({ children }: { children: ReactNode }) {
  const { t } = useT();
  const strings = useMemo(() => buildStratumStrings(t), [t]);
  return <StratumStringsProvider strings={strings}>{children}</StratumStringsProvider>;
}
