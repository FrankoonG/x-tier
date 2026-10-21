/* The framework's built-in text (close buttons, empty states, accessible
 * names, announcements) in the panel's language. Plain strings map one to one
 * onto `stratum.<group>.<key>` dictionary entries; strings that interpolate
 * are built per area in the sibling files. Pure, so it runs under Node. */
import type { StratumStrings } from '@stratum/ui';
import { componentStringsA } from '../../../../ui-framework/src/providers/_strings/components-a.ts';
import { componentStringsB } from '../../../../ui-framework/src/providers/_strings/components-b.ts';
import { dataStrings } from '../../../../ui-framework/src/providers/_strings/data.ts';
import { networkStrings } from '../../../../ui-framework/src/providers/_strings/network.ts';
import { ADDRESS_MESSAGES } from '../../../../ui-framework/src/network/AddressInput/address.ts';
import { PORT_LIST_MESSAGES } from '../../../../ui-framework/src/network/PortRangeInput/portRange.ts';
import type { MessageKey } from '../en.ts';
import { componentsAFunctions } from './components-a.ts';
import { componentsBFunctions } from './components-b.ts';
import { dataFunctions } from './data.ts';
import { networkFunctions } from './network.ts';
import type { Translate } from './types.ts';

/** The framework's English defaults, assembled the same way its provider does. */
export const STRATUM_DEFAULTS: StratumStrings = {
  ...componentStringsA,
  ...componentStringsB,
  ...dataStrings,
  ...networkStrings,
  address: ADDRESS_MESSAGES,
  portList: PORT_LIST_MESSAGES,
};

type Groups = Record<string, Record<string, unknown>>;

export function stratumFunctions(t: Translate): Groups {
  return { ...componentsAFunctions(t), ...componentsBFunctions(t), ...dataFunctions(t), ...networkFunctions(t) } as Groups;
}

export function buildStratumStrings(t: Translate): StratumStrings {
  const functions = stratumFunctions(t);
  const built: Groups = {};
  for (const [group, entries] of Object.entries(STRATUM_DEFAULTS as unknown as Groups)) {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(entries)) {
      out[key] = typeof value === 'function'
        ? (functions[group]?.[key] ?? value)
        : t(`stratum.${group}.${key}` as MessageKey);
    }
    built[group] = out;
  }
  return built as unknown as StratumStrings;
}
