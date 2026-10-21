import { createContext, useContext, useMemo, type ReactNode } from 'react';
import { componentStringsA, type ComponentStringsA } from './_strings/components-a';
import { componentStringsB, type ComponentStringsB } from './_strings/components-b';
import { dataStrings, type DataStrings } from './_strings/data';
import { networkStrings, type NetworkStrings } from './_strings/network';
import { mergeStrings, type StringOverrides } from './_strings/merge';
import { ADDRESS_MESSAGES } from '../network/AddressInput/address';
import { PORT_LIST_MESSAGES } from '../network/PortRangeInput/portRange';

/**
 * Every piece of text the framework writes on its own: default button
 * labels, accessible names, empty states, announcements. Grouped by the
 * component that uses it. Strings that interpolate are functions.
 *
 * The English values are the defaults. An explicit prop on a component
 * always wins over the value here.
 */
export interface StratumStrings extends ComponentStringsA, ComponentStringsB, DataStrings, NetworkStrings {}

/** Any subset of {@link StratumStrings}; unnamed strings keep their value. */
export type StratumStringsOverrides = StringOverrides<StratumStrings>;

export const defaultStratumStrings: StratumStrings = {
  ...componentStringsA,
  ...componentStringsB,
  ...dataStrings,
  ...networkStrings,
  address: ADDRESS_MESSAGES,
  portList: PORT_LIST_MESSAGES,
};

const StratumStringsContext = createContext<StratumStrings>(defaultStratumStrings);

export interface StratumStringsProviderProps {
  /**
   * Replacement text. Partial: whatever is not given falls through to the
   * enclosing provider, and finally to the English defaults.
   */
  strings?: StratumStringsOverrides;
  children?: ReactNode;
}

/** Supplies the framework's built-in text, for localisation or rewording. */
export function StratumStringsProvider({ strings, children }: StratumStringsProviderProps) {
  const parent = useContext(StratumStringsContext);
  const value = useMemo(() => mergeStrings(parent, strings), [parent, strings]);
  return <StratumStringsContext.Provider value={value}>{children}</StratumStringsContext.Provider>;
}

/** The built-in text in effect here: the nearest provider's, else English. */
export function useStratumStrings(): StratumStrings {
  return useContext(StratumStringsContext);
}
