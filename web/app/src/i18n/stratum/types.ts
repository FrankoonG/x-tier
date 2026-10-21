/* Types shared by the per-area builders of the framework's built-in text. */
import type { MessageKey } from '../en.ts';

export type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;

type AnyFunction = (...args: any[]) => string;
type FunctionKeys<T> = { [K in keyof T]: T[K] extends AnyFunction ? K : never }[keyof T];

/** The function-valued strings of each group; groups without any are left out. */
export type FunctionStrings<S> = {
  [G in keyof S as [FunctionKeys<S[G]>] extends [never] ? never : G]: Pick<S[G], FunctionKeys<S[G]>>;
};

/** Argument lists to try each function string with: the English rendering
 * through the dictionary must equal the framework's own default for each. */
export type FunctionSamples<S> = {
  [G in keyof FunctionStrings<S>]: {
    [K in keyof FunctionStrings<S>[G]]: FunctionStrings<S>[G][K] extends AnyFunction
      ? Parameters<FunctionStrings<S>[G][K]>[]
      : never;
  };
};
