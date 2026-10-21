/* A translated state word inside a StateMatrix value. The matrix sets values in
 * the mono face, which suits tokens and IDs but spaces Chinese and Korean
 * words apart, so words opt back into the text face. */
export function Word({ children }: { children: string }) {
  return <span style={{ fontFamily: 'var(--stratum-font-sans)' }}>{children}</span>;
}
