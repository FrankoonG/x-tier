/** Account rules match the bridge; passwords are measured as UTF-8, never trimmed. */
export function usernameError(value: string): string | null {
  return /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$/.test(value)
    ? null
    : 'Use 1–64 letters, numbers, _, ., @ or -, starting with a letter or number.';
}

export function passwordError(value: string): string | null {
  const bytes = new TextEncoder().encode(value).length;
  return bytes >= 12 && bytes <= 72 ? null : 'Use a password of 12–72 UTF-8 bytes.';
}
