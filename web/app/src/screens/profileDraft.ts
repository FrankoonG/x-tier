export type ProfileKind = 'vless' | 'socks';

export interface ProfileDraft {
  kind: ProfileKind;
  id: string;
  username: string;
  credential: string;
  submitted: boolean;
}

/**
 * Returns a fresh, non-sensitive profile draft.
 *
 * Explicitly discarding the editor, completing a write, or leaving an unknown
 * outcome clears the credential. Returning from a known unapplied preview
 * preserves the draft so the operator can continue editing.
 */
export function discardProfileDraft(): ProfileDraft {
  return {
    kind: 'vless',
    id: '',
    username: '',
    credential: '',
    submitted: false,
  };
}
