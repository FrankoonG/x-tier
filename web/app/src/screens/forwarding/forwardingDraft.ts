/* Pure parsing for a pasted, origin-signed forwarding intent. The panel never
 * edits the document: it checks the shape the daemon will insist on, shows
 * what it says, and sends it verbatim. */
import type { ForwardSpec } from '../../api/forwarding.ts';
import { ID_PATTERN } from '../network/address.ts';

export const MAX_INTENT_BYTES = 64 * 1024;
const INTENT_FIELDS = new Set(['enabled', 'spec', 'manifest']);

export interface ParsedIntent {
  id: string;
  intent: Record<string, unknown>;
  spec: ForwardSpec;
  enabled: boolean;
  /** Seconds until the spec expires; negative once expired; null when unreadable. */
  expiresIn: number | null;
  /** Problems the daemon will refuse, phrased for the operator. Empty when none are known. */
  problems: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Throws when the text is not one intent object; otherwise reports what it found. */
export function parseIntent(text: string, localNodeId: string | null, now = Date.now()): ParsedIntent {
  const trimmed = text.trim();
  if (!trimmed) throw new Error('Paste the signed intent.');
  if (new TextEncoder().encode(trimmed).length > MAX_INTENT_BYTES) throw new Error('The intent is larger than 64 KiB.');
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error('This is not valid JSON.');
  }
  if (!isRecord(parsed)) throw new Error('The intent must be one JSON object.');
  const unknown = Object.keys(parsed).filter((key) => !INTENT_FIELDS.has(key));
  if (unknown.length) throw new Error(`Unknown field${unknown.length > 1 ? 's' : ''}: ${unknown.join(', ')}.`);
  if (!isRecord(parsed.spec)) throw new Error('The intent has no spec object.');
  if (!isRecord(parsed.manifest)) throw new Error('The intent has no signed manifest.');
  if (typeof parsed.enabled !== 'boolean') throw new Error('The intent must say whether it is enabled.');
  const spec = parsed.spec as unknown as ForwardSpec;
  if (typeof spec.id !== 'string' || !ID_PATTERN.test(spec.id)) throw new Error('spec.id is missing or not a valid ID.');

  const problems: string[] = [];
  if (localNodeId && spec.forward !== localNodeId) problems.push('It names another node as the forwarder, so this node will refuse it.');
  const expires = typeof spec.expires_at === 'string' ? Date.parse(spec.expires_at) : Number.NaN;
  const expiresIn = Number.isFinite(expires) ? Math.floor((expires - now) / 1000) : null;
  if (expiresIn !== null && expiresIn <= 0) problems.push('It has already expired. Ask the origin node for a fresh one.');
  return { id: spec.id, intent: parsed, spec, enabled: parsed.enabled, expiresIn, problems };
}

/** One line for a table or preview: `tcp 0.0.0.0:8443 → 192.0.2.10:443`. */
export function specSummary(spec: Pick<ForwardSpec, 'protocol' | 'listen' | 'target'>): string {
  return `${String(spec.protocol ?? '').toUpperCase()} ${spec.listen ?? '?'} → ${spec.target ?? '?'}`;
}
