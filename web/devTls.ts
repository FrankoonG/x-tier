import { readFileSync } from 'node:fs';
import type { ServerOptions } from 'node:https';

/** Dev keys are supplied from protected local storage, never from the checkout. */
export function devTLS(required: boolean): ServerOptions | undefined {
  const certificatePath = process.env.XTIER_DEV_TLS_CERT;
  const keyPath = process.env.XTIER_DEV_TLS_KEY;
  if (!certificatePath && !keyPath && !required) return undefined;
  if (!certificatePath || !keyPath) {
    throw new Error('Set XTIER_DEV_TLS_CERT and XTIER_DEV_TLS_KEY to run the HTTPS dev server.');
  }
  return { cert: readFileSync(certificatePath), key: readFileSync(keyPath), minVersion: 'TLSv1.2' };
}
