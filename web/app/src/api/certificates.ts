import {
  API_VERSION, CSRF_HEADER, currentControlSession, controlSessionGenerationMatches,
  notifyControlSessionLost,
} from './control.ts';
import { isHTTPS } from '../auth/secureTransport.ts';

export const CERTIFICATES_ROUTE = '/v1/web/certificates';

export interface CertificateInfo {
  id: string;
  name: string;
  domains: string[];
  issuer: string;
  not_before: string;
  not_after: string;
  fingerprint_sha256: string;
  self_signed: boolean;
  has_private_key: boolean;
  certificate_pem: string;
  in_use_by: string[];
}

export interface CertificateInventory {
  revision: number;
  certificates: CertificateInfo[];
  bindings: Record<string, string>;
  panel_hosts: string[];
}

export type CertificateOperation =
  | { action: 'generate'; id: string; name: string; domains: string[]; valid_days: number }
  | { action: 'import'; id: string; name: string; certificate_pem: string; private_key_pem?: string }
  | { action: 'delete'; id: string }
  | { action: 'bind'; usage: 'panel'; certificate_id: string };

export interface CertificateResult {
  dry_run: boolean;
  before_revision: number;
  after_revision: number;
}

const MESSAGES: Record<string, string> = {
  'webbridge.certificate_invalid': 'Check the certificate, matching private key and required fields.',
  'webbridge.certificate_exists': 'That certificate ID already exists. Choose another ID.',
  'webbridge.certificate_in_use': 'This certificate is in use. Change its bindings before deleting it.',
  'webbridge.certificate_unknown': 'The certificate no longer exists. Refresh the list.',
  'webbridge.certificate_revision_conflict': 'The certificate list changed. Refresh and review again.',
  'webbridge.certificate_unavailable': 'The certificate store is unavailable. Check the host.',
  'webbridge.certificate_commit_uncertain': 'The change may have applied. Refresh the list before making another change.',
  'webbridge.rate_limited': 'Too many requests. Wait before trying again.',
  'webbridge.session_invalid': 'Your session ended. Sign in again.',
  'webbridge.csrf_invalid': 'Your session changed. Sign in again.',
  'webbridge.https_required': 'Use HTTPS before entering passwords or private keys.',
};

export class CertificateFailure extends Error {
  readonly code: string;
  readonly outcome: 'not_applied' | 'unknown';
  constructor(code: string, outcome: 'not_applied' | 'unknown' = 'not_applied') {
    super(MESSAGES[code] ?? (outcome === 'unknown'
      ? 'No verified result was received. The change may have applied; refresh the list.'
      : 'The certificate request could not be completed.'));
    this.name = 'CertificateFailure';
    this.code = Object.hasOwn(MESSAGES, code) ? code : 'webbridge.certificate_request_failed';
    this.outcome = outcome;
  }
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}
function revision(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

async function request(path: string, method: string, body?: object, signal?: AbortSignal): Promise<Record<string, unknown>> {
  if (!isHTTPS()) throw new CertificateFailure('webbridge.https_required');
  const authority = currentControlSession();
  if (!authority) throw new CertificateFailure('webbridge.session_invalid');
  const applying = method !== 'GET' && (body as { dry_run?: boolean })?.dry_run === false;
  let response: Response;
  try {
    response = await fetch(path, {
      method, credentials: 'same-origin', redirect: 'error', cache: 'no-store',
      headers: { accept: 'application/json', [CSRF_HEADER]: authority.proof,
        ...(body ? { 'content-type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined, signal,
    });
  } catch {
    throw new CertificateFailure('transport', applying ? 'unknown' : 'not_applied');
  }
  const payload: unknown = await response.json().catch(() => null);
  if (!controlSessionGenerationMatches(authority.generation)) {
    throw new CertificateFailure('session_changed', applying ? 'unknown' : 'not_applied');
  }
  if (!response.ok) {
    const code = record(payload) && payload.api_version === API_VERSION && payload.ok === false
      && typeof payload.error_code === 'string' ? payload.error_code : '';
    if ((response.status === 401 && code === 'webbridge.session_invalid')
      || (response.status === 403 && code === 'webbridge.csrf_invalid')) {
      notifyControlSessionLost(authority.generation);
    }
    throw new CertificateFailure(code, applying && (code === 'webbridge.certificate_commit_uncertain'
      || !Object.hasOwn(MESSAGES, code)) ? 'unknown' : 'not_applied');
  }
  if (!record(payload) || payload.api_version !== API_VERSION || payload.ok !== true) {
    throw new CertificateFailure('malformed', applying ? 'unknown' : 'not_applied');
  }
  return payload;
}

export async function getCertificates(signal?: AbortSignal): Promise<CertificateInventory> {
  const data = await request(CERTIFICATES_ROUTE, 'GET', undefined, signal);
  if (!revision(data.revision) || !Array.isArray(data.certificates) || !record(data.bindings)
    || !Object.values(data.bindings).every((value) => typeof value === 'string') || !strings(data.panel_hosts)) {
    throw new CertificateFailure('malformed');
  }
  const certificates = data.certificates.map((value): CertificateInfo => {
    if (!record(value) || !['id', 'name', 'issuer', 'not_before', 'not_after', 'fingerprint_sha256', 'certificate_pem']
      .every((key) => typeof value[key] === 'string') || !strings(value.domains) || !strings(value.in_use_by)
      || typeof value.self_signed !== 'boolean' || typeof value.has_private_key !== 'boolean') throw new CertificateFailure('malformed');
    // Project only public fields. Unexpected response fields never reach UI state.
    return {
      id: value.id as string, name: value.name as string, domains: [...value.domains],
      issuer: value.issuer as string, not_before: value.not_before as string, not_after: value.not_after as string,
      fingerprint_sha256: value.fingerprint_sha256 as string, self_signed: value.self_signed,
      has_private_key: value.has_private_key,
      certificate_pem: value.certificate_pem as string, in_use_by: [...value.in_use_by],
    };
  });
  return { revision: data.revision, certificates, bindings: { ...data.bindings } as Record<string, string>, panel_hosts: [...data.panel_hosts] };
}

export async function changeCertificate(
  operation: CertificateOperation, expectedRevision: number, dryRun: boolean, signal?: AbortSignal,
): Promise<CertificateResult> {
  let method: string;
  let path = CERTIFICATES_ROUTE;
  let fields: object;
  switch (operation.action) {
    case 'generate':
      method = 'POST'; path += '/generate';
      fields = { id: operation.id, name: operation.name, domains: operation.domains, valid_days: operation.valid_days };
      break;
    case 'import':
      method = 'POST'; path += '/import';
      fields = { id: operation.id, name: operation.name, certificate_pem: operation.certificate_pem, private_key_pem: operation.private_key_pem };
      break;
    case 'delete': method = 'DELETE'; fields = { id: operation.id }; break;
    case 'bind': method = 'PUT'; path += '/bindings'; fields = { usage: operation.usage, certificate_id: operation.certificate_id }; break;
  }
  const data = await request(path, method, { ...fields, revision: expectedRevision, dry_run: dryRun }, signal);
  if (data.dry_run !== dryRun || data.changed !== true || data.before_revision !== expectedRevision
    || !revision(data.after_revision) || data.after_revision !== expectedRevision + 1) {
    throw new CertificateFailure('malformed', dryRun ? 'not_applied' : 'unknown');
  }
  return { dry_run: dryRun, before_revision: expectedRevision, after_revision: data.after_revision };
}
