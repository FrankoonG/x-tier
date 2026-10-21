import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CertificateFailure, changeCertificate, getCertificates, type CertificateOperation,
} from './certificates.ts';
import { activateControlSession, currentCSRFToken, getJournal, resetControlSession } from './control.ts';

const PRIVATE_KEY = 'synthetic-private-key-never-returned';
const publicCertificate = {
  id: 'panel', name: 'Panel', domains: ['localhost'], issuer: 'Local test',
  not_before: '2026-01-01T00:00:00Z', not_after: '2027-01-01T00:00:00Z',
  fingerprint_sha256: 'abc', self_signed: true, has_private_key: true,
  certificate_pem: 'PUBLIC CERTIFICATE', in_use_by: ['panel'],
};
class MemoryStorage {
  values = new Map<string, string>();
  getItem(key: string) { return this.values.get(key) ?? null; }
  setItem(key: string, value: string) { this.values.set(key, value); }
  removeItem(key: string) { this.values.delete(key); }
}
const storage = new MemoryStorage();
Object.defineProperty(globalThis, 'sessionStorage', { configurable: true, value: storage });

type Call = { url: string; init?: RequestInit };
async function withFetch(
  handler: (call: Call) => Response | Promise<Response>,
  run: (calls: Call[]) => Promise<void>,
) {
  const original = globalThis.fetch;
  const calls: Call[] = [];
  storage.values.clear();
  resetControlSession();
  assert.equal(activateControlSession(Response.json({}, { headers: { 'X-XTier-CSRF-Token': 'certificate-proof' } })), true);
  globalThis.fetch = async (input, init) => {
    const call = { url: String(input), init }; calls.push(call); return handler(call);
  };
  try { await run(calls); }
  finally { globalThis.fetch = original; resetControlSession(); storage.values.clear(); }
}
function changed(dryRun: boolean, revision = 4) {
  return Response.json({ api_version: 1, ok: true, changed: true, dry_run: dryRun,
    before_revision: revision, after_revision: revision + 1, result: { action: 'import', id: 'test' },
    private_key_pem: PRIVATE_KEY });
}

test('inventory projects public fields and carries proof without adopting a daemon revision', async () => {
  await withFetch(
    () => Response.json({ api_version: 1, ok: true, revision: 4,
      certificates: [{ ...publicCertificate, private_key_pem: PRIVATE_KEY }],
      bindings: { panel: 'panel' }, panel_hosts: ['localhost'] }),
    async (calls) => {
      const result = await getCertificates();
      assert.equal(result.revision, 4);
      assert.deepEqual(result.certificates, [publicCertificate]);
      assert.equal(JSON.stringify(result).includes(PRIVATE_KEY), false);
      assert.equal(new Headers(calls[0]?.init?.headers).get('X-XTier-CSRF-Token'), 'certificate-proof');
    },
  );
});

test('public-only import omits the private key and redacts unexpected success fields', async () => {
  await withFetch(() => changed(true), async (calls) => {
    const result = await changeCertificate({ action: 'import', id: 'test', name: 'Trust', certificate_pem: 'PUBLIC' }, 4, true);
    assert.equal(JSON.stringify(result).includes(PRIVATE_KEY), false);
    assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), {
      revision: 4, dry_run: true, id: 'test', name: 'Trust', certificate_pem: 'PUBLIC',
    });
    assert.equal(calls[0]?.url, '/v1/web/certificates/import');
  });
});

test('import sends its key only in the explicit request body and never journals it', async () => {
  await withFetch(() => changed(false), async (calls) => {
    const result = await changeCertificate({
      action: 'import', id: 'test', name: 'Panel', certificate_pem: 'PUBLIC', private_key_pem: PRIVATE_KEY,
    }, 4, false);
    assert.equal(JSON.parse(String(calls[0]?.init?.body)).private_key_pem, PRIVATE_KEY);
    assert.equal(calls[0]?.url.includes(PRIVATE_KEY), false);
    assert.equal(JSON.stringify(result).includes(PRIVATE_KEY), false);
    assert.equal(JSON.stringify(getJournal()).includes(PRIVATE_KEY), false);
    assert.equal([...storage.values.values()].some((value) => value.includes(PRIVATE_KEY)), false);
  });
});

test('generate, delete and panel binding use independent revisioned endpoints', async () => {
  const operations: [CertificateOperation, string, string][] = [
    [{ action: 'generate', id: 'test', name: 'Test', domains: ['localhost'], valid_days: 365 }, '/generate', 'POST'],
    [{ action: 'delete', id: 'test' }, '', 'DELETE'],
    [{ action: 'bind', usage: 'panel', certificate_id: 'test' }, '/bindings', 'PUT'],
  ];
  for (const [operation, suffix, method] of operations) {
    await withFetch(() => changed(true), async (calls) => {
      await changeCertificate(operation, 4, true);
      assert.equal(calls[0]?.url, '/v1/web/certificates' + suffix);
      assert.equal(calls[0]?.init?.method, method);
      assert.equal(JSON.parse(String(calls[0]?.init?.body)).revision, 4);
    });
  }
});

test('lost or malformed apply responses are unknown and never retried', async () => {
  for (const handler of [
    () => { throw new Error(PRIVATE_KEY); },
    () => Response.json({ api_version: 1, ok: true, private_key_pem: PRIVATE_KEY }),
    () => Response.json({ api_version: 1, ok: false, error_code: 'webbridge.certificate_commit_uncertain', message: PRIVATE_KEY }, { status: 503 }),
  ]) {
    await withFetch(handler, async (calls) => {
      await assert.rejects(changeCertificate({ action: 'delete', id: 'test' }, 4, false), (error: unknown) => {
        assert.ok(error instanceof CertificateFailure);
        assert.equal(error.outcome, 'unknown');
        assert.equal(error.message.includes(PRIVATE_KEY), false);
        return true;
      });
      assert.equal(calls.length, 1);
    });
  }
});

test('stale certificate responses cannot evict a newer session', async () => {
  let complete: ((response: Response) => void) | undefined;
  await withFetch(() => new Promise((resolve) => { complete = resolve; }), async () => {
    const pending = changeCertificate({ action: 'delete', id: 'test' }, 4, false);
    assert.equal(activateControlSession(Response.json({}, { headers: { 'X-XTier-CSRF-Token': 'new-proof' } })), true);
    complete!(changed(false));
    await assert.rejects(pending, (error: unknown) => error instanceof CertificateFailure && error.outcome === 'unknown');
    assert.equal(currentCSRFToken(), 'new-proof');
  });
});

test('HTTP, including localhost, refuses every certificate request without sending a key', async () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', { configurable: true, value: { location: { protocol: 'http:' } } });
  try {
    await withFetch(() => { throw new Error('HTTP must not fetch'); }, async (calls) => {
      await assert.rejects(getCertificates(), CertificateFailure);
      await assert.rejects(changeCertificate({
        action: 'import', id: 'test', name: 'Test', certificate_pem: 'PUBLIC', private_key_pem: PRIVATE_KEY,
      }, 4, false), (error: unknown) => error instanceof CertificateFailure && error.code === 'webbridge.https_required');
      assert.equal(calls.length, 0);
    });
  } finally {
    if (original) Object.defineProperty(globalThis, 'window', original);
    else Reflect.deleteProperty(globalThis, 'window');
  }
});
