import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import {
  CSRF_HEADER,
  CommandFailure,
  batchMutation,
  TransportFailure,
  activateControlSession,
  clearJournal,
  currentCSRFToken,
  executeMutation,
  formatCommand,
  getDaemonStatus,
  getInbounds,
  getInboundProtocols,
  getJournal,
  getLocalStatus,
  getSettings,
  mutations,
  onControlSessionLost,
  redactSecretArguments,
  resetControlSession as clearControlSession,
  type DomainMutation,
} from './control.ts';
import { isConfigContentInvalid } from './runtimeStatus.ts';

const target = {
  configPath: `C:\\state dir\\x'tier$(ignored)\nconfig.json`,
  controlAddr: '127.0.0.1:19090',
};
const renameArgv = ['local', 'identity', 'rename', `a'b\n$(should-not-run)`];

class MemoryStorage implements Storage {
  readonly #values = new Map<string, string>();

  get length() { return this.#values.size; }
  clear() { this.#values.clear(); }
  getItem(key: string) { return this.#values.get(key) ?? null; }
  key(index: number) { return [...this.#values.keys()][index] ?? null; }
  removeItem(key: string) { this.#values.delete(key); }
  setItem(key: string, value: string) { this.#values.set(key, String(value)); }
}

Object.defineProperty(globalThis, 'sessionStorage', {
  configurable: true,
  value: new MemoryStorage(),
});

function resetControlSession(token = 'csrf-token') {
  clearControlSession();
  assert.equal(activateControlSession(new Response(null, {
    headers: { [CSRF_HEADER]: token },
  })), true);
}

function validDaemonStatus(): Record<string, unknown> {
  return {
    api_version: 1,
    boot_id: 'test-boot',
    state: 'running',
    revision: 9,
    reconcile: {
      state: 'applied', applied_revision: 9, attempted_revision: 9,
      configuration_published: true,
      observed_at: '2026-08-26T00:00:00Z', observation_fresh: true,
    },
    config_path: '/tmp/xtier.json',
    control_addr: '127.0.0.1:19090',
    started_at: '2026-08-26T00:00:00Z',
    idempotency: { scope: 'process_memory', restart_persistent: false, provisional: true },
    control: { command_ingress: 0, command_executions: 0, domain_ingress: 0, domain_executions: 0 },
    configuration: { schema_version: 1, migrated_at_startup: false, last_known_good_revision: 9 },
    rendr: {
      state: 'running', stream_factory: 'xray-stream', stream_carrier: 'unknown',
      mobility_mode: 'redial_attach', endpoint_owned: false, packet_supported: false,
      rejected_client_sessions: 0, rejected_accepted_sessions: 0,
    },
    xray: {
      state: 'running', fail_stopped: false, draining: [], inbounds: [],
      strict_stream_outbound: true, strict_packet_outbound: false,
    },
  };
}

test('config recovery is gated by the structured reconcile error code', () => {
  assert.equal(isConfigContentInvalid({ last_error_code: 'config.content_invalid' }), true);
  assert.equal(isConfigContentInvalid({}), false);
});

test('formats an injection-safe independent CLI equivalent', () => {
  assert.equal(
    formatCommand(renameArgv, { shell: 'powershell', target, revision: 0 }),
    "xtierctl --config 'C:\\state dir\\x''tier$(ignored)\nconfig.json' --control 127.0.0.1:19090 --json --revision 0 local identity rename 'a''b\n$(should-not-run)'",
  );
  assert.equal(
    formatCommand(renameArgv, { shell: 'posix', target, revision: 0 }),
    `xtierctl --config 'C:\\state dir\\x'"'"'tier$(ignored)\nconfig.json' --control 127.0.0.1:19090 --json --revision 0 local identity rename 'a'"'"'b\n$(should-not-run)'`,
  );
});

test('secret values are redacted from CLI equivalents, thrown errors, and journals', async () => {
  const secret = 'browser-secret-never-journal';
  const operation = mutations.inboundCreate({
    id: 'socks-secret', protocol: 'socks', purpose: 'user', listen: '127.0.0.1:1080',
    native: { settings: { auth: 'password', accounts: [{ user: 'alice', pass: secret }] } },
  });
  assert.equal(redactSecretArguments([...operation.cliEquivalent]).includes(secret), false);
  assert.equal(
    formatCommand([...operation.cliEquivalent], { shell: 'posix', target }).includes(secret),
    false,
  );

  const originalFetch = globalThis.fetch;
  resetControlSession();
  clearJournal();
  globalThis.fetch = async () => {
    return Response.json({
      api_version: 1,
      ok: false,
      error_code: 'config.inbound_rejected',
      message: `rejected credential ${secret}`,
      applied: false,
      outcome: 'not_applied',
    }, { status: 400 });
  };

  try {
    await assert.rejects(
      executeMutation(operation, { revision: 0 }),
      (error: unknown) => error instanceof CommandFailure
        && error.code === 'config.inbound_rejected'
        && !error.message.includes(secret)
        && !error.detail.includes(secret)
        && error.detail.includes('<redacted>'),
    );
    const journal = JSON.stringify(getJournal());
    assert.equal(journal.includes(secret), false);
    assert.equal(
      formatCommand(getJournal()[0]!.argv, { shell: 'posix', target }).includes(secret),
      false,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('a typed mutation sends no CLI envelope and returns the domain object directly', async () => {
  clearJournal();
  resetControlSession();
  const requestId = '0123456789abcdef0123456789abcdef';
  const originalFetch = globalThis.fetch;
  const requests: Array<{ url: string; method: string; body: string; headers: Headers }> = [];
  globalThis.fetch = async (input, init) => {
    const url = String(input);
    requests.push({
      url,
      method: init?.method ?? 'GET',
      body: String(init?.body ?? ''),
      headers: new Headers(init?.headers ?? {}),
    });
    return Response.json({
      api_version: 1, ok: true, changed: true, dry_run: false,
      applied: true, outcome: 'applied',
      before_revision: 7, after_revision: 8,
      result: { node: { display_name: renameArgv[3] } },
    });
  };

  try {
    const response = await executeMutation<{ after_revision: number }>(
      mutations.identityRename(renameArgv[3]!),
      { revision: 7, requestId },
    );
    assert.equal(response.after_revision, 8);
    assert.deepEqual(requests.map(({ url, method }) => ({ url, method })), [
      { url: '/v1/domain/identity', method: 'PATCH' },
    ]);
    const body = JSON.parse(requests[0]!.body) as Record<string, unknown>;
    assert.equal(requests[0]!.headers.get(CSRF_HEADER), 'csrf-token');
    assert.deepEqual(body, {
      api_version: 1, revision: 7, dry_run: false, request_id: requestId,
      name: renameArgv[3],
    });
    for (const forbidden of ['args', 'argv', 'json', 'stdout', 'stderr', 'exit_code']) {
      assert.equal(Object.hasOwn(body, forbidden), false, `request contains ${forbidden}`);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('a truncated typed mutation response is unknown and retains its request id', async () => {
  clearJournal();
  resetControlSession();
  const requestId = '1123456789abcdef0123456789abcdef';
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    return new Response('{"api_version":1,"ok":true', {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  try {
    await assert.rejects(
      executeMutation(mutations.identityRename('A'), { revision: 7, requestId }),
      (error: unknown) => error instanceof TransportFailure && error.outcomeUnknown === true,
    );
    const [entry] = getJournal();
    assert.equal(entry?.requestId, requestId);
    assert.equal(entry?.outcome, 'unknown');
    assert.equal(entry?.errorCode, 'control.response_invalid');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('an indeterminate typed domain result is treated as an unknown transport outcome', async () => {
  clearJournal();
  resetControlSession();
  const requestId = '1923456789abcdef0123456789abcdef';
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    return Response.json({
      api_version: 1,
      ok: false,
      error_code: 'domain.execution_indeterminate',
      message: 'operation failed (domain.execution_indeterminate)',
      applied: false,
      outcome: 'indeterminate',
    }, { status: 500 });
  };

  try {
    await assert.rejects(
      executeMutation(mutations.identityRename('A'), { revision: 7, requestId }),
      (error: unknown) => error instanceof TransportFailure && error.outcomeUnknown === true,
    );
    const [entry] = getJournal();
    assert.equal(entry?.requestId, requestId);
    assert.equal(entry?.outcome, 'unknown');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('a typed 5xx mutation failure without outcome is never reported as not applied', async () => {
  clearJournal();
  resetControlSession();
  const requestId = '2023456789abcdef0123456789abcdef';
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    return Response.json({
      api_version: 1,
      ok: false,
      error_code: 'domain.failed',
      message: 'operation failed (domain.failed)',
    }, { status: 500 });
  };

  try {
    await assert.rejects(
      executeMutation(mutations.identityRename('A'), { revision: 7, requestId }),
      (error: unknown) => error instanceof TransportFailure && error.outcomeUnknown === true,
    );
    const [entry] = getJournal();
    assert.equal(entry?.requestId, requestId);
    assert.equal(entry?.outcome, 'unknown');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('typed error_code is consumed directly and stdout is never parsed', async () => {
  clearJournal();
  resetControlSession();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    return Response.json({
      api_version: 1,
      ok: false,
      error_code: 'config.revision_conflict',
      message: 'have 8 want 7',
      applied: false,
      outcome: 'not_applied',
      stdout: '{"ok":true,"after_revision":999}',
    }, { status: 409 });
  };

  try {
    await assert.rejects(
      executeMutation(mutations.identityRename('A'), {
        revision: 7,
        requestId: '2123456789abcdef0123456789abcdef',
      }),
      (error: unknown) => error instanceof CommandFailure
        && error.code === 'config.revision_conflict'
        && error.detail === 'have 8 want 7',
    );
    assert.equal(getJournal()[0]?.outcome, 'failed');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('an applied error is journaled as applied_with_error from the outcome tuple', async () => {
  clearJournal();
  resetControlSession();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    return Response.json({
      api_version: 1,
      ok: false,
      error_code: 'config.commit_visible_and_resynced',
      message: 'the committed configuration was re-read',
      applied: true,
      outcome: 'applied',
    }, { status: 200 });
  };

  try {
    await assert.rejects(
      executeMutation(mutations.identityRename('A'), {
        revision: 7,
        requestId: '2223456789abcdef0123456789abcdef',
      }),
      (error: unknown) => error instanceof CommandFailure
        && error.applied
        && error.outcome === 'applied',
    );
    assert.equal(getJournal()[0]?.outcome, 'applied_with_error');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('response facts are rejected before an untrusted error code is consumed', async () => {
  for (const [index, envelope] of [
    {
      api_version: 2,
      ok: false,
      error_code: 'config.revision_conflict',
      message: 'untrusted version',
      applied: false,
      outcome: 'not_applied',
    },
    {
      api_version: 1,
      ok: false,
      error_code: 'config.revision_conflict',
      message: 'inconsistent tuple',
      applied: false,
      outcome: 'applied',
    },
  ].entries()) {
    clearJournal();
    resetControlSession();
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => {
      return Response.json(envelope, { status: 409 });
    };
    try {
      await assert.rejects(
        executeMutation(mutations.identityRename('A'), {
          revision: 7,
          requestId: `${index + 23}`.padStart(32, '0'),
        }),
        (error: unknown) => error instanceof TransportFailure
          && error.outcomeUnknown
          && error.message.startsWith('control.response_invalid'),
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  }
});

test('dry-run success requires matching revision evidence before Apply can be enabled', async () => {
  for (const [index, envelope] of [
    { api_version: 1, ok: true },
    {
      api_version: 1, ok: true, changed: true, dry_run: false,
      before_revision: 7, after_revision: 8,
    },
    {
      api_version: 1, ok: true, changed: true, dry_run: true,
      before_revision: 6, after_revision: 7,
    },
    {
      api_version: 1, ok: true, changed: true, dry_run: true,
      before_revision: 7, after_revision: 7,
    },
    {
      api_version: 1, ok: true, changed: true, dry_run: true,
      before_revision: 7, after_revision: 9,
    },
  ].entries()) {
    clearJournal();
    resetControlSession();
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => {
      return Response.json(envelope);
    };
    try {
      await assert.rejects(
        executeMutation(mutations.identityRename('A'), {
          revision: 7,
          dryRun: true,
          requestId: `${index + 26}`.padStart(32, '0'),
        }),
        (error: unknown) => error instanceof TransportFailure
          && !error.outcomeUnknown
          && error.message.startsWith('control.response_invalid'),
      );
      assert.notEqual(getJournal()[0]?.outcome, 'ok');
    } finally {
      globalThis.fetch = originalFetch;
    }
  }
});

test('a failed mutating dry-run accepts only the strict not_applied tuple', async () => {
  const originalFetch = globalThis.fetch;
  try {
    clearJournal();
    resetControlSession();
    globalThis.fetch = async () => Response.json({
      api_version: 1,
      ok: false,
      error_code: 'config.revision_conflict',
      message: 'have 8 want 7',
      applied: false,
      outcome: 'not_applied',
    }, { status: 409 });
    await assert.rejects(
      executeMutation(mutations.identityRename('A'), {
        revision: 7,
        dryRun: true,
        requestId: '2923456789abcdef0123456789abcdef',
      }),
      (error: unknown) => error instanceof CommandFailure
        && error.outcome === 'not_applied'
        && error.applied === false,
    );

    clearJournal();
    resetControlSession();
    globalThis.fetch = async () => Response.json({
      api_version: 1,
      ok: false,
      error_code: 'config.revision_conflict',
      message: 'legacy dry-run refusal without facts',
    }, { status: 409 });
    await assert.rejects(
      executeMutation(mutations.identityRename('A'), {
        revision: 7,
        dryRun: true,
        requestId: '2923456789abcdef0123456789abcdeb',
      }),
      (error: unknown) => error instanceof CommandFailure
        && error.outcome === undefined
        && error.applied === false,
    );

    for (const envelope of [
      {
        api_version: 1, ok: false, error_code: 'webbridge.csrf_invalid', message: 'uncertain',
        applied: false, outcome: 'indeterminate',
      },
      {
        api_version: 1, ok: false, error_code: 'config.revision_conflict', message: 'prepared',
        applied: false, outcome: 'not_applied', preparations: [],
      },
      {
        api_version: 1, ok: true, changed: true, dry_run: true,
        before_revision: 7, after_revision: 8, applied: false, outcome: 'not_applied',
      },
    ]) {
      clearJournal();
      resetControlSession();
      globalThis.fetch = async () => Response.json(envelope, {
        status: envelope.ok ? 200 : 409,
      });
      await assert.rejects(
        executeMutation(mutations.identityRename('A'), {
          revision: 7,
          dryRun: true,
          requestId: '2923456789abcdef0123456789abcdea',
        }),
        (error: unknown) => error instanceof TransportFailure
          && !error.outcomeUnknown
          && error.message.startsWith('control.response_invalid'),
      );
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('config and reload dry runs accept only their own revision transition', async () => {
  for (const [operation, afterRevision] of [
    [mutations.identityRename('A'), 8],
    [mutations.runtimeReload(), 7],
  ] as const) {
    clearJournal();
    resetControlSession();
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => {
      return Response.json({
        api_version: 1, ok: true, changed: true, dry_run: true,
        before_revision: 7, after_revision: afterRevision,
      });
    };
    try {
      const result = await executeMutation<{ after_revision: number }>(operation, {
        revision: 7,
        dryRun: true,
      });
      assert.equal(result.after_revision, afterRevision);
    } finally {
      globalThis.fetch = originalFetch;
    }
  }
});

test('a typed CSRF refusal clears authority and never replays a mutation', async () => {
  clearJournal();
  resetControlSession('old-proof');
  const originalFetch = globalThis.fetch;
  const requests: Array<{ url: string; body: string; proof: string | null }> = [];
  let sessionLosses = 0;
  const unsubscribe = onControlSessionLost(() => { sessionLosses += 1; });
  globalThis.fetch = async (input, init) => {
    const url = String(input);
    requests.push({
      url,
      body: String(init?.body ?? ''),
      proof: new Headers(init?.headers ?? {}).get(CSRF_HEADER),
    });
    return Response.json({
      api_version: 1,
      ok: false,
      error_code: 'webbridge.csrf_invalid',
      message: 'Sign in again.',
      applied: false,
      outcome: 'not_applied',
    }, { status: 403 });
  };

  try {
    await assert.rejects(executeMutation(mutations.identityRename('A'), {
      revision: 7,
      requestId: '3023456789abcdef0123456789abcdef',
    }), (error: unknown) => error instanceof CommandFailure
      && !error.applied && error.outcome === 'not_applied');
    assert.deepEqual(requests.map(({ url, proof }) => ({ url, proof })), [
      { url: '/v1/domain/identity', proof: 'old-proof' },
    ]);
    assert.equal(sessionLosses, 1);
    assert.equal(currentCSRFToken(), null);
  } finally {
    unsubscribe();
    globalThis.fetch = originalFetch;
  }
});

test('native credentials stay in request bodies while public aliases remain readable', async () => {
  const secret = 'native-password-not-for-diagnostics';
  const uuid = '427f1aa8-362b-4b02-a1f1-431f766bacb7';
  const operation = mutations.inboundCreate({ id: 'office-socks', name: 'office', protocol: 'socks', purpose: 'user',
    native: { settings: { auth: 'password', accounts: [{ user: 'office', pass: secret }], clients: [{ id: uuid, email: 'office' }] } } });
  assert.deepEqual(operation.cliEquivalent.slice(-2), ['--native-file', '<protected-file>']);
  assert.equal(operation.cliEquivalent.includes(secret), false);
  assert.equal(operation.secretValues?.includes('office'), false);
  assert.equal(operation.secretValues?.includes('password'), false, 'SOCKS authentication mode is public metadata');
  const hysteria = mutations.inboundCreate({ id: 'hysteria', protocol: 'hysteria', purpose: 'user',
    native: { settings: { users: [{ auth: 'password' }] } } });
  assert.equal(hysteria.secretValues?.includes('password'), true, 'Hysteria auth contains a real credential');
  const original = globalThis.fetch;
  resetControlSession(); clearJournal();
  let body = '';
  globalThis.fetch = async (_input, init) => {
    body = String(init?.body);
    return Response.json({ api_version: 1, ok: false, error_code: 'config.inbound_native_invalid',
      message: 'office rejected ' + secret + ' ' + uuid, applied: false, outcome: 'not_applied' }, { status: 400 });
  };
  try {
    await assert.rejects(executeMutation(operation, { revision: 3 }), (error: unknown) =>
      error instanceof CommandFailure && error.detail.includes('office') && !error.detail.includes(secret) && !error.detail.includes(uuid));
    assert.equal(JSON.parse(body).native.settings.accounts[0].pass, secret);
    assert.equal(JSON.stringify(getJournal()).includes(secret), false);
    assert.equal(JSON.stringify(getJournal()).includes(uuid), false);
    assert.equal(JSON.stringify(getJournal()).includes('office-socks'), true);
  } finally { globalThis.fetch = original; }
});

test('inbound reads expose identities and presence flags without native settings', async () => {
  const original = globalThis.fetch;
  resetControlSession();
  const row = { id: 'office-socks', name: 'Office', protocol: 'socks', purpose: 'user', listen: '127.0.0.1:1080', enabled: true,
    runtime_tag: 'xtier-inbound/user/office-socks', native: { settings_configured: true, stream_settings_configured: false, sniffing_configured: false,
      settings: { accounts: [{ pass: 'unexpected-server-secret' }] } }, unexpected_secret: 'unexpected-server-secret' };
  globalThis.fetch = async () => Response.json({ api_version: 1, ok: true, revision: 3, inbounds: [row] });
  try {
    for (const read of [getInbounds, getLocalStatus]) {
      const result = await read();
      assert.equal(result.inbounds?.[0]?.id, 'office-socks');
      assert.deepEqual(result.inbounds?.[0]?.native, { settings_configured: true, stream_settings_configured: false, sniffing_configured: false });
      assert.equal(JSON.stringify(result.inbounds).includes('unexpected-server-secret'), false);
    }
    globalThis.fetch = async () => Response.json({ api_version: 1, ok: true, revision: 3, inbounds: [{ ...row, native: { settings: {} } }] });
    await assert.rejects(getInbounds(), TransportFailure);
  } finally { globalThis.fetch = original; }
});

test('malformed or uncertain CSRF refusals are never retried', async () => {
  const refusals: Record<string, unknown>[] = [
    { error_code: 'webbridge.csrf_invalid' },
    {
      api_version: 2, ok: false, error_code: 'webbridge.csrf_invalid', message: 'wrong version',
      applied: false, outcome: 'not_applied',
    },
    {
      api_version: 1, ok: false, error_code: 'webbridge.csrf_invalid',
      applied: false, outcome: 'not_applied',
    },
    {
      api_version: 1, ok: false, error_code: 'webbridge.csrf_invalid', message: 'missing outcome',
      applied: false,
    },
    {
      api_version: 1, ok: false, error_code: 'webbridge.csrf_invalid', message: 'may have run',
      applied: false, outcome: 'indeterminate',
    },
    {
      api_version: 1, ok: false, error_code: 'webbridge.csrf_invalid', message: 'claims applied',
      applied: true, outcome: 'applied',
    },
  ];

  const originalFetch = globalThis.fetch;
  try {
    for (const [index, refusal] of refusals.entries()) {
      clearJournal();
      resetControlSession();
      let calls = 0;
      globalThis.fetch = async () => {
        calls += 1;
        return Response.json(refusal, { status: 403 });
      };
      await assert.rejects(executeMutation(mutations.identityRename('A'), {
        revision: 7,
        requestId: `${index + 31}`.padStart(32, '0'),
      }));
      assert.equal(calls, 1, JSON.stringify(refusal));
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('an incomplete daemon status is rejected at the API boundary', async () => {
  clearJournal();
  resetControlSession();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ api_version: 1, state: 'running', revision: 0 });
  try {
    await assert.rejects(
      getDaemonStatus(),
      (error: unknown) => error instanceof TransportFailure
        && !error.outcomeUnknown
        && error.message.startsWith('control.response_invalid'),
    );
    // The daemon answered; a malformed answer is a failure, not unreachability.
    assert.equal(getJournal()[0]?.outcome, 'failed');
    assert.equal(getJournal()[0]?.errorCode, 'control.response_invalid');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('reported rendr capabilities are facts, not a whitelist', async () => {
  const originalFetch = globalThis.fetch;
  try {
    clearJournal();
    resetControlSession();
    const status = validDaemonStatus();
    Object.assign(status.rendr as Record<string, unknown>, {
      packet_supported: true,
      packet_max_payload: 32767,
      stream_carrier: 'tcp',
      endpoint_owned: true,
      reserved_accepted_sessions: 0,
      pending_cleanup_tasks: 0,
    });
    globalThis.fetch = async () => Response.json(status);
    const read = await getDaemonStatus();
    assert.equal((read.rendr as unknown as Record<string, unknown>).packet_supported, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('illegal daemon status values are rejected before screens consume them', async () => {
  const mutations: Array<(status: Record<string, unknown>) => void> = [
    (status) => { status.state = 'bogus'; },
    (status) => { (status.reconcile as Record<string, unknown>).state = 'bogus'; },
    (status) => { (status.reconcile as Record<string, unknown>).configuration_published = false; },
    (status) => { (status.idempotency as Record<string, unknown>).restart_persistent = true; },
    (status) => { (status.rendr as Record<string, unknown>).endpoint_owned = 'yes'; },
    (status) => { (status.rendr as Record<string, unknown>).packet_max_payload = -1; },
    (status) => { Object.assign(status.rendr as Record<string, unknown>, { packet_supported: false, packet_max_payload: 1200 }); },
    (status) => { (status.xray as Record<string, unknown>).inbounds = [{ tag: 'user/socks', state: 'bogus' }]; },
    (status) => { (status.xray as Record<string, unknown>).fail_stopped = true; },
  ];
  const originalFetch = globalThis.fetch;
  try {
    for (const mutate of mutations) {
      clearJournal();
      resetControlSession();
      const status = validDaemonStatus();
      mutate(status);
      globalThis.fetch = async () => Response.json(status);
      await assert.rejects(
        getDaemonStatus(),
        (error: unknown) => error instanceof TransportFailure
          && !error.outcomeUnknown
          && error.message.startsWith('control.response_invalid'),
      );
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('a node inbound waiting for a realm is a valid listener state', async () => {
  const waiting = validDaemonStatus();
  (waiting.xray as Record<string, unknown>).inbounds = [
    { tag: 'xtier-inbound/node/node-in', listen: '10.0.0.1:443', state: 'waiting_for_realm' },
  ];
  const originalFetch = globalThis.fetch;
  try {
    resetControlSession();
    globalThis.fetch = async () => Response.json(waiting);
    const status = await getDaemonStatus();
    assert.equal(status.xray.inbounds[0]?.state, 'waiting_for_realm');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('unavailable and fail-stopped Xray runtimes are valid shapes', async () => {
  const unavailable = validDaemonStatus();
  unavailable.xray = {
    state: 'unavailable', fail_stopped: false, draining: [], inbounds: [],
    strict_stream_outbound: false, strict_packet_outbound: false,
  };
  const failStopped = validDaemonStatus();
  failStopped.state = 'degraded';
  failStopped.xray = {
    state: 'failed', fail_stopped: true, draining: [], inbounds: [],
    strict_stream_outbound: true, strict_packet_outbound: false,
  };
  // A daemon from before the realm model still reports the retired source
  // egress snapshot; its fields are ignored rather than rejected.
  const previous = validDaemonStatus();
  Object.assign(previous.xray as Record<string, unknown>, {
    egress_authorization_revision: 9,
    egress_authorization_digest: 'a'.repeat(64),
    egress_authorization_sources: 1,
    egress_authorization_denials: 2,
  });

  const originalFetch = globalThis.fetch;
  try {
    for (const status of [unavailable, failStopped, previous]) {
      clearJournal();
      resetControlSession();
      globalThis.fetch = async () => Response.json(status);
      await assert.doesNotReject(getDaemonStatus());
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('not_applied identity preparations remain structured on CommandFailure', async () => {
  clearJournal();
  resetControlSession();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    return Response.json({
      api_version: 1,
      ok: false,
      error_code: 'config.backup_prune',
      message: 'configuration was not committed',
      applied: false,
      outcome: 'not_applied',
      preparations: [{ kind: 'identity_backing', state: 'recoverable', node_id: 'node-a' }],
    }, { status: 422 });
  };
  try {
    await assert.rejects(
      executeMutation(mutations.identityInit('A'), {
        revision: 0,
        requestId: '2523456789abcdef0123456789abcdef',
      }),
      (error: unknown) => error instanceof CommandFailure
        && error.outcome === 'not_applied'
        && error.preparations[0]?.kind === 'identity_backing'
        && error.preparations[0]?.state === 'recoverable',
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

interface MappingCase {
  name: string;
  path: string;
  method: string;
  expected?: Record<string, unknown>;
  mutating: boolean;
  invoke: (requestId: string) => Promise<unknown>;
}

const mutationCase = (
  name: string,
  path: string,
  method: string,
  operation: DomainMutation,
  expected: Record<string, unknown>,
): MappingCase => ({
  name, path, method, expected, mutating: true,
  invoke: (requestId) => executeMutation(operation, { revision: 9, requestId }),
});

const mappings: MappingCase[] = [
  { name: 'daemon status', path: '/v1/status', method: 'GET', mutating: false, invoke: () => getDaemonStatus() },
  { name: 'local status', path: '/v1/domain/local', method: 'GET', mutating: false, invoke: () => getLocalStatus() },
  { name: 'settings read', path: '/v1/domain/settings', method: 'GET', mutating: false, invoke: () => getSettings() },
  { name: 'inbounds read', path: '/v1/domain/inbounds', method: 'GET', mutating: false, invoke: () => getInbounds() },
  { name: 'inbound protocols', path: '/v1/domain/inbound-protocols', method: 'GET', mutating: false, invoke: () => getInboundProtocols() },
  mutationCase('identity init', '/v1/domain/identity/init', 'POST', mutations.identityInit('A'), { name: 'A' }),
  mutationCase('identity rename', '/v1/domain/identity', 'PATCH', mutations.identityRename('A'), { name: 'A' }),
  mutationCase('settings update', '/v1/domain/settings', 'PATCH', mutations.settingsUpdate({ max_fetch_fan_out: 12 }), { settings: { max_fetch_fan_out: 12 } }),
  mutationCase('inbound put', '/v1/domain/inbounds', 'PUT', mutations.inboundPut({ kind: 'socks', listen: '127.0.0.1:1080', purpose: 'user' }), { kind: 'socks', listen: '127.0.0.1:1080', purpose: 'user' }),
  mutationCase('TLS inbound put', '/v1/domain/inbounds', 'PUT', mutations.inboundPut({ kind: 'node-vless', listen: '10.130.40.32:443', certificateId: 'server-tls' }), { kind: 'node-vless', listen: '10.130.40.32:443', certificate_id: 'server-tls' }),
  mutationCase('explicit plaintext inbound put', '/v1/domain/inbounds', 'PUT', mutations.inboundPut({ kind: 'node-vless', certificateId: '' }), { kind: 'node-vless', certificate_id: '' }),
  mutationCase('inbound state', '/v1/domain/inbounds/state', 'PATCH', mutations.inboundState('socks-office', false, 'maintenance'), { id: 'socks-office', enabled: false, reason: 'maintenance' }),
  mutationCase('inbound create', '/v1/domain/inbounds', 'POST', mutations.inboundCreate({ id: 'socks-office', name: 'Office', protocol: 'socks', purpose: 'user', listen: '127.0.0.1:1080', native: { settings: { auth: 'noauth' } } }), { id: 'socks-office', name: 'Office', protocol: 'socks', purpose: 'user', listen: '127.0.0.1:1080', native: { settings: { auth: 'noauth' } } }),
  mutationCase('inbound metadata update', '/v1/domain/inbounds', 'PATCH', mutations.inboundUpdate({ id: 'socks-office', name: 'Renamed' }), { id: 'socks-office', name: 'Renamed' }),
  mutationCase('inbound explicit empty block', '/v1/domain/inbounds', 'PATCH', mutations.inboundUpdate({ id: 'socks-office', native: { sniffing: {} } }), { id: 'socks-office', native: { sniffing: {} } }),
  mutationCase('inbound remove', '/v1/domain/inbounds', 'DELETE', mutations.inboundRemove('socks-office'), { id: 'socks-office' }),
  mutationCase('runtime reload', '/v1/domain/runtime/reload', 'POST', mutations.runtimeReload(), {}),
  mutationCase('config restore last good', '/v1/domain/config/restore-last-good', 'POST', mutations.configRestoreLastGood(), {}),
  mutationCase('batch', '/v1/domain/batch', 'POST', batchMutation([mutations.inboundState('socks', false), mutations.inboundRemove('tokyo')]), {
    operations: [
      { method: mutations.inboundState('socks', false).method, path: '/v1/domain/inbounds/state', body: mutations.inboundState('socks', false).body },
      { method: 'DELETE', path: '/v1/domain/inbounds', body: mutations.inboundRemove('tokyo').body },
    ],
  }),
];

test('a batch of one is the operation itself', () => {
  const single = mutations.inboundRemove('tokyo');
  assert.equal(batchMutation([single]), single);
});

test('a failed batch names the operation it stopped at', async () => {
  const originalFetch = globalThis.fetch;
  resetControlSession();
  globalThis.fetch = async () => Response.json({
    api_version: 1, ok: false, error_code: 'config.user_unknown', message: 'operation failed (config.user_unknown)',
    applied: false, outcome: 'not_applied', operation: 2,
  }, { status: 404 });
  try {
    await assert.rejects(
      executeMutation(batchMutation([mutations.inboundState('tokyo', false), mutations.inboundRemove('nobody')]), { revision: 4 }),
      (error: unknown) => error instanceof CommandFailure && error.code === 'config.user_unknown' && error.operation === 2,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('all screen operations call versioned domain routes without a CLI transport', async () => {
  const originalFetch = globalThis.fetch;
  try {
    for (const [index, mapping] of mappings.entries()) {
      await test(mapping.name, async () => {
        clearJournal();
        resetControlSession();
        const requests: Array<{ url: string; method: string; body: string; headers: Headers }> = [];
        globalThis.fetch = async (input, init) => {
          const url = String(input);
          requests.push({
            url,
            method: init?.method ?? 'GET',
            body: String(init?.body ?? ''),
            headers: new Headers(init?.headers ?? {}),
          });
          if (mapping.name === 'daemon status') {
            return Response.json(validDaemonStatus());
          }
          if (mapping.name === 'inbound protocols') return Response.json({ api_version: 1, ok: true, protocols: [
            { name: 'socks', label: 'SOCKS', listen_required: true, default_settings: { auth: 'password', accounts: [] } },
          ] });
          if (mapping.name === 'inbounds read' || mapping.name === 'local status') return Response.json({ api_version: 1, ok: true, revision: 9, inbounds: null });
          return Response.json({
            api_version: 1,
            ok: true,
            ...(mapping.mutating ? {
              changed: true,
              dry_run: false,
              before_revision: 9,
              after_revision: mapping.name === 'runtime reload' ? 9 : 10,
              applied: true,
              outcome: 'applied',
            } : {}),
          });
        };

        const requestId = index.toString(16).padStart(32, '0');
        await mapping.invoke(requestId);
        assert.equal(requests.some((request) => request.url === '/v1/command'), false);
        const request = requests.at(-1)!;
        assert.equal(request.url, mapping.path);
        assert.equal(request.method, mapping.method);
        assert.equal(request.headers.get(CSRF_HEADER), 'csrf-token');
        if (mapping.method === 'GET') {
          assert.equal(request.body, '');
          return;
        }
        const body = JSON.parse(request.body) as Record<string, unknown>;
        for (const forbidden of ['args', 'argv', 'json', 'stdout', 'stderr', 'exit_code']) {
          assert.equal(Object.hasOwn(body, forbidden), false, `${mapping.name} contains ${forbidden}`);
        }
        const common = mapping.mutating
          ? { api_version: 1, revision: 9, dry_run: false, request_id: requestId }
          : {};
        assert.deepEqual(body, { ...common, ...(mapping.expected ?? {}) });
      });
    }
  } finally {
    globalThis.fetch = originalFetch;
    resetControlSession();
  }
});

test('the panel calls no route the realm model removed', () => {
  // A retired route answers 404, which a screen would show as a generic read
  // failure; the guard is here so the call never ships in the first place.
  const retired = [
    '/v1/domain/books', '/v1/domain/peers', '/v1/domain/node-egress-grants', '/v1/domain/node-security',
    '/v1/domain/xray-profiles', '/v1/domain/forwarding', '/v1/domain/paths/compile',
  ];
  const root = new URL('../', import.meta.url);
  const sources = (readdirSync(root, { recursive: true }) as string[])
    .map((name) => name.replaceAll('\\', '/'))
    .filter((name) => /\.tsx?$/.test(name) && !name.endsWith('.test.ts') && !name.startsWith('i18n/'));
  assert.ok(sources.includes('api/control.ts'));
  for (const name of sources) {
    const text = readFileSync(new URL(name, root), 'utf8');
    for (const route of retired) assert.equal(text.includes(route), false, `${name} calls ${route}`);
  }
});

test('inbound reads keep the route an inbound exits through and its user source', async () => {
  const originalFetch = globalThis.fetch;
  resetControlSession();
  globalThis.fetch = async () => Response.json({ api_version: 1, ok: true, revision: 3, inbounds: [
    { id: 'socks-users', protocol: 'socks', listen: '127.0.0.1:1080', enabled: true, route_intent_id: 'via-tokyo', managed_users: true },
  ] });
  try {
    const [inbound] = (await getInbounds()).inbounds ?? [];
    assert.equal(inbound?.route_intent_id, 'via-tokyo');
    assert.equal(inbound?.managed_users, true);
    globalThis.fetch = async () => Response.json({ api_version: 1, ok: true, revision: 3, inbounds: [
      { id: 'socks-users', listen: '127.0.0.1:1080', enabled: true, managed_users: 'yes' },
    ] });
    await assert.rejects(getInbounds(), (error: unknown) => error instanceof TransportFailure);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('a node inbound waiting for a realm is a valid listener state', async () => {
  const originalFetch = globalThis.fetch;
  resetControlSession();
  const status = validDaemonStatus();
  (status.xray as Record<string, unknown>).inbounds = [
    { tag: 'xtier-inbound/node/node-in', listen: '10.130.40.1:11443', state: 'waiting_for_realm' },
  ];
  globalThis.fetch = async () => Response.json(status);
  try {
    const daemon = await getDaemonStatus();
    assert.equal(daemon.xray.inbounds[0]?.state, 'waiting_for_realm');
    (status.xray as Record<string, unknown>).inbounds = [{ tag: 'x', state: 'asleep' }];
    await assert.rejects(getDaemonStatus(), (error: unknown) => error instanceof TransportFailure);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('a managed node gets every request except the realm routes, and never one it cannot answer', async () => {
  const { TARGET_NODE_HEADER, setTargetNode, currentTargetNode } = await import('./control.ts');
  const { getRealms } = await import('./realms.ts');
  const original = globalThis.fetch;
  resetControlSession();
  clearJournal();
  const seen: { path: string; target: string | null }[] = [];
  globalThis.fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    seen.push({ path: String(input), target: headers.get(TARGET_NODE_HEADER) });
    return Response.json({ api_version: 1, ok: true, revision: 3, inbounds: [], realms: [], trees: 0 });
  };
  const node = 'xtier-v1-ed25519-abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst';
  try {
    setTargetNode(node);
    assert.equal(currentTargetNode(), node);
    await getInbounds();
    await getRealms();
    await assert.rejects(getDaemonStatus(), (error: unknown) => error instanceof CommandFailure && error.code === 'control.remote_local_only');
    await assert.rejects(executeMutation(mutations.configRestoreLastGood(), { revision: 3 }),
      (error: unknown) => error instanceof CommandFailure && error.code === 'control.remote_local_only');
    assert.deepEqual(seen, [
      { path: '/v1/domain/inbounds', target: node },
      { path: '/v1/domain/realms', target: null },
    ]);
    const journal = getJournal();
    assert.equal(journal.find((entry) => entry.path === '/v1/domain/inbounds')?.target, node);
    assert.equal(journal.find((entry) => entry.path === '/v1/domain/realms')?.target, undefined);

    setTargetNode(null);
    seen.length = 0;
    await getInbounds();
    assert.deepEqual(seen, [{ path: '/v1/domain/inbounds', target: null }]);
  } finally {
    setTargetNode(null);
    globalThis.fetch = original;
  }
});

test('the managed node is known unreachable from any answer, and reachable again from the next', async () => {
  const { setTargetNode, currentTargetHealth, subscribeTargetHealth } = await import('./control.ts');
  const original = globalThis.fetch;
  resetControlSession();
  const node = 'xtier-v2-ed25519-' + 'a'.repeat(52);
  const seen: (string | null)[] = [];
  const stop = subscribeTargetHealth((health) => seen.push(health));
  try {
    setTargetNode(node);
    assert.equal(currentTargetHealth(), null);
    globalThis.fetch = async () => Response.json({ api_version: 1, ok: false, error_code: 'domain.remote_unreachable', message: 'the target node could not be reached' }, { status: 502 });
    await assert.rejects(getInbounds());
    assert.equal(currentTargetHealth(), 'unreachable');
    globalThis.fetch = async () => Response.json({ api_version: 1, ok: true, revision: 3, inbounds: [] });
    await getInbounds();
    assert.equal(currentTargetHealth(), 'answered');
    assert.deepEqual(seen, ['unreachable', 'answered']);
    setTargetNode(null);
    assert.equal(currentTargetHealth(), null);
  } finally {
    stop();
    setTargetNode(null);
    globalThis.fetch = original;
  }
});
