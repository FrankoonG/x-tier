import assert from 'node:assert/strict';
import test from 'node:test';
import { batchMutation, mutations } from '../api/control.ts';
import { mutationChangePreview, safeMutationPayload } from './mutationPreview.ts';

const preview = (result: unknown) => ({
  api_version: 1, ok: true, changed: true, dry_run: true,
  before_revision: 8, after_revision: 9, result,
});

test('settings show the checked value and only the requested fields', () => {
  const summary = mutationChangePreview(mutations.settingsUpdate({ max_nested_depth: 9 }), preview({
    settings: { max_nested_depth: 8, log_level: 'debug' },
  }));
  assert.deepEqual(summary.rows, [{ label: 'Nesting depth', proposed: '8' }]);
});

test('a missing daemon value never falls back to the requested value', () => {
  assert.deepEqual(mutationChangePreview(mutations.identityRename('requested'), preview({})).rows,
    [{ label: 'Display name', proposed: 'Not reported' }]);
  assert.equal(mutationChangePreview(mutations.settingsUpdate({ log_level: 'debug' }), preview({})).rows[0]?.proposed,
    'Not reported');
});

test('state and removal summaries use daemon resource identities', () => {
  assert.deepEqual(mutationChangePreview(mutations.inboundState('request', false), preview({
    inbound: { id: 'checked-inbound', enabled: false, disabled_cause: 'maintenance' },
  })).rows, [
    { label: 'Inbound ID', proposed: 'checked-inbound' }, { label: 'Enabled', proposed: 'No' },
    { label: 'Reason', proposed: 'maintenance' },
  ]);
  assert.deepEqual(mutationChangePreview(mutations.inboundRemove('request'), preview({ removed: 'checked-inbound' })).rows,
    [{ label: 'Remove inbound', proposed: 'checked-inbound' }]);
  assert.deepEqual(mutationChangePreview(mutations.inboundState('socks', true), preview({
    inbound: { kind: 'socks', enabled: true },
  })).rows, [{ label: 'Listener', proposed: 'socks' }, { label: 'Enabled', proposed: 'Yes' }]);
});

test('inbound edits report the resolved listener including existing disabled state', () => {
  const rows = mutationChangePreview(mutations.inboundPut({ kind: 'socks', listen: '127.0.0.1:2000' }), preview({
    inbound: { kind: 'socks', listen: '127.0.0.1:2000', purpose: 'client', enabled: false },
  })).rows;
  assert.deepEqual(rows.find((row) => row.label === 'Enabled'), { label: 'Enabled', proposed: 'No' });
  assert.deepEqual(rows.find((row) => row.label === 'Purpose'), { label: 'Purpose', proposed: 'client' });
});

test('identity initialization distinguishes creation and recovery without inventing a node ID', () => {
  const create = mutationChangePreview(mutations.identityInit('lab'), preview({
    identity: { state: 'uninitialized' }, node: { display_name: 'lab' }, would_create_backing: true,
  }));
  assert.equal(create.rows[0]?.proposed, 'Create new identity');
  assert.equal(create.rows.some((row) => row.label === 'Node ID'), false);
  assert.match(create.note ?? '', /generated when applied/);
  const recover = mutationChangePreview(mutations.identityInit(), preview({
    identity: { state: 'backed' }, node: { node_id: 'recovered-node' }, recovered: true,
  }));
  assert.deepEqual(recover.rows, [
    { label: 'Identity', proposed: 'Recover existing identity' }, { label: 'Node ID', proposed: 'recovered-node' },
  ]);
});

test('expandable evidence excludes credential material wherever it appears', () => {
  const operation = mutations.inboundCreate({ id: 'socks-a', protocol: 'socks', purpose: 'user',
    native: { settings: { auth: 'password', accounts: [{ user: 'alice', pass: 'private-test-value' }] } } });
  const response = preview({
    inbound: { id: 'socks-a', protocol: 'socks' },
    password: 'different-password', nested: [{ private_key: 'different-key', message: 'echo private-test-value' }],
    'private-test-value': 'echo',
  });
  const evidence = JSON.stringify(safeMutationPayload(operation, response));
  for (const secret of ['private-test-value', 'different-password', 'different-key']) {
    assert.equal(evidence.includes(secret), false);
  }
});

test('native credential redaction preserves public inbound IDs and usernames', () => {
  const operation = mutations.inboundCreate({ id: 'office-socks', name: 'office', protocol: 'socks', purpose: 'user',
    native: { settings: { auth: 'password', accounts: [{ user: 'office', pass: 'private-new-pass' }] }, stream_settings: { network: 'tcp', security: 'none' } } });
  assert.equal(operation.secretValues?.includes('office'), false);
  assert.equal(operation.secretValues?.includes('tcp'), false);
  assert.equal(operation.secretValues?.includes('private-new-pass'), true);
  const response = preview({ inbound: { id: 'office-socks', name: 'office', protocol: 'socks', purpose: 'user', listen: '127.0.0.1:1080', enabled: true,
    native: { settings_configured: true, stream_settings_configured: true, sniffing_configured: false,
      settings: { accounts: [{ user: 'office', pass: 'private-new-pass' }] } } } });
  const rows = mutationChangePreview(operation, response).rows;
  assert.deepEqual(rows.find((row) => row.label === 'Inbound ID'), { label: 'Inbound ID', proposed: 'office-socks' });
  assert.deepEqual(rows.find((row) => row.label === 'Name'), { label: 'Name', proposed: 'office' });
  assert.equal(JSON.stringify(safeMutationPayload(operation, response)).includes('private-new-pass'), false);
  assert.equal(JSON.stringify(safeMutationPayload(operation, response)).includes('accounts'), false);
  const uuid = '809052ef-b4e0-42d1-bdb7-0303854d516e';
  const vless = mutations.inboundCreate({ id: 'uuid-listener', native: { settings: { clients: [{ id: uuid, email: 'office' }] } } });
  assert.equal(vless.secretValues?.includes(uuid), true);
  assert.equal(vless.secretValues?.includes('office'), false);
  assert.equal(JSON.stringify(safeMutationPayload(vless, { message: 'echo ' + uuid })).includes(uuid), false);
});

test('native inbound summary uses public flags and reports deletion by immutable ID', () => {
  const operation = mutations.inboundUpdate({ id: 'listener-a', native: { sniffing: {} } });
  const rows = mutationChangePreview(operation, preview({ inbound: { id: 'listener-a', name: 'Listener', protocol: 'socks', purpose: 'user', listen: '127.0.0.1:1080', enabled: false,
    native: { settings_configured: true, stream_settings_configured: false, sniffing_configured: true } } })).rows;
  assert.deepEqual(rows.find((row) => row.label === 'Sniffing'), { label: 'Sniffing', proposed: 'Replaced' });
  assert.equal(rows.some((row) => row.label === 'Protocol settings'), false);
  assert.deepEqual(mutationChangePreview(mutations.inboundRemove('listener-a'), preview({ removed: 'listener-a' })).rows,
    [{ label: 'Remove inbound', proposed: 'listener-a' }]);
});

test('restore and runtime reload describe scope without inventing a field diff', () => {
  const restore = mutationChangePreview(mutations.configRestoreLastGood(), preview({ source: 'last-known-good', restored: false }));
  assert.deepEqual(restore.rows, [{ label: 'Restore from', proposed: 'last-known-good' }]);
  assert.match(restore.note ?? '', /does not provide a field-by-field preview/);
  const reload = mutationChangePreview(mutations.runtimeReload(), { before_revision: 8, after_revision: 8, reconciliation_state: 'pending' });
  assert.deepEqual(reload.rows, [{ label: 'Reload configuration', proposed: 'Revision 8' }]);
});

test('unknown operations do not stringify arbitrary response fields', () => {
  const summary = mutationChangePreview({ ...mutations.runtimeReload(), path: '/v1/domain/future' }, preview({
    arbitrary_private_data: 'not-for-display',
  }));
  assert.equal(summary.rows.length, 0);
  assert.match(summary.note ?? '', /did not provide/);
  assert.equal(JSON.stringify(summary).includes('not-for-display'), false);
});

test('a batch reads as its operations, in order', () => {
  const operation = batchMutation([mutations.inboundState('in-a', false), mutations.inboundRemove('in-b')]);
  assert.deepEqual(mutationChangePreview(operation, preview({ action: 'batch', results: [
    { inbound: { id: 'in-a', enabled: false } },
    { removed: 'in-b' },
  ] })).rows, [
    { label: 'Inbound ID', proposed: 'in-a' }, { label: 'Enabled', proposed: 'No' },
    { label: 'Remove inbound', proposed: 'in-b' },
  ]);
});
