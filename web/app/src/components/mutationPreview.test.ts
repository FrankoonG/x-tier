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

test('peer edits include only requested fields and the actual grant revocation', () => {
  const operation = mutations.peerUpdate('peer-a', { direction: 'outbound', nestedEnabled: false, revokeNodeEgressGrant: true });
  assert.deepEqual(mutationChangePreview(operation, preview({
    peer: { name: 'peer-a', direction: 'outbound', nested_enabled: false, addr: 'not-a-change' },
    node_egress_grant_revoked: true,
  })).rows, [
    { label: 'Peer', proposed: 'peer-a' }, { label: 'May dial', proposed: 'outbound' },
    { label: 'Intermediate hop', proposed: 'No' }, { label: 'Node egress grant', proposed: 'Revoked' },
  ]);
});

test('peer creation reports daemon defaults including omitted optional profile', () => {
  const operation = mutations.peerCreate({ name: 'new', nodeId: 'node-a', direction: 'outbound', nestedEnabled: false });
  const rows = mutationChangePreview(operation, preview({ peer: {
    name: 'new', node_id: 'node-a', direction: 'outbound', nested_enabled: false, enabled: true,
  } })).rows;
  assert.deepEqual(rows.find((row) => row.label === 'Profile'), { label: 'Profile', proposed: 'None' });
  assert.deepEqual(rows.find((row) => row.label === 'Enabled'), { label: 'Enabled', proposed: 'Yes' });
});

test('state and removal summaries use daemon resource identities', () => {
  assert.deepEqual(mutationChangePreview(mutations.peerState('request', false), preview({
    peer: { name: 'checked-peer', enabled: false, disabled_cause: 'maintenance' },
  })).rows, [
    { label: 'Peer', proposed: 'checked-peer' }, { label: 'Enabled', proposed: 'No' },
    { label: 'Reason', proposed: 'maintenance' },
  ]);
  assert.deepEqual(mutationChangePreview(mutations.peerRemove('request'), preview({
    removed: 'checked-peer', node_egress_grant_revoked: true,
  })).rows, [
    { label: 'Remove peer', proposed: 'checked-peer' }, { label: 'Node egress grant', proposed: 'Revoked' },
  ]);
  assert.deepEqual(mutationChangePreview(mutations.inboundState('socks', true), preview({
    inbound: { kind: 'socks', enabled: true },
  })).rows, [{ label: 'Listener', proposed: 'socks' }, { label: 'Enabled', proposed: 'Yes' }]);
});

test('inbound edits report the resolved listener including existing disabled state', () => {
  const rows = mutationChangePreview(mutations.inboundPut({ kind: 'socks', listen: '127.0.0.1:2000' }), preview({
    inbound: { kind: 'socks', listen: '127.0.0.1:2000', purpose: 'client', enabled: false },
  })).rows;
  assert.deepEqual(rows.find((row) => row.label === 'Enabled'), { label: 'Enabled', proposed: 'No' });
  assert.deepEqual(rows.find((row) => row.label === 'Exit peer'), { label: 'Exit peer', proposed: 'None' });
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

test('profile summary and expandable evidence exclude credential material', () => {
  const operation = mutations.xrayProfilePut({ id: 'profile-a', kind: 'vless', credential: 'private-test-value' });
  const response = preview({
    xray_profile: { id: 'profile-a', kind: 'vless', credential: 'private-test-value' },
    password: 'different-password', nested: [{ private_key: 'different-key', message: 'echo private-test-value' }],
    'private-test-value': 'echo',
  });
  assert.deepEqual(mutationChangePreview(operation, response).rows, [
    { label: 'Profile', proposed: 'profile-a' }, { label: 'Protocol', proposed: 'vless' },
  ]);
  const evidence = JSON.stringify(safeMutationPayload(operation, response));
  for (const secret of ['private-test-value', 'different-password', 'different-key']) {
    assert.equal(evidence.includes(secret), false);
  }
  assert.deepEqual(mutationChangePreview(mutations.xrayProfileRemove('requested'), preview({ removed: 'checked' })).rows,
    [{ label: 'Remove profile', proposed: 'checked' }]);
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

test('egress replacement includes every policy list and inclusive port ranges', () => {
  const operation = mutations.nodeEgressGrantPut('peer-a', {
    sourceNodeId: 'source-a', network: 'tcp', allowCIDRs: ['10.0.0.0/8'],
    allowPrivateCIDRs: [], denyCIDRs: [], allowPorts: [{ from: 443, to: 443 }],
  });
  const summary = mutationChangePreview(operation, preview({ node_egress_grant: {
    source_node_id: 'source-a', network: 'tcp', allow_cidrs: ['0.0.0.0/0'],
    allow_private_cidrs: [], deny_cidrs: ['10.0.0.0/8'], allow_ports: [{ from: 80, to: 80 }, { from: 443, to: 444 }],
  } }));
  assert.deepEqual(summary.rows, [
    { label: 'Source node', proposed: 'source-a' }, { label: 'Network', proposed: 'tcp' },
    { label: 'Allowed CIDRs', proposed: '0.0.0.0/0' }, { label: 'Allowed private CIDRs', proposed: 'None' },
    { label: 'Denied CIDRs', proposed: '10.0.0.0/8' }, { label: 'Allowed ports', proposed: '80, 443–444' },
  ]);
  assert.match(summary.note ?? '', /complete egress grant/);
  assert.deepEqual(mutationChangePreview(mutations.nodeEgressGrantRevoke('peer-a', 'source-a'), preview({
    source_node_id: 'source-a',
  })).rows, [{ label: 'Revoke egress for', proposed: 'source-a' }]);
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
  const operation = batchMutation([mutations.peerState('peer-a', false), mutations.peerRemove('peer-b')]);
  assert.deepEqual(mutationChangePreview(operation, preview({ action: 'batch', results: [
    { peer: { name: 'peer-a', enabled: false } },
    { removed: 'peer-b' },
  ] })).rows, [
    { label: 'Peer', proposed: 'peer-a' }, { label: 'Enabled', proposed: 'No' },
    { label: 'Remove peer', proposed: 'peer-b' },
  ]);
});
