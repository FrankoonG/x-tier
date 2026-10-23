import assert from 'node:assert/strict';
import test from 'node:test';

import { CommandFailure } from './control.ts';
import { adviseCode, describeFailure, errorKeys, KNOWN_ERROR_CODES } from './errors.ts';
import { DICTIONARIES, setCurrentLocale } from '../i18n/core.ts';

test('route compiler public codes all have operator guidance', () => {
  for (const code of [
    'path.edge_disabled',
    'topology.local_missing',
    'route.terminal_mismatch',
    'route.session_kind_mismatch',
    'route.instance_mismatch',
  ]) {
    const advice = adviseCode(code);
    assert.notEqual(advice.title, 'The command failed', code);
    assert.equal(advice.blocked, true, code);
  }
});

test('node egress grant public codes all have operator guidance', () => {
  for (const code of [
    'config.node_egress_grant_revoke_required',
    'config.node_egress_grant_source_required',
    'config.node_egress_grant_source_mismatch',
    'config.node_egress_grant_peer_unknown',
    'config.node_egress_grant_peer_inbound_required',
    'config.node_egress_grant_network_invalid',
    'config.node_egress_grant_cidr_invalid',
    'config.node_egress_grant_cidr_duplicate',
    'config.node_egress_grant_ports_required',
    'config.node_egress_grant_port_invalid',
    'config.node_egress_grant_invalid',
    'config.node_egress_grant_unknown',
  ]) {
    const advice = adviseCode(code);
    assert.notEqual(advice.title, 'The command failed', code);
    assert.equal(advice.blocked, true, code);
  }
});

test('peer runtime profile refusals all have operator guidance', () => {
  for (const code of [
    'config.peer_identity_required',
    'config.peer_profile_required',
    'config.peer_profile_incompatible',
    'config.peer_inbound_profile_incompatible',
    'config.peer_credential_duplicate',
    'config.peer_credential_quarantined',
    'config.peer_credential_invalid',
    'config.peer_credential_quarantine_fingerprint_invalid',
    'config.peer_credential_quarantine_duplicate',
    'config.peer_credential_quarantine_reason_invalid',
    'config.peer_credential_quarantine_peers_required',
    'config.peer_credential_quarantine_peer_invalid',
    'config.peer_credential_quarantine_peer_duplicate',
    'config.peer_credential_quarantine_record_missing',
    'config.peer_credential_quarantine_reason_conflict',
    'config.peer_credential_quarantine_write',
    'config.peer_credential_quarantine_invalid',
    'config.peer_credential_ledger_read',
    'config.peer_credential_ledger_decode',
    'config.peer_credential_ledger_version',
    'config.peer_credential_ledger_invalid',
    'config.peer_credential_ledger_missing',
    'config.peer_credential_ledger_mismatch',
    'config.peer_credential_ledger_stale',
    'config.peer_credential_ledger_merge',
    'config.peer_credential_ledger_write',
    'config.peer_credential_ledger_directory',
    'config.peer_credential_ledger_encode',
    'config.last_good_credential_ledger',
  ]) {
    const advice = adviseCode(code);
    assert.notEqual(advice.title, 'The command failed', code);
    assert.equal(advice.blocked, true, code);
  }
});

test('last-known-good restore safety failures all have operator guidance', () => {
  for (const code of [
    'config.restore_backup_list',
    'config.restore_backup_read',
    'config.restore_backup_revision_unavailable',
    'config.restore_schema_newer',
    'config.restore_active_quarantine_invalid',
    'config.restore_quarantine_merge',
    'config.restore_quarantine_apply',
    'config.restore_credential_ledger_unavailable',
    'config.restore_credential_ledger_missing',
    'config.restore_revision_high_water_unavailable',
    'config.restore_revision_reserve',
    'config.restore_write',
    'config.recovery_active_unavailable',
    'config.revision_high_water_read',
    'config.revision_high_water_decode',
    'config.revision_high_water_version',
    'config.revision_high_water_negative',
    'config.revision_high_water_write',
    'config.revision_high_water_encode',
  ]) {
    const advice = adviseCode(code);
    assert.notEqual(advice.title, 'The command failed', code);
    assert.equal(advice.blocked, true, code);
  }
});

test('committed-revision barrier failures all have operator guidance', () => {
  for (const code of [
    'service.reload_apply',
    'service.reload_applied_unhealthy',
    'service.reload_not_applied',
    'service.reload_result_invalid',
    'service.reload_canceled',
    'service.committed_revision_invalid',
  ]) {
    const advice = adviseCode(code);
    assert.notEqual(advice.title, 'The command failed', code);
    assert.equal(advice.blocked, true, code);
    assert.equal(advice.needsRefresh, true, code);
  }
});

test('error guidance never overrides the daemon mutation outcome', () => {
  const refused = describeFailure(new CommandFailure(
    'config.commit_visible_and_resynced',
    'synthetic refusal',
    1,
    'not_applied',
  ));
  assert.equal(refused.applied, false);
  assert.equal(refused.title.includes('applied'), false);

  const landed = describeFailure(new CommandFailure(
    'domain.failed',
    'synthetic post-commit error',
    1,
    'applied',
  ));
  assert.equal(landed.applied, true);
});

test('web session outcomes all have operator guidance', () => {
  for (const code of [
    'webbridge.credential_invalid',
    'webbridge.rate_limited',
    'webbridge.session_invalid',
    'webbridge.session_changed',
    'webbridge.credential_unavailable',
    'webbridge.session_unavailable',
    'webbridge.fetch_metadata_required',
  ]) {
    assert.notEqual(adviseCode(code).title, 'The command failed', code);
  }
});

test('uncatalogued domain codes are named in words with a suffix hint', () => {
  const unknown = adviseCode('config.rule_route_unknown');
  assert.equal(unknown.title, 'Rule route unknown');
  assert.match(unknown.guidance, /no longer exists/);
  assert.match(adviseCode('config.geodata_in_use').guidance, /still uses it/);
  assert.match(adviseCode('flow.runtime_required').guidance, /running daemon/);
  assert.equal(adviseCode('config.rule_target_invalid').blocked, true);
});

test('an uncatalogued code on an applied outcome reads as saved, not refused', () => {
  const view = describeFailure(new CommandFailure('vpn.lifecycle_unavailable', 'no ipsec', 1, 'applied'));
  assert.equal(view.applied, true);
  assert.match(view.title, /^Saved/);
  assert.equal(view.blocked, true);
});

test('every catalogued code has its words in the dictionary, and no words lack a code', () => {
  const english = DICTIONARIES.en as Record<string, string>;
  for (const code of KNOWN_ERROR_CODES) {
    const keys = errorKeys(code);
    assert.ok(keys.title in english, `${code} title`);
    assert.ok(keys.guidance in english, `${code} guidance`);
  }
  const generic = new Set(['raw', 'coded', 'applied', 'panel']);
  for (const key of Object.keys(english)) {
    const code = /^err\.(.+)\.(title|guidance)$/.exec(key)?.[1];
    if (code && !generic.has(code)) assert.ok(KNOWN_ERROR_CODES.includes(code), key);
  }
});

test('advice is worded in the locale chosen when it is built', () => {
  setCurrentLocale('zh');
  try {
    assert.equal(adviseCode('config.locked').title, DICTIONARIES.zh['err.config.locked.title']);
    assert.equal(adviseCode('config.locked').blocked, false);
    assert.match(describeFailure(new CommandFailure('vpn.lifecycle_unavailable', 'x', 1, 'applied')).guidance, /vpn\.lifecycle_unavailable/);
  } finally {
    setCurrentLocale('en');
  }
  assert.equal(adviseCode('config.locked').title, 'The configuration is locked by another writer');
});

test('a member limiting sync requests is worth retrying after the interval', () => {
  setCurrentLocale('en');
  const advice = adviseCode('realm.sync_busy');
  assert.equal(advice.blocked, false);
  assert.equal(advice.severity, 'warning');
  assert.match(advice.guidance, /10 seconds/);
});
