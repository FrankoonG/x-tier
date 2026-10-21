import assert from 'node:assert/strict';
import test from 'node:test';
import type { DNSLimits, DNSPolicy } from '../../api/dns.ts';
import {
  buildDNSPolicy, emptyServer, formatServer, hostProblem, isDNSDraftDirty, newDNSDraft, parseServer, serverProblem, strategyLabel,
} from './dnsDraft.ts';
import { translate } from '../../i18n/core.ts';

const limits: DNSLimits = { max_nameservers: 2, max_hosts: 2, max_host_addresses: 2, min_timeout_ms: 10, max_timeout_ms: 10000 };

const saved: DNSPolicy = {
  version: 1,
  domain_strategy: 'ip_if_non_match',
  nameservers: ['udp://1.1.1.1:53', 'tcp://[2001:db8::1]:853'],
  hosts: { 'nas.lan': ['192.168.1.10', '2001:db8::10'], 'a.lan': ['10.0.0.1'] },
  timeout_ms: 1500,
};

test('nameservers parse and print in the canonical wire form', () => {
  assert.deepEqual(parseServer('tcp://[2001:db8::1]:853'), { protocol: 'tcp', address: '2001:db8::1', port: '853' });
  assert.equal(parseServer('udp://1.1.1.1'), null);
  assert.equal(parseServer('system'), null);
  assert.equal(formatServer({ protocol: 'udp', address: ' 2001:DB8:0::1 ', port: '053' }), 'udp://[2001:db8::1]:53');
  assert.equal(serverProblem({ protocol: 'udp', address: '0.0.0.0', port: '53' }), 'Use a unicast address.');
  assert.equal(serverProblem({ protocol: 'udp', address: '224.0.0.1', port: '53' }), 'Use a unicast address.');
  assert.equal(serverProblem({ protocol: 'udp', address: 'dns.google', port: '53' }), 'Enter an IP address.');
  assert.match(serverProblem({ protocol: 'udp', address: '8.8.8.8', port: '70000' })!, /Port/);
  assert.equal(serverProblem(emptyServer()), 'Enter an IP address.');
});

test('a saved policy round-trips through the draft unchanged', () => {
  const draft = newDNSDraft(saved);
  assert.equal(draft.mode, 'explicit');
  assert.deepEqual(draft.hosts.map((host) => host.key), ['a.lan', 'nas.lan']);
  assert.equal(isDNSDraftDirty(draft, saved), false);
  const policy = buildDNSPolicy(draft, { ...limits, max_hosts: 10 });
  assert.deepEqual(policy, {
    domain_strategy: 'ip_if_non_match',
    nameservers: saved.nameservers,
    hosts: { 'a.lan': ['10.0.0.1'], 'nas.lan': ['192.168.1.10', '2001:db8::10'] },
    timeout_ms: 1500,
  });
});

test('defaults: no policy means the system resolver and nothing else', () => {
  const draft = newDNSDraft(null);
  assert.deepEqual(draft, { strategy: 'as_is', mode: 'system', servers: [], hosts: [], timeoutMs: null });
  assert.deepEqual(buildDNSPolicy(draft, limits), { domain_strategy: 'as_is' });
  // Blank rows are not edits.
  draft.hosts.push({ key: '', value: '' });
  assert.equal(isDNSDraftDirty(draft, null), false);
  draft.strategy = 'ip_on_demand';
  assert.equal(isDNSDraftDirty(draft, null), true);
  assert.equal(strategyLabel(''), 'As is');
  assert.equal(strategyLabel('ip_on_demand'), 'IP on demand');
});

test('explicit resolvers need at least one valid, distinct server within the limit', () => {
  const draft = newDNSDraft(null);
  draft.mode = 'explicit';
  assert.throws(() => buildDNSPolicy(draft, limits), /Add a nameserver/);
  draft.servers = [{ protocol: 'udp', address: '9.9.9.9', port: '53' }, { protocol: 'udp', address: '9.9.9.9', port: '53' }];
  assert.throws(() => buildDNSPolicy(draft, limits), /listed twice/);
  draft.servers.push({ protocol: 'tcp', address: '1.1.1.1', port: '53' });
  assert.throws(() => buildDNSPolicy(draft, limits), /at most 2/);
  draft.servers = [{ protocol: 'udp', address: '9.9.9.9', port: '53' }, { protocol: 'tcp', address: '9.9.9.9', port: '53' }, emptyServer()];
  assert.deepEqual(buildDNSPolicy(draft, limits).nameservers, ['udp://9.9.9.9:53', 'tcp://9.9.9.9:53']);
});

test('static hosts are lowercase names with distinct canonical addresses', () => {
  assert.equal(hostProblem({ key: 'NAS.lan', value: '10.0.0.1' }, 2), 'Use lowercase.');
  assert.match(hostProblem({ key: 'nas.lan', value: '' }, 2)!, /at least one/);
  assert.match(hostProblem({ key: 'nas.lan', value: '10.0.0.1, 10.0.0.2 10.0.0.3' }, 2)!, /at most 2/);
  assert.match(hostProblem({ key: 'nas.lan', value: '2001:db8::1, 2001:DB8:0::1' }, 2)!, /twice/);
  assert.match(hostProblem({ key: 'nas.lan', value: 'nas' }, 2)!, /not an IP/);
  const draft = newDNSDraft(null);
  draft.hosts = [{ key: 'nas.lan', value: '2001:DB8::0001' }, { key: 'nas.lan', value: '10.0.0.2' }];
  assert.throws(() => buildDNSPolicy(draft, limits), /nas\.lan is listed twice/);
  draft.hosts.pop();
  assert.deepEqual(buildDNSPolicy(draft, limits).hosts, { 'nas.lan': ['2001:db8::1'] });
});

test('timeout stays inside the daemon limits', () => {
  const draft = newDNSDraft(null);
  draft.timeoutMs = 5;
  assert.throws(() => buildDNSPolicy(draft, limits), /10 to 10000/);
  draft.timeoutMs = 2500;
  assert.equal(buildDNSPolicy(draft, limits).timeout_ms, 2500);
});

test('DNS messages follow the screen language when a translator is passed', () => {
  const zh = (key: Parameters<typeof translate>[1], vars?: Record<string, string | number>) => translate('zh', key, vars);
  assert.equal(serverProblem({ protocol: 'udp', address: '0.0.0.0', port: '53' }, zh), '请使用单播地址。');
  const draft = newDNSDraft(null);
  draft.timeoutMs = 5;
  assert.throws(() => buildDNSPolicy(draft, limits, zh), /超时须在 10 到 10000 毫秒之间/);
});
