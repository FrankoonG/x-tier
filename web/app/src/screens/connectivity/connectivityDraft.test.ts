import assert from 'node:assert/strict';
import test from 'node:test';
import type { ConnectivityProfile, InterfaceSource, MappingLease } from '../../api/connectivity.ts';
import { buildProbe, buildProfileInput, leaseProfileId, mappingBlocker, newProfileDraft, sourceKeyFor } from './connectivityDraft.ts';

const source = (key: string, address: string, extra: Partial<InterfaceSource> = {}): InterfaceSource => ({
  key, interface_index: 20, interface_name: 'Ethernet', address, prefix_bits: 24, mtu: 1500, up: true,
  generation: 'g'.repeat(64), default_candidate: true, ...extra,
});
const sources = [
  source('v4', '192.168.1.20'),
  source('v6', '2001:db8::20', { prefix_bits: 64 }),
  source('lo', '127.0.0.1', { interface_index: 1, interface_name: 'Loopback', default_candidate: false, excluded_reason: 'loopback' }),
];
const catalog = { sources, inboundIds: ['vless-node'] };

const filled = () => ({
  ...newProfileDraft('home', null, sources), gateway: '192.168.1.1:5351', internalPort: '8443', externalPort: '443', inboundId: 'vless-node',
});

test('new profiles default to TCP on the default IPv4 source', () => {
  const draft = newProfileDraft('home', null, sources);
  assert.equal(draft.transport, 'tcp');
  assert.equal(draft.sourceKey, 'v4');
  assert.equal(draft.lifetime, '60');
  assert.deepEqual(buildProfileInput(filled(), null, catalog), {
    id: 'home', protocol: 'pcp', transport: 'tcp', gateway: '192.168.1.1:5351', source: '192.168.1.20', interface_index: 20,
    internal_port: 8443, external_port: 443, inbound_id: 'vless-node', lifetime_seconds: 60, enabled: true, trusted_network: false,
  });
});

test('protocol rules are checked before the daemon', () => {
  assert.throws(() => buildProfileInput({ ...filled(), gateway: '192.168.1.1:80' }, null, catalog), /port 5351/);
  assert.throws(() => buildProfileInput({ ...filled(), sourceKey: 'v6' }, null, catalog), /same IP family/);
  assert.throws(() => buildProfileInput({ ...filled(), protocol: 'nat_pmp', sourceKey: 'v6', gateway: '[2001:db8::1]:5351' }, null, catalog), /IPv4 only/);
  assert.throws(() => buildProfileInput({ ...filled(), sourceKey: 'lo' }, null, catalog), /loopback/);
  assert.throws(() => buildProfileInput({ ...filled(), lifetime: '10' }, null, catalog), /30 to 3600/);
  assert.throws(() => buildProfileInput({ ...filled(), inboundId: 'gone' }, null, catalog), /inbound/);
  const upnp = { ...filled(), protocol: 'upnp' as const, gateway: '192.168.1.1:1900', deviceUrl: 'http://192.168.1.2:1900/desc.xml' };
  assert.throws(() => buildProfileInput(upnp, null, catalog), /gateway address/);
  assert.equal(buildProfileInput({ ...upnp, deviceUrl: 'http://192.168.1.1:1900/desc.xml' }, null, catalog).device_url, 'http://192.168.1.1:1900/desc.xml');
});

test('a saved profile round-trips through its inventory source', () => {
  const input = buildProfileInput(filled(), null, catalog);
  const saved: ConnectivityProfile = {
    enabled: true, trusted_network: true, protocol: 'pcp', transport: 'tcp', gateway: input.gateway,
    source: { interface_index: 20, address: '192.168.1.20', generation: 'g'.repeat(64) }, internal: '192.168.1.20:8443',
    external_port: 443, lifetime_seconds: 60, inbound_id: 'vless-node',
  };
  assert.equal(sourceKeyFor(saved.source, sources), 'v4');
  const draft = newProfileDraft('home', saved, sources);
  assert.equal(draft.internalPort, '8443');
  assert.equal(mappingBlocker(saved), null);
  assert.match(mappingBlocker({ ...saved, transport: 'udp' }) ?? '', /TCP only/);
  const node = { id: 'vless-node', protocol: 'vless', purpose: 'node', listen: '0.0.0.0:8443', enabled: true, certificate_id: 'tls' };
  assert.equal(mappingBlocker(saved, [node]), null);
  assert.match(mappingBlocker(saved, [{ ...node, certificate_id: undefined }]) ?? '', /TLS certificate/);
  assert.match(mappingBlocker(saved, [{ ...node, listen: '127.0.0.1:8443' }]) ?? '', /listens on 127.0.0.1:8443/);
  assert.equal(mappingBlocker(saved, [{ ...node, listen: '192.168.1.20:8443' }]), null);
  assert.match(mappingBlocker(saved, []) ?? '', /no longer exists/);
  const lease = { profile: saved } as MappingLease;
  assert.equal(leaseProfileId(lease, { home: saved }), 'home');
  assert.equal(leaseProfileId(lease, { other: { ...saved, external_port: 444 } }), null);
});

test('the probe needs a helper of the same family as its source', () => {
  assert.deepEqual(buildProbe({ helper: '198.51.100.7:3478', sourceKey: 'v4', sourcePort: '' }, sources),
    { helper: '198.51.100.7:3478', source: '192.168.1.20', interface_index: 20 });
  assert.throws(() => buildProbe({ helper: 'stun.example:3478', sourceKey: 'v4', sourcePort: '' }, sources), /IP address/);
  assert.throws(() => buildProbe({ helper: '[2001:db8::7]:3478', sourceKey: 'v4', sourcePort: '' }, sources), /same IP family/);
  assert.equal(buildProbe({ helper: '198.51.100.7:3478', sourceKey: 'v4', sourcePort: '40000' }, sources).source_port, 40000);
});
