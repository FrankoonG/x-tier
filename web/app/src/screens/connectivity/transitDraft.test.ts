import assert from 'node:assert/strict';
import test from 'node:test';
import { parseRange, transitChanged, transitDraft, transitIssues, transitSetting } from './transitDraft.ts';

const defaults = { serve: true, port_mapping: { enabled: true, port_range: null }, kernel: null };

test('the default setting round-trips with no issues', () => {
  const draft = transitDraft(defaults);
  assert.deepEqual(transitIssues(draft), []);
  assert.deepEqual(transitSetting(draft), defaults);
  assert.equal(transitChanged(draft, defaults), false);
  assert.equal(transitChanged({ ...draft, serve: false }, defaults), true);
});

test('a port range is one range above the privileged ports', () => {
  assert.deepEqual(parseRange('40000-40999'), { first: 40000, last: 40999 });
  assert.deepEqual(parseRange(' 41000 '), { first: 41000, last: 41000 });
  assert.equal(parseRange('40999-40000'), null);
  assert.equal(parseRange('1-2,3'), null);
  const draft = transitDraft(defaults);
  assert.deepEqual(transitIssues({ ...draft, portRange: '80-90' }).map((issue) => issue.field), ['portRange']);
  assert.deepEqual(transitSetting({ ...draft, portRange: '40000-40999' }).port_mapping.port_range, { first: 40000, last: 40999 });
});

test('the kernel backend needs every reservation, and its ports apart from the mapping range', () => {
  const draft = { ...transitDraft(defaults), kernel: true, portRange: '40000-40999' };
  assert.deepEqual(transitIssues(draft).map((issue) => issue.field).sort(), ['egress', 'egressPorts', 'ingress', 'mark', 'zone']);
  const full = { ...draft, ingress: 'eth0', egress: 'eth1', zone: '7', mark: '4096', egressPorts: '40500-40600' };
  assert.deepEqual(transitIssues(full).map((issue) => issue.key), ['transitSettings.err.overlap']);
  const ok = { ...full, egressPorts: '50000-50999' };
  assert.deepEqual(transitIssues(ok), []);
  assert.deepEqual(transitSetting(ok).kernel, { ingress_interface: 'eth0', egress_interface: 'eth1', conntrack_zone: 7, flow_mark: 4096, egress_ports: { first: 50000, last: 50999 } });
});
