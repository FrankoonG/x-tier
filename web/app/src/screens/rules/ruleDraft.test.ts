import assert from 'node:assert/strict';
import test from 'node:test';
import type { RoutingRule, RulesResponse } from '../../api/rules.ts';
import { isDNSHostName, parseCIDR, parseIP, plainIP } from './ipLiteral.ts';
import { translate } from '../../i18n/core.ts';
import {
  buildPreviewRequest, buildRuleInput, geodataPrefixes, intentsCovering, networkChoice, newPreviewDraft, newRuleDraft,
  suggestedPriority, targetProblem, targetSummary,
} from './ruleDraft.ts';

const catalog: Pick<RulesResponse, 'rules' | 'user_inbounds' | 'users' | 'route_intents' | 'geodata' | 'max_rule_targets'> = {
  rules: [
    { version: 1, id: 'ads', name: 'Ads', enabled: true, priority: 10, type: 'domain', targets: ['geosite:category-ads'], action: 'block' },
    { version: 1, id: 'lan', name: 'LAN', enabled: true, priority: 40, type: 'ip', targets: ['10.0.0.0/8'], networks: ['tcp', 'udp'], action: 'direct' },
  ],
  user_inbounds: [{ id: 'socks', name: 'SOCKS', protocol: 'socks', enabled: true }],
  users: [{ id: 'alice', username: 'alice', enabled: true }],
  route_intents: [
    { id: 'tokyo', name: 'Tokyo', enabled: true, networks: ['tcp'] },
    { id: 'paris', name: 'Paris', enabled: true, networks: ['tcp', 'udp'] },
  ],
  geodata: ['geosite.dat', 'private.dat'],
  max_rule_targets: 3,
};

test('IP literals follow Go netip, including the canonical IPv6 form', () => {
  assert.equal(parseIP('192.168.1.1')?.canonical, '192.168.1.1');
  assert.equal(parseIP('192.168.01.1'), null);
  assert.equal(parseIP('2001:DB8:0:0:0:0:0:1')?.canonical, '2001:db8::1');
  assert.equal(parseIP('2001:db8:0:0:1:0:0:1')?.canonical, '2001:db8::1:0:0:1');
  assert.equal(parseIP('::')?.canonical, '::');
  assert.equal(parseIP('::ffff:1.2.3.4')?.canonical, '::ffff:1.2.3.4');
  assert.equal(parseIP('64:ff9b::192.0.2.33')?.canonical, '64:ff9b::c000:221');
  assert.equal(plainIP('::ffff:1.2.3.4'), null);
  assert.equal(plainIP('fe80::1%eth0'), null);
  assert.equal(parseIP('1::2::3'), null);
  assert.equal(parseIP('1:2:3:4:5:6:7:8:9'), null);
  assert.equal(parseCIDR('10.0.0.0/8')?.bits, 8);
  assert.equal(parseCIDR('10.0.0.0/33'), null);
  assert.equal(parseCIDR('2001:db8::/129'), null);
  assert.ok(isDNSHostName('a-b.example_x.com'));
  assert.ok(!isDNSHostName('Example.com'));
  assert.ok(!isDNSHostName('-a.com'));
  assert.ok(!isDNSHostName('a.com.'));
});

test('domain targets accept the daemon grammar and name the fix', () => {
  const bound = catalog.geodata;
  for (const ok of ['example.com', 'Example.COM', '*.example.com', 'full:api.example.com', 'keyword:ads', 'regexp:^a+$', 'geosite:cn', 'geosite:google@ads', 'ext:private.dat:corp']) {
    assert.equal(targetProblem('domain', ok, bound), null, ok);
  }
  assert.match(targetProblem('domain', '*.', bound)!, /\*\.example\.com/);
  assert.match(targetProblem('domain', '10.0.0.0/8', bound)!, /IP rule/);
  assert.match(targetProblem('domain', 'geoip:cn', bound)!, /IP rules/);
  assert.match(targetProblem('domain', 'regexp:(', bound)!, /pattern/);
  assert.match(targetProblem('domain', 'suffix:x.com', bound)!, /domain:/);
  assert.match(targetProblem('domain', 'ext:missing.dat:x', bound)!, /not bound/);
  assert.match(targetProblem('domain', ' example.com', bound)!, /spaces/);
});

test('IP targets accept literals, CIDRs, ranges and negation', () => {
  const bound = ['geoip.dat'];
  for (const ok of ['1.1.1.1', '2001:db8::1', '10.0.0.0/8', '!192.168.0.0/16', '10.0.0.1-10.0.0.9', 'geoip:cn', '!geoip:private', 'geoip:!cn']) {
    assert.equal(targetProblem('ip', ok, bound), null, ok);
  }
  assert.match(targetProblem('ip', '10.0.0.9-10.0.0.1', bound)!, /backwards/);
  assert.match(targetProblem('ip', '10.0.0.1-::1', bound)!, /same family/);
  assert.match(targetProblem('ip', 'example.com', bound)!, /domain rule/);
  assert.match(targetProblem('ip', 'geosite:cn', bound)!, /domain rules/);
  assert.match(targetProblem('ip', 'geoip:cn', [])!, /geoip\.dat is not bound/);
  assert.match(targetProblem('ip', '10.0.0.0/40', bound)!, /CIDR/);
});

test('geodata prefixes follow the rule type and the bound names', () => {
  assert.deepEqual(geodataPrefixes('domain', ['geoip.dat', 'geosite.dat', 'corp.dat']), ['geosite:', 'ext:corp.dat:']);
  assert.deepEqual(geodataPrefixes('ip', ['geoip.dat', 'geosite.dat']), ['geoip:']);
  assert.deepEqual(geodataPrefixes('all', ['geoip.dat']), []);
});

test('a new rule lands after the last one and validates before review', () => {
  assert.equal(suggestedPriority([]), 100);
  assert.equal(suggestedPriority(catalog.rules), 50);
  const draft = newRuleDraft(null, catalog);
  assert.equal(draft.priority, 50);
  assert.throws(() => buildRuleInput(draft, null, catalog), /ID/);
  draft.id = 'ads';
  assert.throws(() => buildRuleInput(draft, null, catalog), /already exists/);
  draft.id = 'video';
  assert.throws(() => buildRuleInput(draft, null, catalog), /name/);
  draft.name = 'Video';
  assert.throws(() => buildRuleInput(draft, null, catalog), /at least one target/);
  draft.targets = ['a.com', 'b.com', 'c.com', 'd.com'];
  assert.throws(() => buildRuleInput(draft, null, catalog), /at most 3/);
  draft.targets = ['a.com', 'a.com'];
  assert.throws(() => buildRuleInput(draft, null, catalog), /duplicate/);
  draft.targets = ['*.video.example'];
  const input = buildRuleInput(draft, null, catalog);
  assert.deepEqual(input, { id: 'video', name: 'Video', enabled: true, priority: 50, type: 'domain', targets: ['*.video.example'], action: 'direct' });
});

test('route actions only take intents that carry the chosen networks', () => {
  assert.deepEqual(intentsCovering('both', catalog.route_intents).map((intent) => intent.id), ['paris']);
  assert.deepEqual(intentsCovering('tcp', catalog.route_intents).map((intent) => intent.id), ['tokyo', 'paris']);
  const draft = newRuleDraft(null, catalog);
  Object.assign(draft, { id: 'r', name: 'R', type: 'all', targets: ['left.over'], action: 'route' });
  assert.throws(() => buildRuleInput(draft, null, catalog), /Choose a route/);
  draft.routeIntentId = 'tokyo';
  assert.throws(() => buildRuleInput(draft, null, catalog), /does not carry TCP\+UDP/);
  draft.network = 'tcp';
  const input = buildRuleInput(draft, null, catalog);
  assert.deepEqual(input.targets, []);
  assert.deepEqual(input.networks, ['tcp']);
  assert.equal(input.route_intent_id, 'tokyo');
  // A disabled rule may keep a route that does not carry its networks.
  draft.network = 'both';
  draft.enabled = false;
  assert.equal(buildRuleInput(draft, null, catalog).route_intent_id, 'tokyo');
  // Direct and block never send a route.
  draft.action = 'block';
  assert.equal(buildRuleInput(draft, null, catalog).route_intent_id, undefined);
});

test('editing keeps saved fields and refuses vanished references', () => {
  const lan = catalog.rules[1] as RoutingRule;
  assert.equal(networkChoice(lan.networks), 'both');
  const draft = newRuleDraft(lan, catalog);
  assert.deepEqual(buildRuleInput(draft, lan, catalog).networks, ['tcp', 'udp']);
  draft.ingress = ['socks', 'gone'];
  assert.throws(() => buildRuleInput(draft, lan, catalog), /Inbound gone/);
  draft.ingress = ['socks'];
  draft.users = ['alice'];
  const input = buildRuleInput(draft, lan, catalog);
  assert.equal(input.id, 'lan');
  assert.deepEqual(input.ingress, ['socks']);
  assert.deepEqual(input.users, ['alice']);
});

test('table summaries and the tester request', () => {
  assert.deepEqual(targetSummary(['a', 'b', 'c', 'd']), { shown: ['a', 'b'], more: 2 });
  assert.deepEqual(targetSummary([]), { shown: [], more: 0 });
  const preview = newPreviewDraft(catalog);
  assert.equal(preview.inboundId, 'socks');
  assert.throws(() => buildPreviewRequest(preview), /host/);
  preview.host = ' example.com ';
  preview.port = 0;
  assert.throws(() => buildPreviewRequest(preview), /Port/);
  preview.port = 443;
  assert.deepEqual(buildPreviewRequest(preview), { inbound_id: 'socks', network: 'tcp', host: 'example.com', port: 443 });
  preview.userId = 'alice';
  assert.equal(buildPreviewRequest(preview).user_id, 'alice');
});

test('messages follow the screen language when a translator is passed', () => {
  const zh = (key: Parameters<typeof translate>[1], vars?: Record<string, string | number>) => translate('zh', key, vars);
  const ko = (key: Parameters<typeof translate>[1], vars?: Record<string, string | number>) => translate('ko', key, vars);
  assert.equal(targetProblem('ip', 'geoip:cn', [], zh), 'geoip.dat 未绑定。');
  assert.match(targetProblem('domain', '10.0.0.0/8', [], ko)!, /IP 규칙/);
  const draft = newRuleDraft(null, catalog);
  Object.assign(draft, { id: 'x', name: 'X', targets: ['a.com', 'a.com'] });
  assert.throws(() => buildRuleInput(draft, null, catalog, zh), /重复/);
});
