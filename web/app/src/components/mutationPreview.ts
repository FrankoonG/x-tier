import type { DomainMutation } from '../api/control';
import { translate } from '../i18n/core.ts';
import type { MessageKey } from '../i18n/en.ts';

type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;
const english: Translate = (key, vars) => translate('en', key, vars);

export interface ChangeRow {
  label: string;
  proposed: string;
}

export interface ChangePreview {
  rows: ChangeRow[];
  note?: string;
}

type RecordValue = Record<string, unknown>;

function record(value: unknown): RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as RecordValue : {};
}

/** Keep credentials out of both the summary and the expandable response. */
export function safeMutationPayload(operation: DomainMutation, payload: unknown): unknown {
  const secrets = [...(operation.secretValues ?? []), operation.body.credential]
    .filter((value): value is string => typeof value === 'string' && value.length > 0);
  const sensitiveKeys = /^(credential|password|private_?key|secretKey|preSharedKey|seed|secret|token|uuid)$/i;
  const redact = (text: string) => secrets.reduce(
    (safe, secret) => safe.replaceAll(secret, '[redacted]'), text,
  );
  const visit = (value: unknown): unknown => {
    if (typeof value === 'string') return redact(value);
    if (Array.isArray(value)) return value.map(visit);
    if (value !== null && typeof value === 'object') {
      return Object.fromEntries(Object.entries(value).map(([key, entry]) => [
        redact(key), sensitiveKeys.test(key) ? '[redacted]'
          : key === 'native' && operation.path.startsWith('/v1/domain/inbounds')
            ? Object.fromEntries(Object.entries(record(entry)).filter(([name, flag]) => name.endsWith('_configured') && typeof flag === 'boolean'))
            : visit(entry),
      ]));
    }
    return value;
  };
  return visit(payload);
}

function valueText(value: unknown, t: Translate): string {
  if (value === undefined || value === null) return t('chg.notReported');
  if (typeof value === 'boolean') return value ? t('chg.yes') : t('chg.no');
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'string') return value || t('chg.none');
  if (Array.isArray(value) && value.every((item) => typeof item === 'string')) {
    return value.length ? value.join(', ') : t('chg.none');
  }
  return t('chg.notReported');
}

const settingLabels: Record<string, MessageKey> = {
  log_level: 'chg.settings.logLevel',
  max_nested_depth: 'chg.settings.nestedDepth',
  max_response_nodes: 'chg.settings.responseNodes',
  max_response_bytes: 'chg.settings.responseBytes',
  max_cache_entries: 'chg.settings.cacheEntries',
  max_fetch_fan_out: 'chg.settings.fanOut',
};

const peerLabels: Record<string, MessageKey> = {
  name: 'chg.peer.name', node_id: 'chg.nodeId', addr: 'chg.peer.addr', direction: 'chg.peer.direction',
  xray_profile_id: 'chg.profile', nested_enabled: 'chg.peer.nested', enabled: 'chg.enabled',
  disabled_cause: 'chg.reason',
};

const inboundLabels: Record<string, MessageKey> = {
  id: 'chg.inbound.id', name: 'chg.inbound.name', protocol: 'chg.protocol',
  kind: 'chg.inbound.kind', listen: 'chg.inbound.listen', purpose: 'chg.inbound.purpose',
  xray_profile_id: 'chg.profile', exit_peer: 'chg.inbound.exitPeer', enabled: 'chg.enabled',
  certificate_id: 'chg.inbound.certificate',
  disabled_cause: 'chg.reason',
};

/**
 * The response reports the proposed resource, never a before snapshot. Only
 * read known public result fields; the request selects which fields matter,
 * but is never substituted for a missing daemon value.
 */
export function mutationChangePreview(operation: DomainMutation, payload: unknown, t: Translate = english): ChangePreview {
  const response = record(safeMutationPayload(operation, payload));
  const result = record(response.result);
  const rows: ChangeRow[] = [];
  const add = (label: MessageKey, value: unknown) => rows.push({ label: t(label), proposed: valueText(value, t) });
  const fields = (source: RecordValue, labels: Record<string, MessageKey>, keys: string[]) => {
    for (const key of keys) {
      const label = labels[key];
      if (!label) continue;
      // These Go fields use omitempty: a missing optional string on a
      // reported resource means empty, not a missing proposed resource.
      const optional = ['addr', 'xray_profile_id', 'exit_peer', 'purpose', 'certificate_id'].includes(key);
      const reported = typeof source.name === 'string' || typeof source.kind === 'string' || typeof source.id === 'string';
      add(label, source[key] === undefined && optional && reported ? '' : source[key]);
    }
  };
  const requested = (source: RecordValue) => Object.keys(source).filter((key) => source[key] !== undefined);
  const revokedGrant = () => {
    if (result.node_egress_grant_revoked === true) add('chg.egressGrant', t('chg.revoked'));
  };

  switch (`${operation.method} ${operation.path}`) {
    case 'PATCH /v1/domain/settings':
      fields(record(result.settings), settingLabels, requested(record(operation.body.settings)));
      break;
    case 'POST /v1/domain/peers':
      fields(record(result.peer), peerLabels, ['name', 'node_id', 'addr', 'direction', 'xray_profile_id', 'nested_enabled', 'enabled']);
      break;
    case 'PATCH /v1/domain/peers':
      fields(record(result.peer), peerLabels, ['name', ...requested(record(operation.body.patch))]);
      revokedGrant();
      break;
    case 'PATCH /v1/domain/peers/state':
      fields(record(result.peer), peerLabels, ['name', 'enabled', ...(record(result.peer).disabled_cause ? ['disabled_cause'] : [])]);
      break;
    case 'DELETE /v1/domain/peers':
      add('chg.removePeer', result.removed);
      revokedGrant();
      break;
    case 'PUT /v1/domain/inbounds':
      fields(record(result.inbound), inboundLabels, ['kind', 'listen', 'purpose', 'xray_profile_id', 'exit_peer', 'certificate_id', 'enabled']);
      break;
    case 'POST /v1/domain/inbounds':
    case 'PATCH /v1/domain/inbounds': {
      fields(record(result.inbound), inboundLabels, ['id', 'name', 'protocol', 'listen', 'purpose', 'exit_peer', 'certificate_id', 'enabled']);
      const native = record(operation.body.native);
      const flags = record(record(result.inbound).native);
      for (const [key, label] of [['settings', 'chg.native.settings'], ['stream_settings', 'chg.native.stream'], ['sniffing', 'chg.native.sniffing']] as const) {
        if (native[key] !== undefined) add(label, flags[`${key}_configured`] === true ? t('chg.replaced') : undefined);
      }
      return { rows, ...(operation.body.native ? { note: t('chg.note.native') } : {}) };
    }
    case 'PATCH /v1/domain/inbounds/state':
      fields(record(result.inbound), inboundLabels, [record(result.inbound).id ? 'id' : 'kind', 'enabled', ...(record(result.inbound).disabled_cause ? ['disabled_cause'] : [])]);
      break;
    case 'DELETE /v1/domain/inbounds':
      add('chg.removeInbound', result.removed);
      return { rows, note: t('chg.note.removeInbound') };
    case 'PATCH /v1/domain/users/state':
    case 'DELETE /v1/domain/users':
    case 'POST /v1/domain/users/reset-traffic': {
      const effect: MessageKey = operation.method === 'DELETE' ? 'chg.user.removed'
        : operation.method === 'POST' ? 'chg.user.trafficReset'
          : record(result.user).enabled === true ? 'chg.user.enabled' : 'chg.user.disabled';
      if (typeof result.id === 'string') rows.push({ label: result.id, proposed: t(effect) });
      break;
    }
    case 'POST /v1/domain/batch': {
      // Each operation reads as it would alone, in order.
      const operations = Array.isArray(operation.body.operations) ? operation.body.operations : [];
      const results = Array.isArray(result.results) ? result.results : [];
      results.forEach((item, index) => {
        const sub = record(operations[index]);
        if (typeof sub.path !== 'string' || typeof sub.method !== 'string') return;
        const nested = mutationChangePreview(
          { cliEquivalent: [], path: sub.path, method: sub.method as DomainMutation['method'], body: record(sub.body), secretValues: operation.secretValues },
          { result: item },
          t,
        );
        rows.push(...nested.rows);
      });
      break;
    }
    case 'PATCH /v1/domain/identity':
      add('chg.displayName', record(result.node).display_name);
      break;
    case 'POST /v1/domain/identity/init': {
      const node = record(result.node);
      add('chg.identity', result.would_create_backing === true ? t('chg.identity.create')
        : result.recovered === true ? t('chg.identity.recover') : undefined);
      if (node.display_name) add('chg.displayName', node.display_name);
      if (node.node_id) add('chg.nodeId', node.node_id);
      return { rows, ...(result.would_create_backing === true
        ? { note: t('chg.note.nodeIdGenerated') } : {}) };
    }
    case 'PUT /v1/domain/xray-profiles':
      add('chg.profile', record(result.xray_profile).id);
      add('chg.protocol', record(result.xray_profile).kind);
      break;
    case 'DELETE /v1/domain/xray-profiles':
      add('chg.removeProfile', result.removed);
      break;
    case 'PUT /v1/domain/node-egress-grants': {
      const grant = record(result.node_egress_grant);
      add('chg.egress.source', grant.source_node_id);
      add('chg.egress.network', grant.network);
      add('chg.egress.allow', grant.allow_cidrs);
      add('chg.egress.allowPrivate', grant.allow_private_cidrs);
      add('chg.egress.deny', grant.deny_cidrs);
      const ports = grant.allow_ports;
      add('chg.egress.ports', Array.isArray(ports) && ports.every((entry) => {
        const range = record(entry);
        return typeof range.from === 'number' && typeof range.to === 'number';
      }) ? ports.map((entry) => {
        const range = record(entry);
        return range.from === range.to ? String(range.from) : `${range.from}–${range.to}`;
      }) : undefined);
      return { rows, note: t('chg.note.egress') };
    }
    case 'DELETE /v1/domain/node-egress-grants':
      add('chg.egress.revokeFor', result.source_node_id);
      break;
    case 'POST /v1/domain/config/restore-last-good':
      add('chg.restoreFrom', result.source);
      return { rows, note: t('chg.note.restore') };
    case 'POST /v1/domain/runtime/reload':
      add('chg.reload', response.before_revision === undefined ? undefined : t('chg.revisionN', { revision: String(response.before_revision) }));
      return { rows, note: t('chg.note.reload') };
  }
  return rows.length ? { rows } : { rows: [], note: t('chg.note.unreadable') };
}
