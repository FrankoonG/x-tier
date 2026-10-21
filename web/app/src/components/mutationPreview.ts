import type { DomainMutation } from '../api/control';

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

function valueText(value: unknown): string {
  if (value === undefined || value === null) return 'Not reported';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'string') return value || 'None';
  if (Array.isArray(value) && value.every((item) => typeof item === 'string')) {
    return value.length ? value.join(', ') : 'None';
  }
  return 'Not reported';
}

const settingLabels: Record<string, string> = {
  log_level: 'Log level',
  max_nested_depth: 'Nesting depth',
  max_response_nodes: 'Response nodes',
  max_response_bytes: 'Response size (bytes)',
  max_cache_entries: 'Cache entries',
  max_fetch_fan_out: 'Fetch fan-out',
};

const peerLabels: Record<string, string> = {
  name: 'Peer', node_id: 'Node ID', addr: 'Address', direction: 'May dial',
  xray_profile_id: 'Profile', nested_enabled: 'Intermediate hop', enabled: 'Enabled',
  disabled_cause: 'Reason',
};

const inboundLabels: Record<string, string> = {
  id: 'Inbound ID', name: 'Name', protocol: 'Protocol',
  kind: 'Listener', listen: 'Listen address', purpose: 'Purpose',
  xray_profile_id: 'Profile', exit_peer: 'Exit peer', enabled: 'Enabled',
  certificate_id: 'TLS certificate',
  disabled_cause: 'Reason',
};

/**
 * The response reports the proposed resource, never a before snapshot. Only
 * read known public result fields; the request selects which fields matter,
 * but is never substituted for a missing daemon value.
 */
export function mutationChangePreview(operation: DomainMutation, payload: unknown): ChangePreview {
  const response = record(safeMutationPayload(operation, payload));
  const result = record(response.result);
  const rows: ChangeRow[] = [];
  const add = (label: string, value: unknown) => rows.push({ label, proposed: valueText(value) });
  const fields = (source: RecordValue, labels: Record<string, string>, keys: string[]) => {
    for (const key of keys) {
      if (!labels[key]) continue;
      // These Go fields use omitempty: a missing optional string on a
      // reported resource means empty, not a missing proposed resource.
      const optional = ['addr', 'xray_profile_id', 'exit_peer', 'purpose', 'certificate_id'].includes(key);
      const reported = typeof source.name === 'string' || typeof source.kind === 'string' || typeof source.id === 'string';
      add(labels[key], source[key] === undefined && optional && reported ? '' : source[key]);
    }
  };
  const requested = (source: RecordValue) => Object.keys(source).filter((key) => source[key] !== undefined);
  const revokedGrant = () => {
    if (result.node_egress_grant_revoked === true) add('Node egress grant', 'Revoked');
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
      add('Remove peer', result.removed);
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
      for (const [key, label] of [['settings', 'Protocol settings'], ['stream_settings', 'Transport settings'], ['sniffing', 'Sniffing']] as const) {
        if (native[key] !== undefined) add(label, flags[`${key}_configured`] === true ? 'Replaced' : undefined);
      }
      return { rows, ...(operation.body.native ? { note: 'Credentials and native configuration values are hidden. The reviewed blocks replace their saved contents.' } : {}) };
    }
    case 'PATCH /v1/domain/inbounds/state':
      fields(record(result.inbound), inboundLabels, [record(result.inbound).id ? 'id' : 'kind', 'enabled', ...(record(result.inbound).disabled_cause ? ['disabled_cause'] : [])]);
      break;
    case 'DELETE /v1/domain/inbounds':
      add('Remove inbound', result.removed);
      return { rows, note: 'This listener stops accepting connections.' };
    case 'PATCH /v1/domain/identity':
      add('Display name', record(result.node).display_name);
      break;
    case 'POST /v1/domain/identity/init': {
      const node = record(result.node);
      add('Identity', result.would_create_backing === true ? 'Create new identity'
        : result.recovered === true ? 'Recover existing identity' : undefined);
      if (node.display_name) add('Display name', node.display_name);
      if (node.node_id) add('Node ID', node.node_id);
      return { rows, ...(result.would_create_backing === true
        ? { note: 'The node ID is generated when applied.' } : {}) };
    }
    case 'PUT /v1/domain/xray-profiles':
      add('Profile', record(result.xray_profile).id);
      add('Protocol', record(result.xray_profile).kind);
      break;
    case 'DELETE /v1/domain/xray-profiles':
      add('Remove profile', result.removed);
      break;
    case 'PUT /v1/domain/node-egress-grants': {
      const grant = record(result.node_egress_grant);
      add('Source node', grant.source_node_id);
      add('Network', grant.network);
      add('Allowed CIDRs', grant.allow_cidrs);
      add('Allowed private CIDRs', grant.allow_private_cidrs);
      add('Denied CIDRs', grant.deny_cidrs);
      const ports = grant.allow_ports;
      add('Allowed ports', Array.isArray(ports) && ports.every((entry) => {
        const range = record(entry);
        return typeof range.from === 'number' && typeof range.to === 'number';
      }) ? ports.map((entry) => {
        const range = record(entry);
        return range.from === range.to ? String(range.from) : `${range.from}–${range.to}`;
      }) : undefined);
      return { rows, note: 'This replaces the complete egress grant.' };
    }
    case 'DELETE /v1/domain/node-egress-grants':
      add('Revoke egress for', result.source_node_id);
      break;
    case 'POST /v1/domain/config/restore-last-good':
      add('Restore from', result.source);
      return { rows, note: 'Replaces the current configuration. The daemon does not provide a field-by-field preview.' };
    case 'POST /v1/domain/runtime/reload':
      add('Reload configuration', response.before_revision === undefined ? undefined : `Revision ${response.before_revision}`);
      return { rows, note: 'Reconciles the runtime with this configuration.' };
  }
  return rows.length ? { rows } : { rows: [], note: 'The daemon did not provide a readable change summary. Review the response details.' };
}
