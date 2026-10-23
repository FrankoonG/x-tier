/* ===========================================================================
 * BACKEND SHAPES
 *
 * Transcribed from the Go source, field for field, including the JSON tags.
 * Where a field is optional in Go it is optional here; where the backend can
 * only ever produce one value, the type says so rather than leaving room for
 * values that will never arrive.
 * ======================================================================== */

import type { LocalRealmSummary } from './realms.ts';

/* -- internal/controlserver/domain.go ------------------------------------- */
export type IdentityState =
  | 'uninitialized'
  | 'backed'
  | 'recoverable'
  /* The three below are dead ends: no domain operation remediates them. The UI must say
   * so rather than offering a fix that does not exist. */
  | 'legacy_unbacked'
  | 'backing_missing'
  | 'mismatch';

export interface IdentityView {
  state: IdentityState;
  version?: number;
  algorithm?: string;
  node_id?: string;
  public_key?: string;
  /** Present only in `mismatch`: what the seed file actually backs. */
  backing_node_id?: string;
  backing_public_key?: string;
  os_acl_release_qualified: boolean;
}

/* -- internal/configstore/config.go:32-42 --------------------------------- */
export interface NodeConfig {
  node_id?: string;
  display_name?: string;
  /** Read-only legacy metadata. It is absent from domain mutations. */
  role?: string;
  public_key?: string;
  rendr_capable: boolean;
  disabled?: boolean;
  disabled_cause?: string;
}

/** Public inbound identity. Native Xray blocks are write-only. */
export interface InboundConfig {
  id?: string;
  name?: string;
  protocol?: string;
  kind?: string;
  purpose?: string;
  listen: string;
  enabled: boolean;
  route_intent_id?: string;
  /** Accounts come from the Users page; the native settings carry none. */
  managed_users?: boolean;
  disabled_cause?: string;
  certificate_id?: string;
  runtime_tag?: string;
  native?: {
    settings_configured: boolean;
    stream_settings_configured: boolean;
    sniffing_configured: boolean;
  };
}

export interface NativeInboundInput {
  settings?: Record<string, unknown>;
  stream_settings?: Record<string, unknown>;
  sniffing?: Record<string, unknown>;
}

export interface InboundProtocol {
  name: string;
  label: string;
  aliases?: string[];
  listen_required: boolean;
  default_settings: Record<string, unknown>;
  default_stream_settings?: Record<string, unknown>;
  note?: string;
}

export interface InboundProtocolsResponse {
  api_version: 1;
  ok: true;
  protocols: InboundProtocol[];
}

/* -- internal/settings/settings.go:20-28 -----------------------------------
 * The complete set. There is no `control_addr` here — that is the daemon's
 * bind address — and no strict-outbound flag: those are RUNTIME readings on
 * `DaemonStatus.xray`, not settings anyone can write. */
export interface SystemSettings {
  data_dir?: string;
  log_level?: string;
  max_nested_depth?: number;
  max_response_nodes?: number;
  max_response_bytes?: number;
  max_cache_entries?: number;
  max_fetch_fan_out?: number;
}

/* Every configuration mutation returns the revision transition and its typed
 * resource result. A dry run reports `before === after` because nothing moved. */
export interface MutationResponse<T = unknown> {
  api_version: 1;
  ok: true;
  changed: boolean;
  dry_run: boolean;
  /** Present only for a non-dry-run mutation. */
  applied?: true;
  /** Present only for a non-dry-run mutation. */
  outcome?: 'applied';
  before_revision: number;
  after_revision: number;
  result: T;
}

export interface LocalStatus {
  api_version: 1;
  ok: boolean;
  revision: number;
  /** Hardcoded `"config_only"`; runtime observations come from `/v1/status`. */
  status_source: 'config_only';
  identity: IdentityView;
  node: NodeConfig;
  display_name?: string;
  settings: SystemSettings;
  /** `available` is hardcoded false — "cannot observe", not "is down". */
  runtime: { available: boolean; source: string };
  /**
   * `null` when no listener is configured.
   *
   * Go marshals a nil slice as `null`, and `normalize()` initialises the config
   * maps but not the slices. So an empty listener set arrives as `null`, not
   * `[]` — and code that assumes an array crashes the page on a perfectly
   * healthy node that simply has no inbounds.
   */
  inbounds: InboundConfig[] | null;
  /** The realms this node holds a key for (configops.LocalRealms); absent from an older daemon. */
  realms?: LocalRealmSummary;
}

export interface InboundsResponse {
  api_version: 1;
  ok: true;
  revision: number;
  target_local_node_id: string;
  /** `null` when none are configured. */
  inbounds: InboundConfig[] | null;
}

export interface SettingsResponse {
  api_version: 1;
  ok: true;
  revision: number;
  settings: SystemSettings;
}

/* -- internal/controlapi/control.go:35-96 --------------------------------- */
export type DaemonState = 'starting' | 'running' | 'degraded' | 'stopping' | 'stopped';
export type RuntimeState =
  | 'unavailable'
  | 'starting'
  | 'running'
  | 'stopping'
  | 'stopped'
  | 'failed';

export interface XrayGenerationStatus {
  generation: number;
  ref_count: number;
  draining: boolean;
  cleanup_error?: string;
}

export type XrayInboundState = 'bound' | 'missing' | 'unexpected' | 'unavailable' | 'waiting_for_realm';

export interface XrayInboundStatus {
  tag: string;
  listen?: string;
  state: XrayInboundState;
}

export interface RuntimeStatus {
  state: RuntimeState;
  instance_id?: string;
  instance_id_source?: string;
  active_client_sessions?: number;
  active_accepted_sessions?: number;
  accepted_flow_ids?: number;
  total_client_sessions?: number;
  total_accepted_sessions?: number;
  rejected_client_sessions: number;
  rejected_accepted_sessions: number;
  last_error?: string;
  observed_at?: string;
  stream_factory?: string;
  stream_carrier?: string;
  mobility_mode?: string;
  endpoint_owned: boolean;
  packet_supported: boolean;
}

export type ReconcileState = 'pending' | 'applied' | 'failed';

export interface ReconcileStatus {
  state: ReconcileState;
  applied_revision: number;
  attempted_revision: number;
  configuration_published: boolean;
  last_error?: string;
  last_error_code?: string;
  observed_at: string;
  observation_fresh: boolean;
  consecutive_failures?: number;
  first_failure_at?: string;
  next_retry_at?: string;
}

export interface ConfigurationStatus {
  schema_version: number;
  migrated_at_startup: boolean;
  last_known_good_revision: number;
  last_known_good_error?:
    | 'lastgood.persist_failed'
    | 'lastgood.revision_ahead_of_applied';
  startup_rollback?: {
    configured_revision: number;
    applied_revision: number;
    error_code: string;
  };
}

export interface XrayStatus {
  state: RuntimeState;
  fail_stopped: boolean;
  current?: XrayGenerationStatus;
  draining: XrayGenerationStatus[];
  strict_stream_outbound: boolean;
  strict_packet_outbound: boolean;
  inbounds: XrayInboundStatus[];
}

export interface DaemonStatus {
  api_version: number;
  boot_id: string;
  state: DaemonState;
  revision: number;
  reconcile: ReconcileStatus;
  config_path: string;
  control_addr: string;
  web_addr?: string;
  started_at: string;
  idempotency: {
    scope: string;
    restart_persistent: boolean;
    provisional: boolean;
  };
  control: {
    command_ingress: number;
    command_executions: number;
    domain_ingress: number;
    domain_executions: number;
  };
  configuration: ConfigurationStatus;
  rendr: RuntimeStatus;
  xray: XrayStatus;
}
