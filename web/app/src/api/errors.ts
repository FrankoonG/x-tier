/* ===========================================================================
 * THE ERROR VOCABULARY
 *
 * The daemon reports failures as `error_code: prose`. The code is the stable
 * half and the prose is not: it is written for a terminal, it is not
 * translated, and it is free to change. So the panel keys everything off the
 * code and treats the prose strictly as detail.
 *
 * EVERY CODE HERE WAS TAKEN FROM THE GO SOURCE
 * --------------------------------------------
 * An earlier version of this file was written against the codes the mock
 * daemon happened to emit — `peer.unknown`, `inbound.address_in_use`,
 * `path.nesting_forbidden`. None of them exists. The backend says
 * `config.peer_unknown`, `config.inbound_unknown`, `path.nested_disabled`.
 *
 * That is not a cosmetic mismatch. `blocked` below decides whether the Apply
 * button comes back after a refusal, so a catalogue keyed to codes that never
 * arrive means every real refusal falls through to the default — and the
 * default was re-enabling Apply on commands that could not possibly succeed.
 * The mechanism was aimed at nothing.
 *
 * Each entry answers three questions the operator actually has:
 *
 *   what happened      one sentence, in their vocabulary rather than the
 *                      daemon's                 -> `err.<code>.title`
 *   what to do         a concrete next action, or an honest admission that
 *                      there isn't one          -> `err.<code>.guidance`
 *   how bad            `severity`, which drives the colour — and `blocked`,
 *                      which says whether retrying can possibly help
 *
 * The words live in the i18n dictionaries and are resolved when the advice is
 * built, in the locale the provider last chose. These functions run outside
 * React, so they read that module-level locale rather than a hook.
 * ======================================================================== */
import { CommandFailure, TransportFailure, type MutationPreparation } from './control.ts';
import { currentLocale, translate } from '../i18n/core.ts';
import type { MessageKey } from '../i18n/en.ts';

export type ErrorSeverity = 'danger' | 'warning' | 'info';

export interface ErrorAdvice {
  /** Short title. Operator vocabulary, not the daemon's. */
  title: string;
  /** What to do next, or why there is nothing to do. */
  guidance: string;
  severity: ErrorSeverity;
  /** True when retrying the same command cannot succeed. Suppresses Apply. */
  blocked: boolean;
  /** The panel should re-read before the operator tries again. */
  needsRefresh?: boolean;
}

type Rule = Pick<ErrorAdvice, 'severity' | 'blocked' | 'needsRefresh'>;

function say(key: MessageKey, vars?: Record<string, string | number>): string {
  return translate(currentLocale(), key, vars);
}

/** The dictionary keys for a catalogued code. Codes are already `[a-z0-9_.]`. */
export function errorKeys(code: string): { title: MessageKey; guidance: MessageKey } {
  return { title: `err.${code}.title` as MessageKey, guidance: `err.${code}.guidance` as MessageKey };
}

const CATALOGUE: Record<string, Rule> = {
  /* -- concurrency, from internal/configstore ----------------------------- */
  'config.revision_conflict': { severity: 'warning', blocked: false, needsRefresh: true },
  'config.commit_visible_and_resynced': { severity: 'info', blocked: true, needsRefresh: true },
  'config.revision_required': { severity: 'danger', blocked: true },
  'config.revision_exhausted': { severity: 'danger', blocked: true },
  'cli.offline_read_only': { severity: 'danger', blocked: true },

  /* -- config store I/O --------------------------------------------------- */
  'config.file_too_large': { severity: 'danger', blocked: true },
  'config.locked': { severity: 'warning', blocked: false },
  'config.write': { severity: 'danger', blocked: false },
  'config.in_use': { severity: 'warning', blocked: true },

  /* -- peers -------------------------------------------------------------- */
  'config.peer_unknown': { severity: 'warning', blocked: true, needsRefresh: true },
  'config.peer_exists': { severity: 'warning', blocked: true },
  'config.peer_duplicate': { severity: 'warning', blocked: true },
  'config.peer_node_id_required': { severity: 'warning', blocked: true },
  'config.peer_gateway_required': { severity: 'warning', blocked: true },
  'config.peer_direction_invalid': { severity: 'warning', blocked: true },
  'config.peer_profile_required': { severity: 'warning', blocked: true },
  'config.peer_profile_incompatible': { severity: 'warning', blocked: true },
  'config.peer_inbound_profile_incompatible': { severity: 'warning', blocked: true },
  'config.peer_credential_duplicate': { severity: 'warning', blocked: true },
  'config.peer_credential_quarantined': { severity: 'warning', blocked: true },
  'config.peer_credential_invalid': { severity: 'warning', blocked: true },
  'config.peer_credential_quarantine_fingerprint_invalid': { severity: 'danger', blocked: true },
  'config.peer_credential_quarantine_duplicate': { severity: 'danger', blocked: true },
  'config.peer_credential_quarantine_reason_invalid': { severity: 'danger', blocked: true },
  'config.peer_credential_quarantine_peers_required': { severity: 'danger', blocked: true },
  'config.peer_credential_quarantine_peer_invalid': { severity: 'danger', blocked: true },
  'config.peer_credential_quarantine_peer_duplicate': { severity: 'danger', blocked: true },
  'config.peer_credential_quarantine_record_missing': { severity: 'danger', blocked: true },
  'config.peer_credential_quarantine_reason_conflict': { severity: 'danger', blocked: true },
  'config.peer_credential_quarantine_write': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.peer_credential_quarantine_invalid': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.peer_credential_ledger_read': { severity: 'danger', blocked: true },
  'config.peer_credential_ledger_decode': { severity: 'danger', blocked: true },
  'config.peer_credential_ledger_version': { severity: 'danger', blocked: true },
  'config.peer_credential_ledger_invalid': { severity: 'danger', blocked: true },
  'config.peer_credential_ledger_missing': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.peer_credential_ledger_mismatch': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.peer_credential_ledger_stale': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.peer_credential_ledger_merge': { severity: 'danger', blocked: true },
  'config.peer_credential_ledger_write': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.peer_credential_ledger_directory': { severity: 'danger', blocked: true },
  'config.peer_credential_ledger_encode': { severity: 'danger', blocked: true },
  'config.last_good_credential_ledger': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.profile_unknown': { severity: 'warning', blocked: true, needsRefresh: true },
  'config.node_egress_grant_revoke_required': { severity: 'warning', blocked: true, needsRefresh: true },
  'config.node_egress_grant_source_required': { severity: 'danger', blocked: true },
  'config.node_egress_grant_source_mismatch': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.node_egress_grant_peer_unknown': { severity: 'warning', blocked: true, needsRefresh: true },
  'config.node_egress_grant_peer_inbound_required': { severity: 'warning', blocked: true },
  'config.node_egress_grant_network_invalid': { severity: 'warning', blocked: true },
  'config.node_egress_grant_cidr_invalid': { severity: 'warning', blocked: true },
  'config.node_egress_grant_cidr_duplicate': { severity: 'warning', blocked: true },
  'config.node_egress_grant_ports_required': { severity: 'warning', blocked: true },
  'config.node_egress_grant_port_invalid': { severity: 'warning', blocked: true },
  'config.node_egress_grant_invalid': { severity: 'warning', blocked: true },
  'config.node_egress_grant_unknown': { severity: 'info', blocked: true, needsRefresh: true },
  'peer_trust.scope_forbidden': { severity: 'warning', blocked: true },

  /* -- inbound ------------------------------------------------------------ */
  'config.inbound_unknown': { severity: 'warning', blocked: true, needsRefresh: true },
  'config.inbound_listen_required': { severity: 'warning', blocked: true },

  /* -- settings validation, from internal/settings/settings.go:67-88 -------
   * Every one of these is reachable directly from the Settings screen, and the
   * hard ceilings are compile-time constants rather than anything the daemon
   * reports — so the panel bounds its own inputs to match and treats an
   * arrival here as a bug in those bounds. */
  'settings.invalid_log_level': { severity: 'warning', blocked: true },
  'settings.max_nested_depth_out_of_range': { severity: 'warning', blocked: true },
  'settings.max_response_nodes_out_of_range': { severity: 'warning', blocked: true },
  'settings.max_response_bytes_out_of_range': { severity: 'warning', blocked: true },
  'settings.max_cache_entries_out_of_range': { severity: 'warning', blocked: true },
  'settings.max_fetch_fan_out_out_of_range': { severity: 'warning', blocked: true },

  /* -- identity ----------------------------------------------------------- */
  'identity.exists': { severity: 'info', blocked: true },
  'identity.legacy_unbacked': { severity: 'danger', blocked: true },
  'identity.backing_missing': { severity: 'danger', blocked: true },
  'identity.config_mismatch': { severity: 'danger', blocked: true },
  'identity.role_removed': { severity: 'info', blocked: true },

  /* -- path resolution, from internal/route -------------------------------- */
  'path.unknown_node': { severity: 'warning', blocked: true },
  'path.node_disabled': { severity: 'warning', blocked: true },
  'path.edge_disabled': { severity: 'warning', blocked: true },
  'path.edge_missing': { severity: 'warning', blocked: true },
  'path.edge_not_outbound': { severity: 'warning', blocked: true },
  'path.nested_disabled': { severity: 'warning', blocked: true },
  'path.terminal_not_rendr': { severity: 'warning', blocked: true },
  'path.cycle': { severity: 'warning', blocked: true },
  'path.empty': { severity: 'info', blocked: true },

  /* -- route intent -------------------------------------------------------- */
  'route.paths_empty': { severity: 'info', blocked: true },
  'route.strategy_unknown': { severity: 'warning', blocked: true },
  'route.endpoint_unknown': { severity: 'warning', blocked: true },
  'route.terminal_mismatch': { severity: 'warning', blocked: true },
  'route.session_kind_mismatch': { severity: 'warning', blocked: true },
  'route.instance_mismatch': { severity: 'warning', blocked: true },
  'topology.local_missing': { severity: 'danger', blocked: true },

  /* -- realms, from internal/configops/realm.go -----------------------------
   * `blocked: false` only where waiting can clear the refusal: catching up,
   * a member coming online, concurrent rotations settling. */
  'realm.unavailable': { severity: 'warning', blocked: true, needsRefresh: true },
  'realm.request_invalid': { severity: 'danger', blocked: true },
  'realm.name_invalid': { severity: 'warning', blocked: true },
  'realm.unknown': { severity: 'warning', blocked: true, needsRefresh: true },
  'realm.not_member': { severity: 'warning', blocked: true, needsRefresh: true },
  'realm.kicked': { severity: 'danger', blocked: true, needsRefresh: true },
  'realm.epoch_behind': { severity: 'warning', blocked: false, needsRefresh: true },
  'realm.already_member': { severity: 'info', blocked: true },
  'realm.tree_conflict': { severity: 'warning', blocked: true },
  'realm.full': { severity: 'warning', blocked: true },
  'realm.token_invalid': { severity: 'warning', blocked: true },
  'realm.token_superseded': { severity: 'warning', blocked: true },
  'realm.member_unknown': { severity: 'warning', blocked: true, needsRefresh: true },
  'realm.recipient_unknown': { severity: 'warning', blocked: false },
  'realm.rotation_pending': { severity: 'warning', blocked: false },
  'realm.credential_collision': { severity: 'danger', blocked: true },
  'realm.seed_unreachable': { severity: 'warning', blocked: false },
  'realm.no_member_reachable': { severity: 'warning', blocked: false },
  'realm.leave_pending': { severity: 'info', blocked: true, needsRefresh: true },
  'realm.state_corrupt': { severity: 'danger', blocked: true },
  'realm.outcome_unknown': { severity: 'warning', blocked: true, needsRefresh: true },
  'realm.no_seed_inbound': { severity: 'warning', blocked: true },
  // A member rate-limits sync requests per node (realmsync.SummaryInterval):
  // the same request succeeds once the interval has passed.
  'realm.sync_busy': { severity: 'warning', blocked: false },
  'realm.failed': { severity: 'danger', blocked: true },
  // Tree operations (configops/realm_tree.go).
  'realm.not_top_level': { severity: 'warning', blocked: true },
  'realm.tree_cycle': { severity: 'warning', blocked: true },
  'realm.not_child': { severity: 'warning', blocked: true, needsRefresh: true },
  'realm.no_parent': { severity: 'info', blocked: true, needsRefresh: true },
  'realm.tree_invalid': { severity: 'danger', blocked: true },

  /* -- route derivation, from internal/route/errors.go ---------------------
   * These arrive in a route's derived status (routes/explain), naming the
   * path and the hop at fault; a change of tier or directory can clear them. */
  'route.path_invalid': { severity: 'warning', blocked: true },
  'route.path_too_long': { severity: 'warning', blocked: true },
  'route.path_cycle': { severity: 'warning', blocked: true },
  'route.hop_unknown': { severity: 'warning', blocked: true },
  'route.path_crosses_trees': { severity: 'warning', blocked: true },
  'route.hop_tier_denied': { severity: 'warning', blocked: true },
  'route.hop_relay_disabled': { severity: 'warning', blocked: true },
  'route.hop_relay_tier_denied': { severity: 'warning', blocked: true },
  'route.terminal_tier_denied': { severity: 'warning', blocked: true },
  'route.handoff_invalid': { severity: 'warning', blocked: true },
  'route.paths_terminal_mismatch': { severity: 'warning', blocked: true },
  'route.strategy_invalid': { severity: 'warning', blocked: true },
  'route.too_many_paths': { severity: 'warning', blocked: true },
  'route.hop_no_usable_inbound': { severity: 'warning', blocked: true },
  'route.no_path': { severity: 'warning', blocked: true },
  'route.terminal_not_rendr': { severity: 'warning', blocked: true },

  /* -- transit view, from internal/controlserver/domain_transit.go -------- */
  'transit.runtime_required': { severity: 'info', blocked: true },
  'transit.runtime_unavailable': { severity: 'warning', blocked: false },

  /* -- remote full control, from internal/controlserver/remote.go and the
   * bridge (internal/webbridge). Reaching the node again can clear only an
   * unreachable or unavailable target; the rest are refusals. */
  'domain.remote_unreachable': { severity: 'warning', blocked: false },
  'domain.remote_unavailable': { severity: 'warning', blocked: false },
  'domain.remote_outcome_unknown': { severity: 'warning', blocked: true, needsRefresh: true },
  'domain.remote_target_forbidden': { severity: 'warning', blocked: true, needsRefresh: true },
  'domain.remote_forbidden': { severity: 'danger', blocked: true },
  'domain.remote_target_self': { severity: 'info', blocked: true },
  'domain.remote_target_invalid': { severity: 'danger', blocked: true },
  'domain.remote_request_invalid': { severity: 'danger', blocked: true },
  'domain.remote_relay_forbidden': { severity: 'danger', blocked: true },
  'webbridge.remote_forbidden': { severity: 'danger', blocked: true },
  'webbridge.remote_target_invalid': { severity: 'danger', blocked: true },
  'control.remote_local_only': { severity: 'info', blocked: true },

  /* -- runtime apply, restore and recovery --------------------------------- */
  'service.reload_requires_control': { severity: 'info', blocked: true },
  'service.reload_apply': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.peer_identity_required': { severity: 'warning', blocked: true },
  'service.reload_applied_unhealthy': { severity: 'danger', blocked: true, needsRefresh: true },
  'service.reload_failed': { severity: 'danger', blocked: true, needsRefresh: true },
  'vpn.platform_unsupported': { severity: 'warning', blocked: true },
  'service.reload_not_applied': { severity: 'danger', blocked: true, needsRefresh: true },
  'service.reload_result_invalid': { severity: 'danger', blocked: true, needsRefresh: true },
  'service.reload_canceled': { severity: 'warning', blocked: true, needsRefresh: true },
  'service.committed_revision_invalid': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.restore_not_required': { severity: 'info', blocked: true },
  'config.restore_checkpoint_unavailable': { severity: 'danger', blocked: true },
  'config.restore_active_unavailable': { severity: 'danger', blocked: true },
  'config.restore_schema_newer': { severity: 'danger', blocked: true },
  'config.restore_backup_list': { severity: 'danger', blocked: true },
  'config.restore_backup_read': { severity: 'danger', blocked: true },
  'config.restore_backup_revision_unavailable': { severity: 'danger', blocked: true },
  'config.restore_active_quarantine_invalid': { severity: 'danger', blocked: true },
  'config.restore_credential_ledger_unavailable': { severity: 'danger', blocked: true },
  'config.restore_credential_ledger_missing': { severity: 'danger', blocked: true },
  'config.restore_revision_high_water_unavailable': { severity: 'danger', blocked: true },
  'config.restore_revision_reserve': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.restore_write': { severity: 'danger', blocked: true, needsRefresh: true },
  'config.recovery_active_unavailable': { severity: 'danger', blocked: true },
  'config.revision_high_water_read': { severity: 'danger', blocked: true },
  'config.revision_high_water_decode': { severity: 'danger', blocked: true },
  'config.revision_high_water_version': { severity: 'danger', blocked: true },
  'config.revision_high_water_negative': { severity: 'danger', blocked: true },
  'config.revision_high_water_write': { severity: 'danger', blocked: true },
  'config.revision_high_water_encode': { severity: 'danger', blocked: true },
  'config.restore_quarantine_merge': { severity: 'danger', blocked: true },
  'config.restore_quarantine_apply': { severity: 'danger', blocked: true },
  'config.content_invalid': { severity: 'warning', blocked: true },

  /* -- argument handling ---------------------------------------------------- */
  'cli.argument_required': { severity: 'warning', blocked: true },
  'cli.flag_invalid': { severity: 'warning', blocked: true },
  'cli.command_required': { severity: 'danger', blocked: true },
  'cli.unknown_command': { severity: 'danger', blocked: true },
  /*
   * The daemon's own catch-all.
   *
   * `errorCode()` recovers a dotted code from a plain error only when the
   * message contains a COLON (cli.go:1016-1023). Several real failures are
   * formatted without one — `config.peer_name_required`,
   * `config.trailing_json`, the Windows secure-file checks — and every one of
   * them arrives here as the literal string `error`, with the real code
   * visible only in the message. So the message is shown prominently rather
   * than as a footnote.
   */
  error: { severity: 'danger', blocked: true },
  /* Go's `flag` package, which emits bare prose with no dotted code. The panel
   * synthesises this code so an undefined flag is still recognisable. */
  flag: { severity: 'danger', blocked: true },
  'command.output_not_json': { severity: 'warning', blocked: true },

  /* -- transport ----------------------------------------------------------- */
  'control.unreachable': { severity: 'danger', blocked: false },
  'control.response_invalid': { severity: 'warning', blocked: false },
  'control.http_status': { severity: 'danger', blocked: false },
  'control.session_changed': { severity: 'warning', blocked: false },
  'control.session_proof_missing': { severity: 'warning', blocked: false },

  /* -- web bridge, from internal/webbridge -----------------------------------
   * These are the bridge's own refusals: they happen in front of the command
   * layer, so none of them says anything about the state of the node. */
  'webbridge.credential_invalid': { severity: 'warning', blocked: false },
  'webbridge.rate_limited': { severity: 'warning', blocked: false },
  'webbridge.session_invalid': { severity: 'warning', blocked: false },
  'webbridge.session_changed': { severity: 'warning', blocked: false },
  'webbridge.credential_unavailable': { severity: 'danger', blocked: false },
  'webbridge.session_unavailable': { severity: 'danger', blocked: false },
  'webbridge.csrf_invalid': { severity: 'warning', blocked: false },
  'webbridge.origin_forbidden': { severity: 'danger', blocked: false },
  'config.inbound_duplicate': { severity: 'warning', blocked: true },
  'config.inbound_id_invalid': { severity: 'warning', blocked: true },
  'config.inbound_native_invalid': { severity: 'warning', blocked: true },
  'config.inbound_certificate_required': { severity: 'warning', blocked: true },
  'config.inbound_listen_conflict': { severity: 'warning', blocked: true },
  'config.inbound_node_protocol_invalid': { severity: 'warning', blocked: true },
  /* The bridge refuses a route that carries a realm key without a recent
   * password (11 §13.2); confirming it again lets the same action through. */
  'webbridge.reauth_required': { severity: 'warning', blocked: false },
  'webbridge.fetch_metadata_required': { severity: 'danger', blocked: false },
  'webbridge.host_forbidden': { severity: 'danger', blocked: false },
  'webbridge.upstream_unavailable': { severity: 'danger', blocked: false },
  'webbridge.upstream_timeout': { severity: 'danger', blocked: false },
};

function catalogued(code: string, rule: Rule): ErrorAdvice {
  const keys = errorKeys(code);
  return { title: say(keys.title), guidance: say(keys.guidance), ...rule };
}

/** A dotted lowercase token — what a real error code looks like. */
const CODE_SHAPED = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;

/**
 * Nothing matched.
 *
 * `blocked: true` is the deliberate default, and it is the opposite of what
 * this file used to do. An unrecognised code means the panel does not
 * understand why the daemon refused — and offering Apply again on a refusal
 * nobody can explain is how an operator ends up mashing a button that cannot
 * work. Re-reading and looking at the journal is the useful next step, and
 * both remain available.
 */
function unknownAdvice(code: string): ErrorAdvice {
  /*
   * A "code" is not always a code.
   *
   * `errorCode()` takes everything before the FIRST colon and calls it a code
   * if it contains a dot (cli.go:1016-1023). For an ordinary filesystem error
   * — `open /etc/xtier/config.json: permission denied` — that is the PATH, and
   * quoting a path back to the operator as an error code is worse than saying
   * nothing. When the token is not code-shaped the panel says plainly that
   * there was no usable code and lets the message speak for itself.
   */
  if (CODE_SHAPED.test(code)) return codedAdvice(code);
  return {
    title: say('err.raw.title'),
    guidance: say('err.raw.guidance'),
    severity: 'danger',
    blocked: true,
  };
}

/*
 * A typed domain code the catalogue does not list. The domain API only emits
 * well-formed public codes, so the code itself names the problem: say it in
 * words, and add the one hint its suffix makes certain. Still `blocked`: the
 * panel does not know whether retrying could clear it.
 */
function codedAdvice(code: string): ErrorAdvice {
  const words = code.slice(code.indexOf('.') + 1).replaceAll('.', ' ').replaceAll('_', ' ');
  const subject = words.charAt(0).toUpperCase() + words.slice(1);
  const hint: MessageKey = code.endsWith('_unknown') ? 'err.coded.unknown'
    : code.endsWith('_in_use') ? 'err.coded.inUse'
      : code.endsWith('_duplicate') || code.endsWith('_exists') ? 'err.coded.duplicate'
        : code.includes('.runtime_') ? 'err.coded.runtime'
          : code.endsWith('_conflict') ? 'err.coded.conflict'
            : code.endsWith('_limit') || code.endsWith('_limit_exceeded') ? 'err.coded.limit'
              : code.endsWith('_invalid') || code.endsWith('_required') ? 'err.coded.invalid'
                : 'err.coded.refused';
  return { title: say('err.coded.title', { subject }), guidance: say(hint), severity: 'danger', blocked: true };
}

/* An uncatalogued code on an applied outcome: the write happened, so a
 * "refused" reading would invite the operator to repeat it. */
function appliedAdvice(code: string): ErrorAdvice {
  return {
    title: say('err.applied.title'),
    guidance: say('err.applied.guidance', { code }),
    severity: 'warning',
    blocked: true,
    needsRefresh: true,
  };
}

export function adviseCode(code: string): ErrorAdvice {
  const rule = CATALOGUE[code];
  return rule ? catalogued(code, rule) : unknownAdvice(code);
}

/** Everything the UI needs to render a failure, from the thrown value. */
export interface FailureView extends ErrorAdvice {
  code: string;
  /** The daemon's own prose. Shown verbatim, never rewritten. */
  detail: string;
  /** Comes only from the daemon's validated mutation outcome. */
  applied: boolean;
  /** Durable work performed before a definitely uncommitted configuration write. */
  preparations?: readonly MutationPreparation[];
  /** 1-based position of the batch operation that failed. */
  operation?: number;
  /** That batch item's name, when the caller knows it. */
  item?: string;
}

export function describeFailure(err: unknown): FailureView {
  if (err instanceof CommandFailure) {
    const advice = err.code === 'config.commit_visible_and_resynced' && !err.applied
      ? unknownAdvice(err.code)
      : err.applied && !(err.code in CATALOGUE) ? appliedAdvice(err.code) : adviseCode(err.code);
    return {
      ...advice,
      applied: err.isAppliedDespiteError,
      preparations: err.preparations,
      code: err.code,
      detail: err.detail,
      ...(err.operation ? { operation: err.operation } : {}),
    };
  }
  if (err instanceof TransportFailure) {
    return {
      ...adviseCode('control.unreachable'),
      code: 'control.unreachable',
      detail: err.message,
      applied: false,
    };
  }
  return {
    title: say('err.panel.title'),
    guidance: say('err.panel.guidance'),
    severity: 'danger',
    blocked: true,
    code: 'panel.exception',
    detail: err instanceof Error ? err.message : String(err),
    applied: false,
  };
}

/** Known codes, for the diagnostics screen's coverage table. */
export const KNOWN_ERROR_CODES = Object.keys(CATALOGUE);
