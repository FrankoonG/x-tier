/* ===========================================================================
 * DAEMON — THE OBSERVED PLANE
 *
 * `GET /v1/status` is the live surface for daemon, Rendr, Xray and reconcile
 * state. An explicit `unavailable` remains distinct from a read that never
 * arrived.
 *
 * THE ZERO-VALUE TRAP
 * -------------------
 * `xrayStatus()` returns a bare `XrayStatus{State: unavailable}` when the
 * daemon holds no xray manager. Every other field on that struct is therefore
 * its Go zero value — `Current: nil`, `Draining: []`, and BOTH strictness flags
 * `false` — none of which is a reading about xray. Only when a manager exists
 * are those fields populated from it, and only then does a `false` mean "not
 * enforced" rather than "nobody asked".
 *
 * So the xray card gates every field behind the runtime's own state, and the
 * fields fall back to not-observed rather than to a negative. `current: nil`
 * WITH a manager present is a different fact again: a reported none, which is a
 * reading and is shown as one.
 * ======================================================================== */
import type { ReactNode } from 'react';
import {
  Badge,
  Banner,
  Button,
  CapabilityGrid,
  Card,
  CardBody,
  CardHeader,
  Code,
  Columns,
  Disclosure,
  EmptyState,
  ErrorState,
  IconAlert,
  IconCheck,
  IconClock,
  IconDaemon,
  IconEye,
  IconMinus,
  IconPlay,
  IconRefresh,
  InlineMessage,
  PageHeader,
  Screen,
  Separator,
  StateMatrix,
  Timestamp,
} from '@stratum/ui';
import type { BadgeVariant } from '@stratum/ui';
import type { DaemonState, RuntimeState } from '../api/types';
import { isConfigContentInvalid, runtimeStatus } from '../api/runtimeStatus';
import { mutations } from '../api/control';
import { useControl } from '../state/store';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { useT } from '../i18n';
import { Word } from '../components/Word';

/**
 * Presentation for a runtime state, keeping the three negatives apart.
 *
 * `stopped` and `failed` are things the daemon SAID; `unavailable` is the
 * daemon declining to report. Painting the last one like the first two is how a
 * panel turns missing wiring into a phantom outage, so it gets the `unknown`
 * treatment and no glyph at all — there is nothing affirmative to draw.
 */
const RUNTIME_BADGE: Record<RuntimeState | DaemonState, { variant: BadgeVariant; icon?: ReactNode }> = {
  running: { variant: 'success', icon: <IconCheck /> },
  degraded: { variant: 'warning', icon: <IconAlert /> },
  starting: { variant: 'info', icon: <IconClock /> },
  stopping: { variant: 'warning', icon: <IconClock /> },
  stopped: { variant: 'neutral', icon: <IconMinus /> },
  failed: { variant: 'danger', icon: <IconAlert /> },
  unavailable: { variant: 'unknown' },
};

/** Daemon and component runtime states share one explicit display map. */
function RuntimeBadge({ state }: { state: RuntimeState | DaemonState }) {
  const { variant, icon } = RUNTIME_BADGE[state];
  const { stateWord } = useT();
  return (
    <Badge variant={variant} size="sm" icon={icon}>
      {stateWord(state)}
    </Badge>
  );
}

export function Runtime() {
  const { daemon, daemonError, local, refresh, loading } = useControl();
  const mutation = useMutationDialog();
  const { t, tx, stateWord } = useT();

  const activeConfigInvalid = isConfigContentInvalid(daemon?.reconcile);

  /*
   * Does an xray runtime exist to have readings about?
   *
   * Everything on `daemon.xray` other than `state` is a zero value when it does
   * not — see the note at the top of this file — so this flag is what separates
   * a reported value from an uninitialised struct field.
   */
  const xrayPresent = daemon ? daemon.xray.state !== 'unavailable' : false;
  const authorizationDigest = daemon?.xray.egress_authorization_digest ?? '';
  const shortAuthorizationDigest = authorizationDigest
    ? `${authorizationDigest.slice(0, 12)}...`
    : null;

  return (
    <Screen
      header={
        <PageHeader
          title={t('nav.daemon')}
          description={t('daemon.description')}
          meta={
            daemon ? (
              <RuntimeBadge state={daemon.state} />
            ) : (
              <Badge variant="unknown" size="sm">
                {daemonError ? t('daemon.notObserved') : t('daemon.notRead')}
              </Badge>
            )
          }
        />
      }
    >
      {/* Unreachable is a statement about the panel's view, never about the
        * daemon's health. The two are indistinguishable from here and the
        * screen says so instead of choosing one. */}
      {daemonError && (
        <ErrorState
          headingLevel={2}
          title={daemonError === 'control.response_invalid'
            ? t('daemon.error.invalidTitle')
            : t('daemon.error.unreachableTitle')}
          description={daemonError === 'control.response_invalid'
            ? t('daemon.error.invalidHelp')
            : t('daemon.error.unreachableHelp')}
          onRetry={() => void refresh()}
          retrying={loading}
          labelRetry={t('daemon.tryAgain')}
          labelRetrying={t('daemon.retrying')}
          details={local
            ? t('daemon.error.detailsRevision', { code: daemonError, revision: local.revision })
            : t('daemon.error.details', { code: daemonError })}
          labelDetails={t('daemon.error.stillKnown')}
          defaultDetailsOpen
          copyable={false}
          bordered
        />
      )}

      {/* Before the first read, and after one that never landed. An unread
        * daemon is not a stopped one, and the empty page must not imply it. */}
      {!daemon && !daemonError && (
        <Card variant="outlined">
          <CardBody>
            <EmptyState
              headingLevel={3}
              icon={<IconDaemon />}
              title={loading ? t('daemon.empty.reading') : t('daemon.empty.notRead')}
              description={t('daemon.empty.help')}
            />
          </CardBody>
        </Card>
      )}

      {daemon && !daemon.reconcile.observation_fresh && (
        <InlineMessage variant="warning">
          {tx('daemon.stale', { time: <Timestamp value={daemon.reconcile.observed_at} display="relative" /> })}
        </InlineMessage>
      )}

      {daemon && (
        <>
          <Columns min="24rem">
            <Card variant="outlined">
              <CardHeader headingLevel={2} title={t('daemon.process')} />
              <CardBody>
                <StateMatrix
                  label={t('daemon.processState')}
                  layout="stack"
                  dimensions={[
                    {
                      key: 'state',
                      label: t('daemon.f.state'),
                      value: <Word>{stateWord(daemon.state)}</Word>,
                      status: runtimeStatus(daemon.state),
                    },
                    {
                      key: 'started',
                      label: t('daemon.f.started'),
                      /* Guarded, not handed over whole. This card renders
                       * whenever the daemon ANSWERED, not only when it is
                       * running, and a daemon that is not running has no start
                       * time to report. An element is always truthy, so passing
                       * the `Timestamp` unconditionally would have StateMatrix
                       * mark the row observed while the `Timestamp` inside
                       * printed its own unobserved dash — the row asserting a
                       * reading next to a value denying one. The element is
                       * still right here: a relative stamp re-renders as it
                       * ages, which a formatted string cannot do. */
                      value: daemon.started_at ? (
                        <Timestamp value={daemon.started_at} display="relative" />
                      ) : null,
                    },
                    {
                      key: 'api',
                      label: t('daemon.f.apiVersion'),
                      value: `v${daemon.api_version}`,
                      note: t('daemon.f.apiVersionNote'),
                    },
                    {
                      key: 'config_path',
                      label: t('daemon.f.configPath'),
                      value: <Code variant="plain">{daemon.config_path}</Code>,
                    },
                    {
                      key: 'control_addr',
                      label: t('daemon.f.controlAddr'),
                      value: <Code variant="plain">{daemon.control_addr}</Code>,
                    },
                    {
                      key: 'revision',
                      label: t('daemon.f.revision'),
                      value: String(daemon.revision),
                      status: local && local.revision !== daemon.revision ? 'degraded' : 'ok',
                      note:
                        local && local.revision !== daemon.revision
                          ? t('daemon.f.revisionBehind', { revision: local.revision })
                          : t('daemon.f.revisionMatches'),
                    },
                  ]}
                />
              </CardBody>
            </Card>

            <Card variant="outlined">
              <CardHeader headingLevel={2} title={t('daemon.apply')} description={t('daemon.applyHelp')} />
              <CardBody>
                <StateMatrix
                  label={t('daemon.applyState')}
                  layout="stack"
                  dimensions={[
                    {
                      key: 'state',
                      label: t('daemon.f.state'),
                      value: <Word>{stateWord(daemon.reconcile.state)}</Word>,
                      status: daemon.reconcile.state === 'applied' ? 'ok' : daemon.reconcile.state === 'failed' ? 'failed' : 'degraded',
                    },
                    { key: 'applied', label: t('daemon.f.applied'), value: t('daemon.revisionN', { n: daemon.reconcile.applied_revision }) },
                    {
                      key: 'attempted',
                      label: t('daemon.f.lastAttempt'),
                      value: t('daemon.revisionN', { n: daemon.reconcile.attempted_revision }),
                      status: daemon.reconcile.attempted_revision !== daemon.reconcile.applied_revision ? 'degraded' : undefined,
                    },
                    {
                      key: 'error',
                      label: t('daemon.f.lastError'),
                      value: daemon.reconcile.last_error_code ? <Code variant="plain">{daemon.reconcile.last_error_code}</Code> : t('daemon.none'),
                      status: daemon.reconcile.last_error_code ? 'failed' : undefined,
                      note: daemon.reconcile.consecutive_failures ? t('daemon.f.failedInRow', { count: daemon.reconcile.consecutive_failures }) : undefined,
                    },
                    ...(daemon.reconcile.next_retry_at ? [{
                      key: 'retry', label: t('daemon.f.nextRetry'), value: <Timestamp value={daemon.reconcile.next_retry_at} display="relative" />,
                    }] : []),
                    { key: 'lkg', label: t('daemon.f.lastKnownGood'), value: t('daemon.revisionN', { n: daemon.configuration.last_known_good_revision }) },
                  ]}
                />
              </CardBody>
            </Card>
          </Columns>

          <Card variant="outlined">
            <CardHeader
              headingLevel={2}
              title="xray"
              description={t('daemon.xray.description')}
              actions={<RuntimeBadge state={daemon.xray.state} />}
            />
            <CardBody>
              <StateMatrix
                label={t('daemon.xray.label')}
                layout="grid"
                size="sm"
                dimensions={[
                  {
                    key: 'state',
                    label: t('daemon.f.state'),
                    value: <Word>{stateWord(daemon.xray.state)}</Word>,
                    status: runtimeStatus(daemon.xray.state),
                    note: xrayPresent
                      ? undefined
                      : t('daemon.xray.noObservation'),
                  },
                  {
                    key: 'generation',
                    label: t('daemon.xray.generation'),
                    value: !xrayPresent
                      ? null
                      : daemon.xray.current
                        ? t('daemon.xray.generationValue', { generation: daemon.xray.current.generation, refs: daemon.xray.current.ref_count })
                        : t('daemon.xray.noneInstalled'),
                    status: daemon.xray.current ? 'ok' : 'inactive',
                    note: !xrayPresent
                      ? t('daemon.xray.generationAbsent')
                      : daemon.xray.current
                        ? t('daemon.xray.generationCurrent')
                        : t('daemon.xray.generationNone'),
                  },
                  {
                    key: 'draining',
                    label: t('daemon.xray.draining'),
                    /* A stated zero, not an absence — but only while a runtime
                     * exists to have counted. Without one the empty slice is
                     * the struct's zero value and says nothing. */
                    value: xrayPresent ? String(daemon.xray.draining.length) : null,
                    status: daemon.xray.draining.length > 0 ? 'degraded' : 'ok',
                    note: !xrayPresent
                      ? t('daemon.xray.noObservation')
                      : daemon.xray.draining.length > 0
                        ? t('daemon.xray.drainingSome')
                        : t('daemon.xray.drainingNone'),
                  },
                  {
                    key: 'inbounds',
                    label: t('daemon.xray.inbounds'),
                    value: xrayPresent
                      ? `${daemon.xray.inbounds.filter((item) => item.state === 'bound').length} / ${daemon.xray.inbounds.length}`
                      : null,
                    status: daemon.xray.inbounds.some((item) => item.state !== 'bound')
                      ? 'degraded'
                      : 'ok',
                    note: t('daemon.xray.inboundsNote'),
                  },
                  {
                    key: 'egress_authorization_revision',
                    label: t('daemon.xray.authRevision'),
                    value: !xrayPresent
                      ? null
                      : daemon.xray.egress_authorization_revision === -1
                        ? t('daemon.xray.failStop')
                        : String(daemon.xray.egress_authorization_revision),
                    status: daemon.xray.fail_stopped ? 'failed' : 'ok',
                    note: t('daemon.xray.authRevisionNote'),
                  },
                  {
                    key: 'egress_authorization_sources',
                    label: t('daemon.xray.authSources'),
                    value: xrayPresent ? String(daemon.xray.egress_authorization_sources) : null,
                    status: daemon.xray.fail_stopped ? 'inactive' : 'info',
                    note: t('daemon.xray.authSourcesNote'),
                  },
                  {
                    key: 'egress_authorization_denials',
                    label: t('daemon.xray.authDenials'),
                    value: xrayPresent ? String(daemon.xray.egress_authorization_denials) : null,
                    status: daemon.xray.egress_authorization_denials > 0 ? 'info' : 'ok',
                    note: t('daemon.xray.authDenialsNote'),
                  },
                  {
                    key: 'egress_authorization_digest',
                    label: t('daemon.xray.authDigest'),
                    value: shortAuthorizationDigest ? (
                      <span title={authorizationDigest}>
                        <Code variant="plain">{shortAuthorizationDigest}</Code>
                      </span>
                    ) : null,
                    note: t('daemon.xray.authDigestNote'),
                  },
                  {
                    key: 'strict_stream',
                    label: t('daemon.xray.strictStream'),
                    value: !xrayPresent
                      ? null
                      : daemon.xray.strict_stream_outbound
                        ? t('daemon.enforced')
                        : t('daemon.notEnforced'),
                    status: 'info',
                    explicit: true,
                    note: t('daemon.xray.strictStreamNote'),
                  },
                  {
                    key: 'strict_packet',
                    label: t('daemon.xray.strictPacket'),
                    value: !xrayPresent
                      ? null
                      : daemon.xray.strict_packet_outbound
                        ? t('daemon.enforced')
                        : t('daemon.notEnforced'),
                    status: 'info',
                    explicit: true,
                    note: t('daemon.xray.strictPacketNote'),
                  },
                ]}
              />
            </CardBody>
          </Card>

          <Card variant="outlined">
            <CardHeader
              headingLevel={2}
              title="rendr"
              description={t('daemon.rendr.description')}
              actions={<RuntimeBadge state={daemon.rendr.state} />}
            />
            <CardBody>
              <StateMatrix
                label={t('daemon.rendr.label')}
                layout="grid"
                size="sm"
                dimensions={[
                  {
                    key: 'sessions',
                    label: t('daemon.rendr.sessions'),
                    value:
                      daemon.rendr.state === 'unavailable'
                        ? null
                        : t('daemon.rendr.sessionsValue', { client: daemon.rendr.active_client_sessions ?? 0, accepted: daemon.rendr.active_accepted_sessions ?? 0 }),
                    note: t('daemon.rendr.sessionsNote', { client: daemon.rendr.total_client_sessions ?? 0, accepted: daemon.rendr.total_accepted_sessions ?? 0 }),
                  },
                  {
                    key: 'capacity_rejections',
                    label: t('daemon.rendr.rejections'),
                    value:
                      daemon.rendr.state === 'unavailable'
                        ? null
                        : t('daemon.rendr.sessionsValue', { client: daemon.rendr.rejected_client_sessions, accepted: daemon.rendr.rejected_accepted_sessions }),
                    status:
                      daemon.rendr.rejected_client_sessions > 0
                      || daemon.rendr.rejected_accepted_sessions > 0
                        ? 'info'
                        : 'ok',
                    note: t('daemon.rendr.rejectionsNote'),
                  },
                  {
                    key: 'carrier',
                    label: t('daemon.rendr.carrier'),
                    value: daemon.rendr.stream_carrier ?? null,
                    status: daemon.rendr.stream_carrier === 'unknown' ? 'info' : 'degraded',
                    explicit: true,
                    note: t('daemon.rendr.carrierNote'),
                  },
                  {
                    key: 'mobility',
                    label: t('daemon.rendr.mobility'),
                    value: daemon.rendr.mobility_mode ?? null,
                    status: daemon.rendr.mobility_mode === 'redial_attach' ? 'info' : 'degraded',
                    explicit: true,
                    note: t('daemon.rendr.mobilityNote'),
                  },
                  {
                    key: 'endpoint',
                    label: t('daemon.rendr.endpoint'),
                    value:
                      daemon.rendr.state === 'unavailable'
                        ? null
                        : daemon.rendr.endpoint_owned
                          ? t('daemon.rendr.owned')
                          : t('daemon.rendr.notOwned'),
                    status: 'info',
                    explicit: true,
                  },
                  {
                    key: 'packet',
                    label: t('daemon.rendr.packet'),
                    value:
                      daemon.rendr.state === 'unavailable'
                        ? null
                        : daemon.rendr.packet_supported
                          ? t('daemon.rendr.available')
                          : t('daemon.rendr.unavailable'),
                    status: daemon.rendr.packet_supported ? 'ok' : 'inactive',
                    explicit: true,
                    note: t('daemon.rendr.packetNote'),
                  },
                ]}
              />
            </CardBody>
          </Card>

          <Card variant="outlined">
            <CardBody>
              <Disclosure headingLevel={2} size="sm" title={t('daemon.details')} description={t('daemon.detailsHelp')}>
              <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
                <StateMatrix
                  label={t('daemon.requests')}
                  layout="grid"
                  size="sm"
                  dimensions={[
                    { key: 'scope', label: t('daemon.requests.scope'), value: daemon.idempotency.scope },
                    {
                      key: 'restart',
                      label: t('daemon.requests.restart'),
                      value: daemon.idempotency.restart_persistent ? t('daemon.yes') : t('daemon.no'),
                      note: daemon.idempotency.restart_persistent ? undefined : t('daemon.requests.restartNote'),
                    },
                  ]}
                />
                <Separator decorative />
                <CapabilityGrid
                  label={t('daemon.wiring')}
                  layout="detailed"
                  size="sm"
                  subjectHeader={t('daemon.wiring.runtime')}
                  columns={[{ id: 'wired', label: t('daemon.wiring.wired') }]}
                  subjects={[
                    {
                      id: 'xray',
                      label: 'xray',
                      detail: t('daemon.wiring.reports', { state: stateWord(daemon.xray.state) }),
                      capabilities: {
                        wired: {
                          state: xrayPresent ? 'confirmed' : 'unconfirmed',
                          note: xrayPresent
                            ? t('daemon.wiring.xrayObserved')
                            : t('daemon.wiring.xrayMissing'),
                        },
                      },
                    },
                    {
                      id: 'rendr',
                      label: 'rendr',
                      detail: t('daemon.wiring.reports', { state: stateWord(daemon.rendr.state) }),
                      capabilities: {
                        wired: {
                          state:
                            daemon.rendr.state === 'unavailable' ? 'unconfirmed' : 'confirmed',
                          note:
                            daemon.rendr.state === 'unavailable'
                              ? t('daemon.wiring.rendrMissing')
                              : t('daemon.wiring.rendrObserved'),
                        },
                      },
                    },
                  ]}
                />

                <Separator decorative />

                <Disclosure
                  headingLevel={3}
                  size="sm"
                  icon={<IconEye />}
                  title={t('daemon.unreported')}
                  description={t('daemon.unreportedHelp')}
                >
                  <StateMatrix
                    label={t('daemon.unreportedLabel')}
                    layout="grid"
                    size="sm"
                    dimensions={[
                      {
                        key: 'throughput',
                        label: t('daemon.unreported.throughput'),
                        value: null,
                        note: t('daemon.unreported.throughputNote'),
                      },
                      {
                        key: 'latency',
                        label: t('daemon.unreported.latency'),
                        value: null,
                        note: t('daemon.unreported.latencyNote'),
                      },
                      {
                        key: 'resources',
                        label: t('daemon.unreported.resources'),
                        value: null,
                        note: t('daemon.unreported.resourcesNote'),
                      },
                    ]}
                  />
                </Disclosure>
              </div>
              </Disclosure>
            </CardBody>
          </Card>
        </>
      )}

      {activeConfigInvalid && daemon && (
        <Banner
          variant="warning"
          size="sm"
          icon={<IconAlert />}
          title={t('daemon.invalid.title')}
          action={
            <Button
              size="sm"
              variant="default"
              icon={<IconRefresh />}
              onClick={() =>
                mutation.open({
                  operation: mutations.configRestoreLastGood(),
                  title: t('daemon.restore.title'),
                  description: t('daemon.restore.description'),
                  confirmLabel: t('daemon.restore.confirm'),
                })
              }
            >
              {t('daemon.restore.confirm')}
            </Button>
          }
        >
          {t('daemon.invalid.body', { revision: daemon.configuration.last_known_good_revision })}
        </Banner>
      )}

      <Banner
        variant="info"
        size="sm"
        icon={<IconRefresh />}
        title={t('daemon.reconcile.title')}
        action={
          <Button
            size="sm"
            variant="default"
            icon={<IconPlay />}
            disabled={activeConfigInvalid}
            onClick={() =>
              mutation.open({
                operation: mutations.runtimeReload(),
                title: t('daemon.reload.title'),
                description: t('daemon.reload.description'),
              })
            }
          >
            {t('daemon.reload.button')}
          </Button>
        }
      >
        {t('daemon.reconcile.body')}
      </Banner>

      <MutationDialog spec={mutation.spec} onClose={mutation.close} onApplied={() => void refresh()} />
    </Screen>
  );
}
