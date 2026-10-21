/* ===========================================================================
 * DIAGNOSTICS — THE TROUBLESHOOTING RECORD
 *
 * What this panel has asked the daemon, what came back, and — just as
 * important — the questions the control plane cannot answer at all.
 *
 * WHY THE REQUEST LOG IS NOT OPTIONAL
 * -----------------------------------
 * When a change does not take effect, an operator has exactly three suspects —
 * the panel asked for the wrong thing, the daemon refused it, or the write
 * landed and the read is stale — and no way to tell them apart from a screen
 * that only shows results.
 *
 * The record collapses that. Every request is here with the exact arguments it
 * carried, the revision it was composed against, its exit code and the
 * daemon's own error token. It is the difference between "it didn't work" and
 * "the address change went out against revision 7 and came back
 * `config.revision_conflict`".
 *
 * This is the one place in the panel where the wire form belongs on the
 * surface. It is a diagnostic artefact — the record of a conversation with the
 * daemon — and not how any other screen expects to be operated. Nothing here
 * is an instruction to go and use a terminal instead; it is evidence, kept so
 * that a fault can be described precisely to whoever fixes it.
 *
 * `LogViewer` carries it rather than a table because that is what this is: an
 * append-only stream that wants filtering and tail-following, not sorting and
 * pagination.
 * ======================================================================== */
import { useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Code,
  Columns,
  Disclosure,
  EmptyState,
  IconAlert,
  IconBook,
  IconDaemon,
  IconSettings,
  IconTrash,
  JsonViewer,
  LogViewer,
  PageHeader,
  Row,
  Screen,
  SegmentedControl,
  StateMatrix,
  Tag,
  Timestamp,
} from '@stratum/ui';
import type { LogLevel, LogLine } from '@stratum/ui';
import type { DaemonStatus, LocalStatus } from '../api/types';
import {
  clearJournal,
  subscribeJournal,
  type CommandShell,
  type JournalEntry,
} from '../api/control';
import { adviseCode } from '../api/errors';
import { useControl } from '../state/store';
import { FailureNotice } from '../components/FailureNotice';
import { Absent } from '../components/Absent';
import { toDiagnosticLine } from './diagnosticLog';
import { useT, type MessageKey } from '../i18n';

/* The level filter is the log's own vocabulary, so it uses this screen's words
 * rather than the generic severity names. `trace` is never produced and is left
 * out of the options entirely — an empty filter chip is a dead control.
 *
 * Long for a gutter, and left that way deliberately. `levelLabels` is one
 * vocabulary that `LogViewer` spends three ways: the filter chips, the row
 * gutter, and the row's accessible level name. Cutting these to scan tokens for
 * the gutter's sake would cut the chips with them — and a chip is a control the
 * operator reads before choosing what to look at, not a column they skim — and
 * would hand a screen reader the abbreviation too. Shortening the gutter wants
 * a second prop on the component, not a shorter word here. */
const LEVEL_LABELS: Partial<Record<LogLevel, MessageKey>> = {
  debug: 'diagnostics.level.debug',
  info: 'diagnostics.level.info',
  warn: 'diagnostics.level.warn',
  error: 'diagnostics.level.error',
  fatal: 'diagnostics.level.fatal',
};

const LEVEL_OPTIONS: readonly LogLevel[] = ['debug', 'info', 'warn', 'error', 'fatal'];

const adviseFailure = (code: string) => ({ ...adviseCode(code), code, detail: '', applied: false });

/**
 * One plane's last payload, in the only three states it can be in.
 *
 * `null` data is NOT an empty payload — it means the plane never answered, and
 * rendering `null` into the viewer would present "we did not look" as "the
 * daemon said nothing".
 */
function Payload({ error, data }: { error: string | null; data: LocalStatus | DaemonStatus | null }) {
  const { t } = useT();
  if (error) return <FailureNotice failure={adviseFailure(error)} variant="inline" />;
  if (data === null) {
    return <Absent>{t('diagnostics.noPayload')}</Absent>;
  }
  return <JsonViewer data={data} initialDepth={2} maxHeight="18rem" />;
}

export function Diagnostics() {
  const { local, daemon, daemonError, localError, revision, revisionRead, fetchedAt } =
    useControl();
  const [entries, setEntries] = useState<readonly JournalEntry[]>([]);
  const [shell, setShell] = useState<CommandShell>('powershell');
  const { t, tx } = useT();
  const shellName = shell === 'powershell' ? 'PowerShell' : 'POSIX';
  const levelLabels = Object.fromEntries(
    Object.entries(LEVEL_LABELS).map(([level, key]) => [level, t(key)]),
  ) as Partial<Record<LogLevel, string>>;

  useEffect(() => subscribeJournal(setEntries), []);

  // Oldest first: a log reads forward, and the tail is where the interesting
  // thing just happened. The journal itself is newest-first for cheap capping.
  const target = daemon
    ? { configPath: daemon.config_path, controlAddr: daemon.control_addr }
    : null;
  const lines = [...entries].reverse().map((entry) => toDiagnosticLine(entry, shell, target));

  const failures = entries.filter((e) => e.outcome !== 'ok' && e.outcome !== 'pending');
  // `mutating`, not `revision > 0` — revision zero is a real writable state
  // and counting by the number under-reports the first write on a new node.
  const mutations = entries.filter((e) => e.mutating && !e.dryRun);
  const dryRuns = entries.filter((e) => e.dryRun);

  return (
    <Screen
      header={
        <PageHeader
          title={t('nav.diagnostics')}
          description={t('diagnostics.description')}
          meta={
            <Badge variant="neutral" size="sm">
              {entries.length === 1 ? t('diagnostics.requests.one') : t('diagnostics.requests.other', { count: entries.length })}
            </Badge>
          }
        />
      }
    >
      <Columns min="24rem">
        <Card variant="outlined">
          <CardHeader
            headingLevel={2}
            title={t('diagnostics.session')}
            description={t('diagnostics.sessionHelp')}
          />
          <CardBody>
            <StateMatrix
              label={t('diagnostics.sessionCounts')}
              layout="stack"
              size="sm"
              dimensions={[
                { key: 'total', label: t('diagnostics.sent'), value: String(entries.length) },
                {
                  key: 'dry',
                  label: t('diagnostics.previews'),
                  value: String(dryRuns.length),
                  status: 'info',
                  note: t('diagnostics.previewsNote'),
                },
                {
                  key: 'mutations',
                  label: t('diagnostics.changes'),
                  value: String(mutations.length),
                  note: t('diagnostics.changesNote'),
                },
                {
                  key: 'failures',
                  label: t('diagnostics.failures'),
                  value: String(failures.length),
                  status: failures.length > 0 ? 'degraded' : 'ok',
                },
                {
                  key: 'revision',
                  label: t('diagnostics.revision'),
                  value: revisionRead ? String(revision) : null,
                  note: revisionRead
                    ? t('diagnostics.revisionNote')
                    : t('diagnostics.revisionUnknown'),
                },
              ]}
            />
          </CardBody>
        </Card>

        <Card variant="outlined">
          <CardHeader
            headingLevel={2}
            title={t('diagnostics.absent')}
            description={t('diagnostics.absentHelp')}
          />
          <CardBody>
            <StateMatrix
              label={t('diagnostics.absentLabel')}
              layout="stack"
              size="sm"
              unobservedLabel={t('diagnostics.noSignal')}
              dimensions={[
                {
                  key: 'events',
                  label: t('diagnostics.absent.events'),
                  value: null,
                  note: t('diagnostics.absent.eventsNote'),
                },
                {
                  key: 'metrics',
                  label: t('diagnostics.absent.metrics'),
                  value: null,
                  note: t('diagnostics.absent.metricsNote'),
                },
                {
                  key: 'probes',
                  label: t('diagnostics.absent.probes'),
                  value: null,
                  note: t('diagnostics.absent.probesNote'),
                },
                {
                  key: 'logs',
                  label: t('diagnostics.absent.logs'),
                  value: null,
                  note: t('diagnostics.absent.logsNote'),
                },
                {
                  key: 'history',
                  label: t('diagnostics.absent.history'),
                  value: null,
                  note: t('diagnostics.absent.historyNote'),
                },
              ]}
            />
          </CardBody>
        </Card>
      </Columns>

      <Card variant="outlined" padding="none">
        {/* `padding="sm"` is load-bearing: with the card at `padding="none"` the
          * header inherits none, and its title lands flush against the border. */}
        <CardHeader
          padding="sm"
          headingLevel={2}
          title={t('diagnostics.log')}
          description={t('diagnostics.logHelp')}
          actions={
            <Row>
              <SegmentedControl
                size="sm"
                label={t('diagnostics.shell')}
                value={shell}
                onValueChange={(value) => setShell(value as CommandShell)}
                items={[
                  { value: 'powershell', children: 'PowerShell' },
                  { value: 'posix', children: 'POSIX' },
                ]}
              />
              <Tag
                size="sm"
                variant={failures.length > 0 ? 'warning' : 'neutral'}
                icon={failures.length > 0 ? <IconAlert /> : undefined}
              >
                {t('diagnostics.failed', { count: failures.length })}
              </Tag>
              <Button
                size="xs"
                variant="ghost"
                icon={<IconTrash />}
                onClick={clearJournal}
                disabled={entries.length === 0}
              >
                {t('diagnostics.clear')}
              </Button>
            </Row>
          }
        />
        <CardBody padding="none">
          {lines.length === 0 ? (
            <div style={{ padding: 'var(--stratum-space-12)' }}>
              <EmptyState
                icon={<IconBook />}
                title={t('diagnostics.empty')}
                headingLevel={3}
                description={t('diagnostics.emptyHelp')}
              />
            </div>
          ) : (
            /* `LogViewer` owns its own scrolling viewport and toolbar, so it is
              * not wrapped in a `ScrollArea` — two nested scroll regions would
              * fight over the tail-follow behaviour. */
            <LogViewer
              lines={lines}
              height="26rem"
              defaultFollow
              showTimestamp
              timestampFormat="time"
              ansi={false}
              levelOptions={LEVEL_OPTIONS}
              levelLabels={levelLabels}
              label={t('diagnostics.logLabel')}
              labelCopyLine={t('diagnostics.copyLine', { shell: shellName })}
              labelCopyAll={t('diagnostics.copyAll', { shell: shellName })}
              labelEmpty={t('diagnostics.logEmpty')}
            />
          )}
        </CardBody>
      </Card>

      <Card variant="outlined">
        <CardHeader
          headingLevel={2}
          title={t('diagnostics.responses')}
          description={t('diagnostics.responsesHelp')}
          actions={
            fetchedAt ? (
              <span
                style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}
              >
                {tx('diagnostics.readAt', { time: (
                  <Timestamp
                    value={fetchedAt}
                    display="relative"
                    size="sm"
                    style={{ color: 'var(--stratum-text)' }}
                  />
                ) })}
              </span>
            ) : (
              <Badge variant="unknown" size="sm">
                {t('diagnostics.notRead')}
              </Badge>
            )
          }
        />
        <CardBody>
          {/* Collapsed by default. These are hundreds of lines of JSON each, and
            * an operator opens them when a screen disagrees with what they
            * expect — not on arrival. */}
          <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
            <Disclosure
              variant="contained"
              headingLevel={3}
              icon={<IconSettings />}
              title={t('diagnostics.configPlane')}
              description={t('diagnostics.configPlaneHelp')}
              meta={<Code variant="subtle">local status</Code>}
            >
              <Payload error={localError} data={local} />
            </Disclosure>

            <Disclosure
              variant="contained"
              headingLevel={3}
              icon={<IconDaemon />}
              title={t('diagnostics.runtimePlane')}
              description={t('diagnostics.runtimePlaneHelp')}
              meta={<Code variant="subtle">GET /v1/status</Code>}
            >
              <Payload error={daemonError} data={daemon} />
            </Disclosure>
          </div>
        </CardBody>
      </Card>
    </Screen>
  );
}
