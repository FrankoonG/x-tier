/* ===========================================================================
 * IDENTITY
 *
 * Whether a seed file on disk actually backs the node ID this configuration
 * claims. Six states, and the interesting thing about them is that three are
 * DEAD ENDS: nothing this panel can do moves a node out of `legacy_unbacked`,
 * `backing_missing` or `mismatch`. Recovery is filesystem work performed on the
 * host, outside this panel entirely.
 *
 * That shapes the whole screen. The temptation in a panel is to offer a button
 * for every bad state, because a bad state with no button feels unfinished. But
 * a "Repair" control that cannot repair anything is worse than none: the
 * operator presses it, something fails obscurely, and they lose the one piece
 * of information the screen actually had — that the fix is not in here.
 *
 * So each dead end gets an explicit statement of what went wrong, what it means
 * for the node, and where the fix actually lives.
 *
 * WHERE THE DATA COMES FROM
 * -------------------------
 * The shared config-plane snapshot, not a dedicated identity read. That plane
 * is readable from disk with the daemon stopped, which is why a failure here
 * means the configuration file itself is the problem rather than the daemon.
 *
 * WHY `mismatch` SHOWS TWO IDENTITIES
 * -----------------------------------
 * It is the only state where the configuration and the seed file disagree, and
 * the disagreement IS the diagnosis. Showing one of them — or worse, merging
 * them — throws away the entire content of the error. So both are rendered in
 * full, side by side, untruncated, with the point of divergence computed and
 * named: two 40-character identifiers are not comparable by eye without help.
 * ======================================================================== */
import { useRef, useState } from 'react';
import {
  CopyButton,
  Badge,
  Banner,
  Button,
  Card,
  CardBody,
  CardHeader,
  Columns,
  Disclosure,
  Field,
  Hint,
  IconCheck,
  IconEdit,
  IconLock,
  IconPlay,
  IconPlus,
  IconSearch,
  IconSettings,
  IconShield,
  InlineMessage,
  Input,
  PageHeader,
  Row,
  ScrollArea,
  Screen,
  SectionLabel,
  Separator,
  Snippet,
  StateMatrix,
  StatusDot,
  Table,
  Tag,
} from '@stratum/ui';
import type { BadgeVariant, TableColumn } from '@stratum/ui';
import type { IdentityState, IdentityView } from '../api/types';
import { mutations } from '../api/control';
import { useControl } from '../state/store';
import { Absent } from '../components/Absent';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { NodeId } from '../components/NodeId';
import { useT, type MessageKey } from '../i18n';

/* Every text field holds a dictionary key; `t()` runs at render time. */
interface StateInfo {
  label: MessageKey;
  summary: MessageKey;
  /** What it means for the node right now. */
  consequence: MessageKey;
  /** Null where no in-panel action exists. Stated, not hidden. */
  remedy: MessageKey | null;
  /**
   * What resolves the state, named after the WORK rather than after a command.
   * An operator needs to know whether the fix is here or on the host; which
   * argv carries it out is not the question this column answers. Null for the
   * healthy state, which has nothing to resolve.
   */
  resolution: MessageKey | null;
  severity: 'ok' | 'warning' | 'danger';
}

const STATES: Record<IdentityState, StateInfo> = {
  backed: {
    label: 'identity.state.backed',
    summary: 'identity.state.backed.summary',
    consequence: 'identity.state.backed.consequence',
    remedy: null,
    resolution: null,
    severity: 'ok',
  },
  uninitialized: {
    label: 'identity.state.uninitialized',
    summary: 'identity.state.uninitialized.summary',
    consequence: 'identity.state.uninitialized.consequence',
    remedy: 'identity.state.uninitialized.remedy',
    resolution: 'identity.state.uninitialized.resolution',
    severity: 'warning',
  },
  recoverable: {
    label: 'identity.state.recoverable',
    summary: 'identity.state.recoverable.summary',
    consequence: 'identity.state.recoverable.consequence',
    remedy: 'identity.state.recoverable.remedy',
    resolution: 'identity.state.recoverable.resolution',
    severity: 'warning',
  },
  legacy_unbacked: {
    label: 'identity.state.legacy_unbacked',
    summary: 'identity.state.legacy_unbacked.summary',
    consequence: 'identity.state.legacy_unbacked.consequence',
    remedy: null,
    resolution: 'identity.state.legacy_unbacked.resolution',
    severity: 'danger',
  },
  backing_missing: {
    label: 'identity.state.backing_missing',
    summary: 'identity.state.backing_missing.summary',
    consequence: 'identity.state.backing_missing.consequence',
    remedy: null,
    resolution: 'identity.state.backing_missing.resolution',
    severity: 'danger',
  },
  mismatch: {
    label: 'identity.state.mismatch',
    summary: 'identity.state.mismatch.summary',
    consequence: 'identity.state.mismatch.consequence',
    remedy: null,
    resolution: 'identity.state.mismatch.resolution',
    severity: 'danger',
  },
};

/* The six states, healthy first. NOT a preference ladder and NOT a sequence:
 * these are mutually exclusive CONDITIONS and a node is simply in one of them.
 *
 * An earlier version rendered this with `DegradationLadder`, which was wrong
 * twice over. It painted every dead end as a mild amber degradation — while
 * the same screen was calling those states danger — and it labelled the five
 * states the node is NOT in as "not attempted", as though something had tried
 * them and moved on. Nothing attempts an identity state. */
const ORDER: IdentityState[] = [
  'backed',
  'recoverable',
  'uninitialized',
  'legacy_unbacked',
  'backing_missing',
  'mismatch',
];

/** States in which a seed file actually exists on disk. */
const SEED_BEARING = new Set<IdentityState>(['backed', 'recoverable', 'mismatch']);

const BADGE: Record<StateInfo['severity'], BadgeVariant> = {
  ok: 'success',
  warning: 'warning',
  danger: 'danger',
};

type StateRow = StateInfo & { id: IdentityState };

/**
 * Index of the first character at which two identifiers differ.
 *
 * `-1` means they are character-for-character identical. Two ids of different
 * lengths that agree as far as the shorter one goes diverge at that length.
 */
function firstDifference(a: string, b: string): number {
  const shared = Math.min(a.length, b.length);
  for (let i = 0; i < shared; i += 1) {
    if (a[i] !== b[i]) return i;
  }
  return a.length === b.length ? -1 : shared;
}

/**
 * One half of the mismatch comparison.
 *
 * Both halves are laid out identically so the eye can run down them in
 * parallel; the only thing that should differ between the two columns is the
 * value itself.
 */
function IdentitySide({
  icon,
  heading,
  claim,
  nodeId,
  publicKey,
  keyHeading,
  nodeIdLabel,
  copyNodeIdLabel,
  copyKeyLabel,
}: {
  icon: React.ReactNode;
  heading: string;
  claim: string;
  nodeId: string | undefined;
  publicKey: string | undefined;
  keyHeading: string;
  /* Whole phrases per side rather than built from `heading`: word order and
   * case differ between languages. */
  nodeIdLabel: string;
  copyNodeIdLabel: string;
  copyKeyLabel: string;
}) {
  const { t } = useT();
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-6)', minWidth: 0 }}>
      <div style={{ display: 'grid', gap: 'var(--stratum-space-2)' }}>
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 'var(--stratum-space-4)',
            fontWeight: 600,
          }}
        >
          {icon}
          {heading}
        </span>
        <Hint>{claim}</Hint>
      </div>

      {/* Full, not truncated. When two IDs must be compared by eye, hiding the
        * middle removes the only part that differs. */}
      {nodeId ? (
        <Snippet
          value={nodeId}
          size="sm"
          wrap
          /* Named individually. Without this both regions announce as "Code
           * block", on the one screen whose whole purpose is telling the two of
           * them apart. */
          scrollLabel={nodeIdLabel}
          copyLabel={copyNodeIdLabel}
        />
      ) : (
        <Absent>{t('identity.notReported')}</Absent>
      )}

      <Disclosure title={keyHeading} size="sm" variant="plain" headingLevel={3}>
        {publicKey ? (
          <Snippet
            value={publicKey}
            size="sm"
            wrap
            scrollLabel={keyHeading}
            copyLabel={copyKeyLabel}
          />
        ) : (
          <Absent>{t('identity.notReported')}</Absent>
        )}
      </Disclosure>
    </div>
  );
}

export function Identity() {
  const { local, localError, refresh } = useControl();
  const mutation = useMutationDialog();
  const { t } = useT();

  const [name, setName] = useState(local?.display_name ?? '');
  // Re-seeds when a different config is read — but only on identity change, so
  // a re-read cannot wipe a name the operator is halfway through typing.
  const lastSeen = useRef(local?.display_name);
  if (lastSeen.current !== local?.display_name) {
    lastSeen.current = local?.display_name;
    if (!name) setName(local?.display_name ?? '');
  }

  const identity: IdentityView | undefined = local?.identity;
  const state = identity?.state;
  const info = state ? STATES[state] : null;
  const isDeadEnd = Boolean(info && info.remedy === null && state !== 'backed');

  /* Where the two identifiers part company, computed rather than asserted. A
   * `null` here means the comparison could not be made at all — one side was
   * not reported — which is a different statement from "they match". */
  const divergesAt =
    identity?.node_id && identity.backing_node_id
      ? firstDifference(identity.node_id, identity.backing_node_id)
      : null;

  const columns: TableColumn<StateRow>[] = [
    {
      key: 'state',
      header: t('identity.col.state'),
      width: 180,
      cell: (r) => (
        <span
          style={{
            display: 'inline-flex',
            gap: 'var(--stratum-space-4)',
            alignItems: 'center',
            fontWeight: r.id === state ? 600 : 400,
          }}
        >
          <StatusDot
            status={r.severity === 'ok' ? 'ok' : r.severity === 'warning' ? 'degraded' : 'failed'}
            size="sm"
          />
          {t(r.label)}
        </span>
      ),
    },
    {
      key: 'current',
      header: t('identity.col.current'),
      width: 110,
      cell: (r) =>
        r.id === state ? (
          <Badge variant="accent" size="sm">
            {t('identity.thisNode')}
          </Badge>
        ) : (
          <Absent />
        ),
    },
    {
      key: 'resolution',
      header: t('identity.col.resolvedBy'),
      width: 220,
      cell: (r) =>
        r.resolution === null ? (
          <Absent>{t('identity.nothingToResolve')}</Absent>
        ) : r.remedy === null ? (
          /* The column that matters. A dead end says so in the row itself, so
           * an operator scanning the table never has to discover it from the
           * absence of a button somewhere else on the page. */
          <Tag size="sm" variant="danger" outline icon={<IconLock />}>
            {t(r.resolution)}
          </Tag>
        ) : (
          <Tag size="sm" variant="warning" icon={<IconPlay />}>
            {t(r.resolution)}
          </Tag>
        ),
    },
    {
      key: 'meaning',
      header: t('identity.col.meaning'),
      /* Last, and deliberately unsized: under `layout="fixed"` the trailing
       * column absorbs the container's spare width, so this is the one that
       * should flex. */
      cell: (r) => <span style={{ fontSize: 'var(--stratum-text-sm)' }}>{t(r.summary)}</span>,
    },
  ];

  return (
    <Screen
      header={
        <PageHeader
          title={t('nav.identity')}
          description={t('identity.description')}
          meta={
            info ? (
              <Badge variant={BADGE[info.severity]}>{t(info.label)}</Badge>
            ) : (
              <Badge variant="unknown">{t('identity.notRead')}</Badge>
            )
          }
        />
      }
    >
      {localError && (
        <FailureNotice
          failure={{
            title: t('identity.configFailed'),
            guidance: t('identity.configFailedHelp'),
            severity: 'danger',
            blocked: false,
            code: localError,
            detail: '',
            applied: false,
          }}
        />
      )}

      {/* A dead end gets a banner, not a button. Stating that the fix lives
        * outside the panel is the most useful thing this screen can do — and
        * the banner carries only that conclusion, because the state's summary
        * and consequence already have one home each below. */}
      {isDeadEnd && info && (
        <Banner
          variant="danger"
          icon={<IconLock />}
          title={t('identity.deadEnd.title', { state: t(info.label) })}
        >
          {t('identity.deadEnd.body', { resolution: info.resolution ? t(info.resolution) : '' })}
        </Banner>
      )}

      {/* The disagreement IS the diagnosis, so it goes first and takes the full
        * width. Nothing below it matters until it is settled. */}
      {state === 'mismatch' && identity && (
        <Card variant="outlined">
          <CardHeader
            headingLevel={2}
            title={t('identity.mismatch.title')}
            description={t('identity.mismatch.description')}
          />
          <CardBody>
            <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
              <Columns min="22rem">
                <IdentitySide
                  icon={<IconSettings />}
                  heading={t('identity.config.heading')}
                  claim={t('identity.config.claim')}
                  nodeId={identity.node_id}
                  publicKey={identity.public_key}
                  keyHeading={t('identity.config.key')}
                  nodeIdLabel={t('identity.config.nodeIdLabel')}
                  copyNodeIdLabel={t('identity.config.copyNodeId')}
                  copyKeyLabel={t('identity.config.copyKey')}
                />
                <IdentitySide
                  icon={<IconShield />}
                  heading={t('identity.seed.heading')}
                  claim={t('identity.seed.claim')}
                  nodeId={identity.backing_node_id}
                  publicKey={identity.backing_public_key}
                  keyHeading={t('identity.seed.key')}
                  nodeIdLabel={t('identity.seed.nodeIdLabel')}
                  copyNodeIdLabel={t('identity.seed.copyNodeId')}
                  copyKeyLabel={t('identity.seed.copyKey')}
                />
              </Columns>

              {/* Computed from the two strings, not narrated. Identifiers of
                * this length share a long head and differ somewhere in the
                * middle, which is precisely where an eye stops looking. */}
              <InlineMessage variant="info" icon={<IconSearch />} role="none">
                {divergesAt === null
                  ? t('identity.diverge.unknown')
                  : divergesAt === -1
                    ? t('identity.diverge.identical')
                    : divergesAt === 0
                      ? t('identity.diverge.first')
                      : t('identity.diverge.at', { count: divergesAt, next: divergesAt + 1 })}
              </InlineMessage>
            </div>
          </CardBody>
        </Card>
      )}

      <Columns min="26rem">
        <Card variant="outlined">
          <CardHeader
            headingLevel={2}
            title={info ? t(info.label) : t('identity.notReadTitle')}
            description={info ? t(info.summary) : t('identity.notReadHelp')}
          />
          <CardBody>
            <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
              {info && (
                <>
                  <p style={{ margin: 0 }}>{t(info.consequence)}</p>
                  <Separator />
                </>
              )}
              <StateMatrix
                label={t('identity.facts')}
                layout="stack"
                dimensions={[
                  {
                    key: 'node_id',
                    label: t('identity.f.nodeId'),
                    /* The local node ID is canonically derived and validated, so
                     * it earns the `Identifier` affordance a peer's does not. */
                    value: identity?.node_id ? (
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-3)' }}>
                        <NodeId value={identity.node_id} />
                        {/* Peers are added by node ID, so the full value must be one click away. */}
                        <CopyButton value={identity.node_id} size="xs" variant="ghost" aria-label={t('identity.copyNodeId')} />
                      </span>
                    ) : null,
                    note: t('identity.f.nodeIdNote'),
                  },
                  {
                    key: 'algorithm',
                    label: t('identity.f.algorithm'),
                    value: identity?.algorithm ?? null,
                    note: t('identity.f.algorithmNote'),
                  },
                  {
                    key: 'version',
                    label: t('identity.f.version'),
                    value: identity?.version != null ? `v${identity.version}` : null,
                  },
                  {
                    key: 'acl',
                    label: t('identity.f.acl'),
                    /* Only meaningful where a seed exists. In `uninitialized`
                     * there is no file, so the Go zero value `false` means
                     * "nothing to qualify" — and rendering that as "not
                     * release-qualified" asserts a permissions problem against a
                     * file that is not there. */
                    value:
                      !identity || !SEED_BEARING.has(identity.state)
                        ? null
                        : identity.os_acl_release_qualified
                          ? t('identity.f.aclQualified')
                          : t('identity.f.aclNotQualified'),
                    status:
                      identity && SEED_BEARING.has(identity.state)
                        ? identity.os_acl_release_qualified
                          ? 'ok'
                          : 'degraded'
                        : undefined,
                    note:
                      identity && !SEED_BEARING.has(identity.state)
                        ? t('identity.f.aclNoSeed')
                        : t('identity.f.aclNote'),
                  },
                ]}
              />

              {/* Not a matrix row. The matrix renders inert text, and this is a
                * 52-character value whose whole use is being copied somewhere
                * else — so it gets the same `Snippet` treatment the mismatch
                * card gives the two keys it compares.
                *
                * Deliberately UNMASKED. It is the verifying half: masking it
                * would teach the operator that a value built to be handed out
                * is one to keep hidden, and the half that must never leave the
                * host — the seed — is not on this screen at all.
                *
                * Rendered in every state, including those with no key, because
                * "the daemon reported none" is a fact about the identity and
                * omitting the block would leave it unsaid. */}
              <Separator />
              <div style={{ display: 'grid', gap: 'var(--stratum-space-3)', minWidth: 0 }}>
                <SectionLabel>{t('identity.publicKey')}</SectionLabel>
                <Hint>{t('identity.publicKeyHelp')}</Hint>
                {identity?.public_key ? (
                  <Snippet
                    value={identity.public_key}
                    size="sm"
                    wrap
                    scrollLabel={t('identity.publicKey')}
                    copyLabel={t('identity.copyPublicKey')}
                  />
                ) : (
                  <Absent>{t('identity.notReported')}</Absent>
                )}
              </div>
            </div>
          </CardBody>
        </Card>

        {info?.remedy && (
          <Card variant="outlined">
            <CardHeader
              headingLevel={2}
              title={
                state === 'recoverable' ? t('identity.remedy.finishTitle') : t('identity.remedy.generateTitle')
              }
            />
            <CardBody>
              <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
                <p style={{ margin: 0 }}>{t(info.remedy)}</p>

                {(state === 'uninitialized' || state === 'recoverable') && (
                  <>
                    {/* A real mutating write, so it goes through the same
                      * dry-run gate as every other change on the panel.
                      * Offering it only as a copyable snippet withheld the
                      * single remedy this screen actually has. */}
                    <Row>
                      <Button
                        variant="primary"
                        icon={state === 'recoverable' ? <IconCheck /> : <IconPlus />}
                        onClick={() =>
                          mutation.open({
                            operation: mutations.identityInit(name.trim()),
                            title:
                              state === 'recoverable'
                                ? t('identity.complete.title')
                                : t('identity.generate.title'),
                            description:
                              state === 'recoverable'
                                ? t('identity.complete.description')
                                : t('identity.generate.description'),
                            confirmLabel: state === 'recoverable' ? t('identity.complete.confirm') : t('identity.generate.confirm'),
                          })
                        }
                      >
                        {state === 'recoverable' ? t('identity.complete.button') : t('identity.generate.button')}
                      </Button>
                    </Row>

                    <Hint>
                      {name.trim() ? t('identity.dryRunNamed', { name: name.trim() }) : t('identity.dryRun')}
                    </Hint>
                  </>
                )}
              </div>
            </CardBody>
          </Card>
        )}
      </Columns>

      <Disclosure title={t('identity.reference')} headingLevel={2} variant="contained" size="sm">
          <ScrollArea orientation="both" maxHeight="26rem" label={t('identity.referenceStates')}>
            <Table
              data={ORDER.map((id) => ({ id, ...STATES[id] }))}
              columns={columns}
              rowKey={(r) => r.id}
              layout="fixed"
              /* `default`, not `compact`. Compact is 2px block padding — right
               * for a 10k-row log, wrong for rows whose last column wraps to
               * two or three lines of explanation. */
              density="default"
              stickyHeader
              zebra
              captionHidden caption={t('identity.referenceCaption')}
            />
          </ScrollArea>
      </Disclosure>

      <Card variant="outlined">
        <CardHeader
          headingLevel={2}
          /* Not "Display name": that is the field's label, six lines down, and
            * a card whose title repeats its only control's label has told the
            * operator nothing twice. The title says what the card is FOR. */
          title={t('identity.name.title')}
        />
        <CardBody>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const next = name.trim();
              if (!next || next === local?.display_name) return;
              mutation.open({
                operation: mutations.identityRename(next),
                title: t('identity.rename.title'),
                description: t('identity.rename.description'),
                confirmLabel: t('identity.rename.confirm'),
              });
            }}
          >
            <Row align="flex-end">
              {/* Capped rather than grown, and the input fills the cap.
                * `flex: 1 1 …` stretched the field BOX to the full card width
                * while the input kept its intrinsic size, which is what left
                * 900px of nothing between a name and the button that commits
                * it. A display name is short; the field has no business being
                * page-wide, and the button belongs beside the control it
                * submits. */}
              <Field label={t('identity.name.field')} style={{ flex: '0 1 20rem' }}>
                <Input
                  value={name}
                  onChange={(e) => setName(e.currentTarget.value)}
                  placeholder={local?.display_name || t('identity.name.notSet')}
                  fullWidth
                />
              </Field>
              <Button
                type="submit"
                size="md"
                variant="default"
                icon={<IconEdit />}
                disabled={!name.trim() || name.trim() === local?.display_name}
              >
                {t('identity.name.button')}
              </Button>
            </Row>
          </form>
        </CardBody>
      </Card>

      <MutationDialog spec={mutation.spec} onClose={mutation.close} onApplied={() => void refresh()} />
    </Screen>
  );
}
