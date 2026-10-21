/* ===========================================================================
 * PEERS — THE ADDRESS BOOK
 *
 * A book of WRITTEN-DOWN INTENT, not a list of connections. Every column comes
 * from a config file a human typed, and the backend offers no reachability, no
 * latency, no session count and no last-seen for any of it. `PeerConfig` does
 * not even carry a public key — `node_id` is an arbitrary string that is never
 * parsed or validated.
 *
 * So the discipline is mostly about what this screen REFUSES to draw:
 *
 *   NO status dot         green/red reads as up/down, and nothing here has
 *                         ever been dialled.
 *   NO `Identifier`       that affordance means "canonical, verified id". The
 *                         local node id earns it; a peer's does not.
 *   NO derived health     `enabled` is administrative intent someone typed,
 *                         not a probe result, and must not be styled like one.
 *
 * What it does draw is the four independent dimensions the config actually has,
 * kept apart rather than collapsed into one badge.
 *
 * LAYOUT
 * ------
 * The card follows the framework's own table composition: `padding="none"` on
 * the card, an explicitly padded header, a filter row that is its own band, and
 * a `padding="none"` body so the table's cell padding is the only inset. The
 * previous version omitted the header padding, which is what put every cell one
 * pixel from the card border.
 *
 * The card also `fill`s, so the screen is one card from the banner to the
 * bottom of the window and the table scrolls inside it. A short address book
 * used to stop halfway down and leave the rest of the page bare.
 * ======================================================================== */
import { Fragment, useMemo, useState } from 'react';
import {
  CopyButton,
  Identifier,
  Badge,
  Banner,
  Button,
  Card,
  CardBody,
  CardFooter,
  CardHeader,
  Code,
  Disclosure,
  Drawer,
  EmptyState,
  IconArrowBoth,
  IconArrowLeft,
  IconArrowRight,
  IconMore,
  IconPlus,
  IconRelay,
  IconTrash,
  InlineMessage,
  Menu,
  MenuItem,
  MenuSeparator,
  PageHeader,
  Screen,
  SearchInput,
  SegmentedControl,
  Separator,
  Switch,
  Table,
  Tag,
  Tooltip,
} from '@stratum/ui';
import type { BadgeVariant, TableColumn } from '@stratum/ui';
import type {
  Direction,
  MutationResponse,
  NodeEgressGrantsResponse,
  PeerConfig,
  PeersResponse,
  XrayProfilesResponse,
} from '../api/types';
import { getNodeEgressGrants, getPeers, getXrayProfiles, mutations } from '../api/control';
import { useDomainRead } from '../state/useDomainRead';
import { useControl } from '../state/store';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { Absent } from '../components/Absent';
import { PeerForm, type PeerDraft } from './peers/PeerForm';
import { PeerDetail } from './peers/PeerDetail';
import { PeerEgressGrantEditor } from './peers/PeerEgressGrantEditor';
import { useT, type MessageKey } from '../i18n';

/* Direction is the most misread field in a mesh panel: it looks like a traffic
 * direction and is not. The label says "may dial" every time, and the arrow
 * carries the same meaning for anyone scanning rather than reading. */
const DIRECTION: Record<
  Direction,
  { label: MessageKey; variant: BadgeVariant; icon: React.ReactNode; meaning: MessageKey }
> = {
  outbound: {
    label: 'peers.dir.outbound',
    variant: 'info',
    icon: <IconArrowRight />,
    meaning: 'peers.dir.outboundMeaning',
  },
  inbound: {
    label: 'peers.dir.inbound',
    variant: 'accent',
    icon: <IconArrowLeft />,
    meaning: 'peers.dir.inboundMeaning',
  },
  bidirectional: {
    label: 'peers.dir.bidirectional',
    variant: 'success',
    icon: <IconArrowBoth />,
    meaning: 'peers.dir.bidirectionalMeaning',
  },
};

/* Hoisted for the same reason `meaning` is: the transit cell and the glossary
 * below the table have to say the same thing, and two copies of a sentence are
 * two sentences that drift. */
const TRANSIT = {
  permitted: 'peers.transit.permittedMeaning',
  endpoint: 'peers.transit.endpointMeaning',
} as const satisfies Record<string, MessageKey>;

type DirectionFilter = 'all' | Direction;

/**
 * A GLOSSARY, WHICH IS NOT A STATE MATRIX
 *
 * This strip used to be a `StateMatrix`, and it was the wrong component twice
 * over. Half of it defined what a badge means, half of it declared what the
 * control plane does not expose, and every row carried the same "explicitly
 * set" marker — so a dictionary entry arrived dressed as an observation. A
 * marker that appears next to a definition means nothing anywhere else in the
 * panel, and the missing-signal claim is not a dimension of a peer at all. The
 * two claims are now in different places, in different clothes: the API's
 * silence is stated once in prose on the card header, and the badge meanings
 * live here, in a `<dl>` that says "term, definition" in the markup itself.
 *
 * It exists rather than living only in the badge tooltips because `Badge` and
 * `Tag` render a plain `<span>`. `Tooltip` opens on hover AND focus-visible,
 * but a span is not focusable, so for anyone driving this panel from the
 * keyboard the tooltip meanings are simply unreachable. Folded shut, because
 * the column header already says "May dial" and the labels do most of the work.
 */
function BadgeGlossary() {
  const { t } = useT();
  const entries: { key: string; term: React.ReactNode; definition: string }[] = [
    ...(Object.keys(DIRECTION) as Direction[]).map((key) => ({
      key,
      term: (
        <Badge variant={DIRECTION[key].variant} size="sm" icon={DIRECTION[key].icon}>
          {t(DIRECTION[key].label)}
        </Badge>
      ),
      definition: t(DIRECTION[key].meaning),
    })),
    {
      key: 'transit',
      term: (
        <Tag variant="accent" size="sm" icon={<IconRelay />}>
          {t('peers.transit.permitted')}
        </Tag>
      ),
      definition: t(TRANSIT.permitted),
    },
    {
      key: 'endpoint',
      term: (
        <Tag variant="neutral" size="sm" outline>
          {t('peers.transit.endpoint')}
        </Tag>
      ),
      definition: t(TRANSIT.endpoint),
    },
  ];

  return (
    <dl
      style={{
        display: 'grid',
        // The term column is sized by the widest badge rather than guessed, so
        // the definitions share one left edge without a magic width.
        gridTemplateColumns: 'auto 1fr',
        gap: 'var(--stratum-space-4) var(--stratum-space-8)',
        alignItems: 'baseline',
        margin: 0,
        fontSize: 'var(--stratum-text-xs)',
      }}
    >
      {entries.map((entry) => (
        <Fragment key={entry.key}>
          <dt>{entry.term}</dt>
          {/* `margin: 0` because the UA stylesheet indents `dd` by 40px, which
            * would push every definition off the grid column it was placed in. */}
          <dd style={{ margin: 0, color: 'var(--stratum-text-muted)' }}>{entry.definition}</dd>
        </Fragment>
      ))}
    </dl>
  );
}

/** The peer the daemon says it would end up with, if it said. */
function resultPeer(payload: unknown): PeerConfig | null {
  const result = (payload as MutationResponse<{ peer?: PeerConfig }> | null)?.result;
  return result?.peer ?? null;
}

/**
 * Before and after, per field.
 *
 * This is what the confirm step is FOR. The values come from the daemon's own
 * check rather than from what the panel intended, so a value it would clamp,
 * default or reject shows up here instead of after the fact.
 */
function ChangeSummary({
  rows,
  note,
}: {
  rows: { label: string; from: string | null; to: string | null }[];
  note?: string;
}) {
  const { t } = useT();
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
      <div style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
        {rows.map((r) => (
          <div
            key={r.label}
            style={{
              display: 'grid',
              gridTemplateColumns: 'minmax(6rem, auto) 1fr auto 1fr',
              gap: 'var(--stratum-space-6)',
              alignItems: 'center',
              fontSize: 'var(--stratum-text-sm)',
            }}
          >
            <span style={{ color: 'var(--stratum-text-subtle)' }}>{r.label}</span>
            <span style={{ color: 'var(--stratum-text-muted)' }}>
              {r.from ?? <Absent />}
            </span>
            <IconArrowRight aria-hidden />
            <strong>{r.to ?? <Absent>{t('peers.removed')}</Absent>}</strong>
          </div>
        ))}
      </div>
      {note ? (
        <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>
          {note}
        </span>
      ) : null}
    </div>
  );
}

export function Peers() {
  const { revision, revisionRead, epoch, refresh } = useControl();
  const read = useDomainRead<PeersResponse>('peers', getPeers, [revision, epoch]);
  // Profiles come from the configuration, not a hardcoded list — a peer can
  // name one this panel has never heard of.
  const profilesRead = useDomainRead<XrayProfilesResponse>(
    'xray-profiles', getXrayProfiles, [revision, epoch],
  );
  const grantsRead = useDomainRead<NodeEgressGrantsResponse>(
    'node-egress-grants', getNodeEgressGrants, [revision, epoch],
  );
  const mutation = useMutationDialog();
  const { t } = useT();

  const [query, setQuery] = useState('');
  const [direction, setDirection] = useState<DirectionFilter>('all');
  const [detail, setDetail] = useState<PeerConfig | null>(null);
  const [editing, setEditing] = useState<PeerConfig | 'new' | null>(null);
  const [editingDraft, setEditingDraft] = useState<PeerDraft | null>(null);
  const [editingRevision, setEditingRevision] = useState<number | null>(null);

  /*
   * Three states, not two, and every one is real:
   *   no response yet / failed   `known === null`  — nothing is known
   *   response, empty book       `known === []`    — a fact
   *   response, populated                          — a fact
   *
   * The presence of the RESPONSE decides read-vs-unread; the field inside it
   * decides empty-vs-populated. `peers` arrives as `null` for an empty address
   * book because Go marshals a nil slice that way.
   */
  const known = read.data ? (read.data.peers ?? []) : null;
  const peers = known ?? [];
  const peersCurrent = isVersionedReadCurrent(revisionRead, revision, read);
  const profilesCurrent = isVersionedReadCurrent(revisionRead, revision, profilesRead);
  const grantsCurrent = peersCurrent
    && isVersionedReadCurrent(revisionRead, revision, grantsRead);
  const peerRevision = peersCurrent ? read.data.revision : null;
  const peerFormCurrent = peerRevision !== null && profilesCurrent;
  const beginEditing = (peer: PeerConfig | 'new') => {
    if (!peerFormCurrent) return;
    setEditing(peer);
    setEditingRevision(peerRevision);
    setEditingDraft(null);
  };
  const closeEditor = () => {
    setEditing(null);
    setEditingDraft(null);
    setEditingRevision(null);
  };
  const grantFrom = (snapshot: NodeEgressGrantsResponse, peer: PeerConfig) => {
    const grants = snapshot.node_egress_grants;
    return Object.hasOwn(grants, peer.node_id) ? grants[peer.node_id] ?? null : null;
  };
  const grantFor = (peer: PeerConfig) => (
    grantsCurrent ? grantFrom(grantsRead.data!, peer) : null
  );
  const currentEditingPeer = editing !== null && editing !== 'new'
    ? peers.find((peer) => peer.name === editing.name) ?? null
    : null;

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return peers.filter((p) => {
      if (direction !== 'all' && p.direction !== direction) return false;
      if (!q) return true;
      // Exactly the fields an operator types from memory. `node_id` is included
      // because it is what a path expression resolves — the value they will be
      // copying out of an error.
      return [p.name, p.display_name, p.node_id, p.addr]
        .filter(Boolean)
        .some((v) => v!.toLowerCase().includes(q));
    });
  }, [peers, query, direction]);

  const filtered = query.trim() !== '' || direction !== 'all';

  const columns: TableColumn<PeerConfig>[] = [
    {
      key: 'name',
      header: t('peers.col.peer'),
      width: 190,
      cell: (p) => (
        <div style={{ display: 'grid', gap: '1px', minWidth: 0 }}>
          <span style={{ fontWeight: 500 }}>{p.name}</span>
          {p.display_name && p.display_name !== p.name ? (
            <span
              style={{
                fontSize: 'var(--stratum-text-xs)',
                color: 'var(--stratum-text-subtle)',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {p.display_name}
            </span>
          ) : null}
        </div>
      ),
    },
    {
      key: 'node_id',
      header: t('peers.col.nodeId'),
      width: 170,
      /* A v2 node ID is canonical (`xtier-v2-ed25519-` + base32 of the key
       * fingerprint), so it gets the same truncation as the local ID and a copy
       * button; the full value would wrap the row onto four lines. Legacy
       * free-form IDs stay plain `Code`. */
      cell: (p) => /^xtier-v2-ed25519-[a-z2-7]{52}$/.test(p.node_id)
        ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-2)' }}>
            <Identifier value={p.node_id} head={12} tail={6} size="sm" />
            <CopyButton value={p.node_id} size="xs" variant="ghost" aria-label={t('peers.copyNodeId', { name: p.name })} />
          </span>
        : <Code variant="subtle">{p.node_id}</Code>,
    },
    {
      key: 'direction',
      header: t('peers.col.mayDial'),
      width: 160,
      cell: (p) => {
        const d = DIRECTION[p.direction];
        return (
          <Tooltip
            trigger={
              <Badge variant={d.variant} size="sm" icon={d.icon}>
                {t(d.label)}
              </Badge>
            }
          >
            {t(d.meaning)}
          </Tooltip>
        );
      },
    },
    {
      key: 'addr',
      header: t('peers.col.address'),
      width: 160,
      cell: (p) => (p.addr ? <Code variant="plain">{p.addr}</Code> : <Absent>{t('peers.notSet')}</Absent>),
    },
    {
      key: 'transit',
      header: t('peers.col.transit'),
      width: 130,
      cell: (p) =>
        p.nested_enabled ? (
          <Tooltip
            trigger={
              <Tag variant="accent" size="sm" icon={<IconRelay />}>
                {t('peers.transit.permitted')}
              </Tag>
            }
          >
            {t(TRANSIT.permitted)}
          </Tooltip>
        ) : (
          <Tooltip
            trigger={
              <Tag variant="neutral" size="sm" outline>
                {t('peers.transit.endpoint')}
              </Tag>
            }
          >
            {t(TRANSIT.endpoint)}
          </Tooltip>
        ),
    },
    {
      key: 'profile',
      header: t('peers.col.profile'),
      width: 120,
      /* `not set`, not a bare dash. A peer with no profile is a peer nobody
       * named one for — a fact about the configuration — and the glyph alone
       * reads as the unobserved marker used everywhere else in this panel for
       * something the daemon declined to report. Same wording as `addr`, which
       * is the same kind of absence. */
      cell: (p) =>
        p.xray_profile_id ? (
          <Tag size="sm" variant="neutral">
            {p.xray_profile_id}
          </Tag>
        ) : (
          <Absent>{t('peers.notSet')}</Absent>
        ),
    },
    {
      key: 'egress',
      header: t('peers.col.egress'),
      width: 120,
      cell: (p) => {
        if (!grantsCurrent) return <Absent>{t('peers.egress.notCurrent')}</Absent>;
        if (p.direction === 'outbound') return <Absent>{t('peers.egress.notApplicable')}</Absent>;
        return grantFor(p) ? (
          <Tag size="sm" variant="accent">{t('peers.egress.granted')}</Tag>
        ) : (
          <Tag size="sm" variant="neutral" outline>{t('peers.egress.defaultDeny')}</Tag>
        );
      },
    },
    {
      key: 'enabled',
      header: t('peers.col.enabled'),
      width: 140,
      /* A Switch, because this is a decision an operator makes — not a reading
       * the system took. The cause sits underneath because "why" is the first
       * question anyone asks about a disabled peer. */
      cell: (p) => (
        <div style={{ display: 'grid', gap: '1px' }}>
          <Switch
            size="sm"
            checked={p.enabled}
            disabled={peerRevision === null}
            onCheckedChange={(next) => {
              if (peerRevision === null) return;
              mutation.open({
                operation: mutations.peerState(
                  p.name,
                  next,
                  next ? '' : 'disabled from the panel',
                ),
                expectedRevision: peerRevision,
                title: t(next ? 'peers.enableNamed' : 'peers.disableNamed', { name: p.name }),
                description: next ? t('peers.enableHelp') : t('peers.disableHelp'),
                confirmLabel: next ? t('peers.enable') : t('peers.disable'),
                destructive: !next,
                summarise: (payload) => {
                  const peer = resultPeer(payload);
                  return (
                    <ChangeSummary
                      rows={[
                        {
                          label: t('peers.col.enabled'),
                          from: p.enabled ? t('peers.yes') : t('peers.no'),
                          to: (peer ? peer.enabled : next) ? t('peers.yes') : t('peers.no'),
                        },
                        ...(peer && !peer.enabled && peer.disabled_cause
                          ? [{ label: t('peers.recordedCause'), from: p.disabled_cause || null, to: peer.disabled_cause }]
                          : []),
                      ]}
                      note={
                        next ? t('peers.enableNote') : t('peers.disableNote')
                      }
                    />
                  );
                },
              });
            }}
            aria-label={t(p.enabled ? 'peers.disableNamed' : 'peers.enableNamed', { name: p.name })}
          />
          {!p.enabled && p.disabled_cause ? (
            <span
              style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-subtle)' }}
            >
              {p.disabled_cause}
            </span>
          ) : null}
        </div>
      ),
    },
    {
      key: 'actions',
      header: '',
      headerLabel: t('peers.col.actions'),
      width: 48,
      align: 'end',
      cell: (p) => (
        <Menu
          trigger={
            <Button
              variant="ghost"
              size="xs"
              iconOnly
              icon={<IconMore />}
              aria-label={t('peers.actionsFor', { name: p.name })}
            />
          }
        >
          <MenuItem onSelect={() => setDetail(p)}>{t('peers.inspect')}</MenuItem>
          <MenuItem
            closeOnSelect={false}
            disabled={!peerFormCurrent}
            onSelect={() => beginEditing(p)}
          >
            {t('peers.editMenu')}
          </MenuItem>
          <MenuSeparator />
          <MenuItem
            danger
            icon={<IconTrash />}
            closeOnSelect={false}
            disabled={peerRevision === null}
            onSelect={() => {
              if (peerRevision === null) return;
              mutation.open({
                operation: mutations.peerRemove(p.name),
                expectedRevision: peerRevision,
                title: t('peers.removeNamed', { name: p.name }),
                description: t('peers.removeHelp'),
                confirmLabel: t('peers.remove'),
                destructive: true,
                summarise: () => (
                  <ChangeSummary
                    rows={[
                      { label: t('peers.col.peer'), from: p.name, to: null },
                      { label: t('peers.col.nodeId'), from: p.node_id, to: null },
                    ]}
                    note={t(grantFor(p) ? 'peers.removeNoteGranted' : 'peers.removeNote', { nodeId: p.node_id })}
                  />
                ),
              });
            }}
          >
            {t('peers.removeMenu')}
          </MenuItem>
        </Menu>
      ),
    },
  ];

  return (
    <Screen
      fill
      header={
        <PageHeader
          title={t('nav.peers')}
          meta={
            known ? (
              <Badge variant="neutral" size="sm">
                {known.length === 1 ? t('peers.count.one') : t('peers.count.other', { count: known.length })}
              </Badge>
            ) : (
              <Badge variant="unknown" size="sm">
                {t('peers.notRead')}
              </Badge>
            )
          }
          actions={
            <Button
              variant="primary"
              icon={<IconPlus />}
              disabled={!peerFormCurrent}
              onClick={() => {
                beginEditing('new');
              }}
            >
              {t('peers.add')}
            </Button>
          }
        />
      }
    >
      {/* Stated once, at the top, rather than implied by the absence of dots.
        * An operator arriving from any other mesh panel expects liveness here
        * and will read a quiet table as "everything is fine". */}
      <Banner
        variant="neutral"
        size="sm"
        title={t('peers.banner.title')}
        dismissible
        storageKey="xtier.peers.intent-notice"
      >
        {t('peers.banner.body')}
      </Banner>

      {read.failure && (
        <FailureNotice
          failure={read.failure}
          actions={
            !read.failure.blocked ? (
              <Button size="sm" variant="default" onClick={() => void read.reload()}>
                {t('peers.tryAgain')}
              </Button>
            ) : undefined
          }
        />
      )}

      {grantsRead.failure && (
        <FailureNotice
          failure={grantsRead.failure}
          actions={
            !grantsRead.failure.blocked ? (
              <Button size="sm" variant="default" onClick={() => void grantsRead.reload()}>
                {t('peers.tryAgain')}
              </Button>
            ) : undefined
          }
        />
      )}

      {profilesRead.failure && (
        <FailureNotice
          failure={profilesRead.failure}
          actions={
            !profilesRead.failure.blocked ? (
              <Button size="sm" variant="default" onClick={() => void profilesRead.reload()}>
                {t('peers.tryProfilesAgain')}
              </Button>
            ) : undefined
          }
        />
      )}

      {/* `fill` + `flex: 1`: the card takes whatever height the window has left
        * and its body scrolls inside it, instead of a 28rem table sitting on
        * top of several hundred pixels of empty page. `Card[data-fill]` already
        * declares `min-block-size: 0`, which is what lets it shrink past the
        * table's natural height — and what keeps it from contributing that
        * height to the page and re-introducing a document scroll. */}
      <Card variant="outlined" padding="none" fill style={{ flex: 1 }}>
        {/* An unpadded table card needs an explicitly padded header. */}
        <CardHeader
          padding="sm"
          headingLevel={2}
          title={t('peers.addressBook')}
          actions={
            known ? (
              <Badge variant="neutral" size="sm">
                {t('peers.shown', { shown: visible.length, total: known.length })}
              </Badge>
            ) : undefined
          }
        />

        {/* The filter bar is its own band with its own rule — not crammed into
          * the header's action slot, where it fought the title for width. */}
        <div
          style={{
            display: 'flex',
            gap: 'var(--stratum-space-6)',
            alignItems: 'center',
            flexWrap: 'wrap',
            padding: 'var(--stratum-space-5) var(--stratum-space-6)',
            borderBlockEnd: '1px solid var(--stratum-border-subtle)',
          }}
        >
            <SearchInput
              size="sm"
              placeholder={t('peers.filterPlaceholder')}
              value={query}
              onChange={(e) => setQuery(e.currentTarget.value)}
              onSearch={setQuery}
              aria-label={t('peers.filter')}
              style={{ inlineSize: '15rem' }}
            />
            <SegmentedControl
              size="sm"
              label={t('peers.col.mayDial')}
              value={direction}
              onValueChange={(v) => setDirection(v as DirectionFilter)}
              items={[
                { value: 'all', children: t('peers.filter.all') },
                { value: 'outbound', children: t('peers.filter.outbound') },
                { value: 'inbound', children: t('peers.filter.inbound') },
                { value: 'bidirectional', children: t('peers.filter.both') },
              ]}
            />
            {filtered && (
              <>
                <Separator orientation="vertical" decorative style={{ blockSize: 18 }} />
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={() => {
                    setQuery('');
                    setDirection('all');
                  }}
                >
                  {t('peers.clearFilters')}
                </Button>
              </>
            )}
        </div>

        {/* No `ScrollArea` of its own any more. Inside a `fill` card `CardBody`
          * is already the scrolling region, and it names that region from the
          * card's own title — two nested scroll boxes would put two tab stops
          * around one table. The sticky header still pins, because it pins to
          * the nearest scrollport and that is now the body's. */}
        <CardBody padding="none" scroll scrollOrientation="both">
          <Table
            data={visible}
            columns={columns}
            rowKey={(p) => p.name}
            layout="fixed"
            /* `default`, not `compact`. Compact is 2px block padding — right
             * for a 10k-row log, wrong for rows carrying a name over a
             * subtitle, where it closes the gap between one peer's second
             * line and the next peer's first. */
            density="default"
            stickyHeader
            zebra
            loading={read.pristine && read.loading}
            onRowClick={(p) => setDetail(p)}
            captionHidden caption={t('peers.caption')}
            emptyState={
              !known ? (
                <EmptyState
                  title={t('peers.empty.notRead')}
                  headingLevel={3}
                  description={t('peers.empty.notReadHelp')}
                />
              ) : known.length === 0 ? (
                <EmptyState
                  title={t('peers.empty.none')}
                  headingLevel={3}
                  description={t('peers.empty.noneHelp')}
                  actions={
                    <Button
                      variant="primary"
                      icon={<IconPlus />}
                      disabled={!peerFormCurrent}
                      onClick={() => {
                        beginEditing('new');
                      }}
                    >
                      {t('peers.add')}
                    </Button>
                  }
                />
              ) : (
                <EmptyState
                  title={t('peers.empty.noMatch')}
                  headingLevel={3}
                  description={t('peers.empty.noMatchHelp', { count: known.length })}
                  actions={
                    <Button
                      variant="default"
                      onClick={() => {
                        setQuery('');
                        setDirection('all');
                      }}
                    >
                      {t('peers.clearFilters')}
                    </Button>
                  }
                />
              )
            }
          />
        </CardBody>

        {/* At the foot of the table it explains, and pinned there: a `fill`
          * card gives its footer `flex: 0 0 auto`, so opening the glossary
          * takes height from the scrolling body rather than from the page. */}
        <CardFooter padding="sm" align="start">
          <Disclosure
            size="sm"
            variant="plain"
            headingLevel={3}
            title={t('peers.permissions')}
            style={{ flex: 1, minInlineSize: 0 }}
          >
            <BadgeGlossary />
          </Disclosure>
        </CardFooter>
      </Card>

      <PeerDetail
        peer={detail}
        onClose={() => setDetail(null)}
        onEdit={peerFormCurrent ? (peer) => {
          setDetail(null);
          beginEditing(peer);
        } : undefined}
      />

      <Drawer
        open={editing !== null && mutation.spec === null}
        onOpenChange={(open) => !open && closeEditor()}
        side="right"
        size="lg"
        title={editing === 'new' ? t('peers.add') : t('peers.editNamed', { name: editing?.name ?? '' })}
      >
        {editing && !peerFormCurrent ? (
          <InlineMessage variant="warning">
            {t('peers.waiting')}
          </InlineMessage>
        ) : editing && editingRevision !== peerRevision ? (
          <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
            <InlineMessage variant="warning">
              {t('peers.changed', { revision: peerRevision ?? '' })}
            </InlineMessage>
            <Button
              variant="default"
              onClick={() => {
                if (editing === 'new') beginEditing('new');
                else if (currentEditingPeer) beginEditing(currentEditingPeer);
                else closeEditor();
              }}
            >
              {t('peers.reloadRecord')}
            </Button>
          </div>
        ) : editing !== null && editing !== 'new' && currentEditingPeer === null ? (
          <InlineMessage variant="warning">
            {t('peers.gone', { revision })}
          </InlineMessage>
        ) : editing && (
          <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
            <PeerForm
              key={editing === 'new' ? 'new' : `${editing.name}:${read.data?.revision ?? 'unread'}`}
              peer={editing === 'new' ? null : currentEditingPeer}
              initialDraft={editingDraft}
              onDraftChange={setEditingDraft}
              existing={peers}
              profiles={Object.values(profilesRead.data!.xray_profiles ?? {})}
              hasNodeEgressGrant={
                editing === 'new'
                  ? false
                  : !grantsCurrent
                    ? null
                    : grantFor(currentEditingPeer!) !== null
              }
              onSubmit={(operation, title, revokesNodeEgressGrant) => {
                if (peerRevision === null || !profilesCurrent || editingRevision !== peerRevision) return;
                mutation.open({
                  operation,
                  expectedRevision: peerRevision,
                  title,
                  description: revokesNodeEgressGrant
                    ? t('peers.atomicRevoke')
                    : undefined,
                  confirmLabel: t('peers.apply'),
                  destructive: revokesNodeEgressGrant,
                });
              }}
              onCancel={closeEditor}
            />

            {editing !== 'new' && (
              <>
                <Separator decorative />
                {currentEditingPeer!.direction === 'outbound' ? (
                  <InlineMessage variant="info">
                    {t('peers.egressNeedsInbound')}
                  </InlineMessage>
                ) : grantsRead.data === null && grantsRead.failure ? (
                  <FailureNotice
                    failure={grantsRead.failure}
                    actions={
                      !grantsRead.failure.blocked ? (
                        <Button size="sm" variant="default" onClick={() => void grantsRead.reload()}>
                          {t('peers.tryAgain')}
                        </Button>
                      ) : undefined
                    }
                  />
                ) : grantsRead.data === null ? (
                  <InlineMessage variant="info">{t('peers.readingGrants')}</InlineMessage>
                ) : (
                  <PeerEgressGrantEditor
                    key={currentEditingPeer!.node_id}
                    peer={currentEditingPeer!}
                    grant={grantFrom(grantsRead.data, currentEditingPeer!)}
                    revision={grantsRead.data!.revision}
                    current={grantsCurrent}
                    onReview={(spec) => {
                      mutation.open(spec);
                    }}
                  />
                )}
              </>
            )}
          </div>
        )}
      </Drawer>

      <MutationDialog
        spec={mutation.spec}
        onClose={(outcome) => {
          mutation.close();
          if (outcome === 'unknown' || outcome === 'applied') closeEditor();
        }}
        onApplied={() => {
          closeEditor();
          void refresh();
        }}
      />
    </Screen>
  );
}
