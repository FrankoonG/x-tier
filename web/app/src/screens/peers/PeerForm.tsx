/* ===========================================================================
 * THE PEER FORM
 *
 * It does not "save" in one step. It describes a change and hands it to the
 * same check-then-apply dialog every other write goes through, so the daemon
 * gets to say what would happen before anything is written.
 *
 * THE FIELDS ARE EXACTLY WHAT THE BACKEND ACCEPTS — NO MORE
 * ---------------------------------------------------------
 * `peer add` declares five: `--node-id --addr --direction --profile --nested`.
 * `peer set` declares five: `--direction --nested --addr --profile` and the
 * atomic `--revoke-egress-grant` dependency for a direction change.
 *
 * The first version of this form emitted `--display-name`, `--gateway-addr`
 * and `--no-nested`. None exists. Go's `flag` package rejects an undefined
 * flag outright, so every one of those commands failed to parse — and because
 * the error arrives with no dotted code, the panel filed it under a generic
 * bucket that left Apply enabled. Naming a peer, giving it a gateway address,
 * or turning transit OFF were all dead buttons.
 *
 * Three more fields were offered and then silently overwritten by the CLI:
 *
 *   display_name    forced to the peer name on add (cli.go:613)
 *   gateway_addr    forced to `--addr`; they are ONE field, not two (:615, :654)
 *   rendr_capable   forced true on every peer the CLI creates (:620)
 *
 * They are shown here as facts, not as inputs. An input the backend ignores is
 * worse than no input: it teaches the operator a model that is not real.
 *
 * EDIT SENDS ONLY WHAT CHANGED
 * ----------------------------
 * `peer set` is a patch — `fs.Visit` applies only the flags actually supplied.
 * Emitting every field on every edit would turn an intent to change one thing
 * into an intent to overwrite four, clobbering whatever another writer changed
 * in between.
 * ======================================================================== */
import { useMemo, useState } from 'react';
import {
  AddressInput,
  Button,
  Combobox,
  Field,
  FormActions,
  FormGrid,
  FormGridItem,
  InlineMessage,
  Input,
  SegmentedControl,
  Switch,
} from '@stratum/ui';
import type { SelectOption } from '@stratum/ui';
import type { Direction, PeerConfig, XrayProfile } from '../../api/types';
import { mutations, type DomainMutation, type PeerPatchInput } from '../../api/control';
import {
  peerCredentialGroupOwners,
  peerProfileErrors,
  peerProfileOwner,
} from './peerProfileValidation';
import { useT } from '../../i18n';

export interface PeerFormProps {
  /** `null` composes an add; a peer composes a patch. */
  peer: PeerConfig | null;
  /** Every peer, for the uniqueness checks the daemon would otherwise reject. */
  existing: PeerConfig[];
  /**
   * Profiles the config defines, or `null` if they could not be read.
   *
   * The difference matters: this form flags a peer naming a profile that is
   * not in the list, and asserting that from a failed read invents a
   * configuration fault.
   */
  profiles: XrayProfile[] | null;
  /** Whether this peer has a grant, or null when the grant list was not read. */
  hasNodeEgressGrant: boolean | null;
  initialDraft?: PeerDraft | null;
  onDraftChange?: (draft: PeerDraft) => void;
  onSubmit: (operation: DomainMutation, title: string, revokesNodeEgressGrant: boolean) => void;
  onCancel: () => void;
}

export interface PeerDraft {
  name: string;
  node_id: string;
  addr: string;
  direction: Direction;
  xray_profile_id: string;
  nested_enabled: boolean;
}

const toDraft = (p: PeerConfig | null): PeerDraft => ({
  name: p?.name ?? '',
  node_id: p?.node_id ?? '',
  addr: p?.addr ?? '',
  direction: p?.direction ?? 'outbound',
  xray_profile_id: p?.xray_profile_id ?? '',
  nested_enabled: p?.nested_enabled ?? false,
});

/** Peers may nest, so uniqueness has to be checked against the whole tree —
 *  not just the rows the table happens to render. */
function flatten(peers: PeerConfig[]): PeerConfig[] {
  return peers.flatMap((p) => [p, ...flatten(p.children ?? [])]);
}

export function PeerForm({
  peer,
  existing,
  profiles,
  hasNodeEgressGrant,
  initialDraft,
  onDraftChange,
  onSubmit,
  onCancel,
}: PeerFormProps) {
  const { t } = useT();
  const isNew = peer === null;
  const [draft, setDraft] = useState<PeerDraft>(() => initialDraft ?? toDraft(peer));
  const [touched, setTouched] = useState<Partial<Record<keyof PeerDraft, boolean>>>({});

  const set = <K extends keyof PeerDraft>(key: K, value: PeerDraft[K]) => {
    const next = { ...draft, [key]: value };
    setDraft(next);
    onDraftChange?.(next);
    setTouched((previous) => ({ ...previous, [key]: true }));
  };

  const all = useMemo(() => flatten(existing), [existing]);
  const dialable = draft.direction !== 'inbound';
  const profileRequired = peer?.enabled ?? true;
  const losesInboundPermission = peer !== null
    && peer.direction !== 'outbound'
    && draft.direction === 'outbound';
  const vlessProfiles = useMemo(
    () => (profiles ?? []).filter((profile) => profile.kind === 'vless'),
    [profiles],
  );
  const profileOwners = useMemo(() => {
    return peerCredentialGroupOwners(existing, profiles, peer?.name);
  }, [existing, peer?.name, profiles]);
  const selectedProfileOwner = peerProfileOwner(draft.xray_profile_id, profiles, profileOwners);

  /* Local validation covers only what the panel can know without asking. The
   * daemon remains authoritative — these exist to avoid a round trip for a
   * mistake that is obvious here, not to duplicate its rules. */
  const errors = useMemo(() => {
    const e: Partial<Record<keyof PeerDraft, string>> = {};
    if (isNew) {
      const name = draft.name.trim();
      const nodeID = draft.node_id.trim();
      if (!name) e.name = t('peers.err.name');
      else if (all.some((p) => p.name === name)) {
        e.name = t('peers.err.nameTaken');
      }
      if (!nodeID) {
        e.node_id = t('peers.err.nodeId');
      } else if (all.some((p) => p.node_id === nodeID)) {
        e.node_id = t('peers.err.nodeIdTaken');
      } else if (nodeID === name || all.some((p) => p.name === nodeID)) {
        e.node_id = t('peers.err.nodeIdCollides');
      }
      /* `FindPeer` matches on NAME OR NODE ID (config.go:381-388), so a name
       * that collides with another peer's node id is refused too. Checking only
       * names let that through to a round trip. */
      if (name && all.some((p) => p.node_id === name)) {
        e.name = t('peers.err.nameIsNodeId');
      }
    }
    /* A peer this node may dial has to have somewhere to dial. `validatePeers`
     * refuses an outbound or bidirectional peer with no address at all, so a
     * field labelled "optional" was inviting a command the daemon rejects. */
    if (dialable && !draft.addr.trim()) {
      e.addr = t('peers.err.addr');
    }
    if (losesInboundPermission && hasNodeEgressGrant === null) {
      e.direction = t('peers.err.grantsNotRead');
    }
    Object.assign(e, peerProfileErrors(draft.xray_profile_id, profiles, profileRequired, t));
    if (profileRequired && !e.xray_profile_id && selectedProfileOwner) {
      e.xray_profile_id = t('peers.err.profileAssigned', { owner: selectedProfileOwner });
    }
    return e;
  }, [draft, all, dialable, isNew, profiles, profileRequired, selectedProfileOwner, losesInboundPermission, hasNodeEgressGrant, t]);

  const valid = Object.values(errors).every((message) => message === undefined);

  const profileOptions = useMemo(
    () => {
      const options: SelectOption[] = [
        ...(!profileRequired ? [{ value: '', label: t('peers.form.none') }] : []),
        ...vlessProfiles.map((p) => {
          const owner = peerProfileOwner(p.id, profiles, profileOwners);
          return {
            value: p.id,
            label: p.id,
            /* The equality-only group comes from the daemon; key material is
             * never available to this panel. */
            description: owner ? t('peers.form.vlessAssigned', { owner }) : 'VLESS',
            disabled: profileRequired && owner !== undefined,
          };
        }),
      ];
      const selected = draft.xray_profile_id.trim();
      if (selected && !vlessProfiles.some((profile) => profile.id === selected)) {
        const configured = profiles?.find((profile) => profile.id === selected);
        options.push({
          value: selected,
          label: profiles === null ? t('peers.form.currentNotRead', { id: selected })
            : configured ? t('peers.form.currentIncompatible', { id: selected, kind: configured.kind })
            : t('peers.form.currentUndefined', { id: selected }),
          description: t('peers.form.currentHelp'),
          disabled: true,
        });
      }
      return options;
    },
    [draft.xray_profile_id, profileOwners, profileRequired, profiles, vlessProfiles, t],
  );

  const submission = useMemo(() => {
    if (isNew) {
      return {
        changed: true,
        revokesNodeEgressGrant: false,
        operation: mutations.peerCreate({
          name: draft.name.trim(),
          nodeId: draft.node_id.trim(),
          addr: draft.addr.trim() || undefined,
          direction: draft.direction,
          xrayProfileId: draft.xray_profile_id.trim() || undefined,
          nestedEnabled: draft.nested_enabled,
        }),
      };
    }

    // A patch: only fields that actually differ from what was read.
    const before = toDraft(peer);
    const patch: PeerPatchInput = {};
    if (draft.addr !== before.addr) patch.addr = draft.addr;
    if (draft.direction !== before.direction) patch.direction = draft.direction;
    if (draft.xray_profile_id !== before.xray_profile_id) {
      patch.xrayProfileId = draft.xray_profile_id;
    }
    if (draft.nested_enabled !== before.nested_enabled) {
      patch.nestedEnabled = draft.nested_enabled;
    }
    const revokesNodeEgressGrant = losesInboundPermission && hasNodeEgressGrant === true;
    if (revokesNodeEgressGrant) patch.revokeNodeEgressGrant = true;
    return {
      changed: Object.keys(patch).length > 0,
      revokesNodeEgressGrant,
      operation: mutations.peerUpdate(peer!.name, patch),
    };
  }, [draft, isNew, peer, losesInboundPermission, hasNodeEgressGrant]);

  const unchanged = !submission.changed;

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!valid || unchanged) return;
        onSubmit(
          submission.operation,
          isNew
            ? t('peers.form.addNamed', { name: draft.name.trim() })
            : submission.revokesNodeEgressGrant
              ? t('peers.form.updateRevokeNamed', { name: peer!.name })
              : t('peers.form.updateNamed', { name: peer!.name }),
          submission.revokesNodeEgressGrant,
        );
      }}
      style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}
    >
      <FormGrid columns={2} minColumnWidth="14rem">
        <Field
          label={t('peers.detail.name')}
          required={isNew}
          error={touched.name ? errors.name : undefined}
          description={
            isNew
              ? undefined
              : t('peers.form.fixed')
          }
        >
          <Input
            value={draft.name}
            onChange={(e) => set('name', e.currentTarget.value)}
            /* Read-only on edit rather than offered and silently ignored. */
            disabled={!isNew}
            placeholder="fra"
            autoComplete="off"
          />
        </Field>

        <Field
          label={t('peers.col.nodeId')}
          required={isNew}
          error={touched.node_id ? errors.node_id : undefined}
          description={
            isNew
              ? t('peers.form.nodeIdHelp')
              : t('peers.form.fixed')
          }
        >
          <Input
            value={draft.node_id}
            onChange={(e) => set('node_id', e.currentTarget.value)}
            /* `peer set` declares no `--node-id`, so it cannot be changed. */
            disabled={!isNew}
            placeholder={isNew ? 'peer-node-id' : undefined}
            required={isNew}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>

        <FormGridItem span="full">
          <Field
            label={t('peers.col.address')}
            required={draft.direction !== 'inbound'}
            optional={draft.direction === 'inbound'}
            error={touched.addr || touched.direction ? errors.addr : undefined}
            description={
              draft.direction === 'inbound'
                ? t('peers.form.addrOptional')
                : undefined
            }
          >
            <AddressInput
              accept={['hostport']}
              value={draft.addr}
              onChange={(v) => set('addr', v)}
              placeholder="198.51.100.7:443"
            />
          </Field>
        </FormGridItem>

        <FormGridItem span="full">
          <Field
            label={t('peers.col.mayDial')}
            group
            error={touched.direction ? errors.direction : undefined}
          >
            <SegmentedControl
              label={t('peers.col.mayDial')}
              value={draft.direction}
              onValueChange={(v) => set('direction', v as Direction)}
              items={[
                { value: 'outbound', children: t('peers.dial.outbound') },
                { value: 'inbound', children: t('peers.dial.inbound') },
                { value: 'bidirectional', children: t('peers.dial.bidirectional') },
              ]}
            />
          </Field>
        </FormGridItem>

        <FormGridItem span="full">
          <Field
            label={t('peers.form.profile')}
            required={profileRequired}
            optional={!profileRequired}
            error={touched.xray_profile_id || touched.direction ? errors.xray_profile_id : undefined}
            description={
              !profileRequired
                ? t('peers.form.profileOptional')
                : draft.direction === 'inbound'
                  ? t('peers.form.profileInbound')
                  : draft.direction === 'bidirectional'
                    ? t('peers.form.profileBidirectional')
                    : undefined
            }
          >
            <Combobox
              options={profileOptions}
              value={draft.xray_profile_id || ''}
              onChange={(v) => set('xray_profile_id', v ?? '')}
              placeholder={profileRequired ? t('peers.form.selectProfile') : t('peers.form.none')}
              emptyLabel={t('peers.form.noProfiles')}
              disabled={profiles === null}
              invalid={Boolean(
                (touched.xray_profile_id || touched.direction) && errors.xray_profile_id,
              )}
              aria-label={t('peers.form.profile')}
              fullWidth
            />
          </Field>
        </FormGridItem>

        {!profileRequired && selectedProfileOwner && (
          <FormGridItem span="full">
            <InlineMessage variant="warning">
              {t('peers.form.profileShared', { owner: selectedProfileOwner })}
            </InlineMessage>
          </FormGridItem>
        )}

        <FormGridItem span="full">
          <Switch
            checked={draft.nested_enabled}
            onCheckedChange={(v) => set('nested_enabled', v)}
            description={t('peers.form.nestedHelp')}
          >
            {t('peers.form.nested')}
          </Switch>
        </FormGridItem>
      </FormGrid>

      <FormActions align="end" divider>
        <Button type="button" variant="subtle" onClick={onCancel}>
          {t('peers.form.cancel')}
        </Button>
        <Button type="submit" variant="primary" disabled={!valid || unchanged}>
          {t('peers.form.review')}
        </Button>
      </FormActions>
    </form>
  );
}
