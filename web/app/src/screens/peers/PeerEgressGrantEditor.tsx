import { useId, useMemo, useState } from 'react';
import {
  AddressList,
  Badge,
  Button,
  Code,
  Field,
  FormActions,
  FormGrid,
  FormGridItem,
  IconShield,
  IconTrash,
  InlineMessage,
  PortRangeInput,
  formatPortRanges,
} from '@stratum/ui';
import type {
  AddressEntry,
  AddressListValidity,
  PortRange,
  PortRangeValidation,
} from '@stratum/ui';
import type { NodeEgressGrant, PeerConfig } from '../../api/types';
import type { MutationSpec } from '../../components/MutationDialog';
import {
  nodeEgressGrantEditorMode,
  nodeEgressGrantPutOperation,
  nodeEgressGrantRevokeOperation,
} from './nodeEgressGrantEditor';
import { useT } from '../../i18n';

export interface PeerEgressGrantEditorProps {
  peer: PeerConfig;
  grant: NodeEgressGrant | null;
  revision: number;
  current: boolean;
  onReview: (spec: MutationSpec) => void;
}

const EMPTY_VALIDITY: AddressListValidity = {
  valid: true,
  invalidIds: [],
  emptyIds: [],
  duplicateIds: [],
};

function entries(prefix: string, values: readonly string[]): AddressEntry[] {
  return values.map((value, index) => ({ id: `${prefix}-${index}`, value }));
}

function enabledValues(values: readonly AddressEntry[]): string[] {
  return values
    .filter((entry) => entry.enabled !== false)
    .map((entry) => entry.value.trim());
}

function listIsValid(validity: AddressListValidity): boolean {
  return validity.valid && validity.duplicateIds.length === 0;
}

function sameGrant(left: NodeEgressGrant, right: NodeEgressGrant | null): boolean {
  return right !== null && JSON.stringify(left) === JSON.stringify(right);
}

export function PeerEgressGrantEditor({
  peer,
  grant,
  revision,
  current,
  onReview,
}: PeerEgressGrantEditorProps) {
  const id = useId().replaceAll(':', '');
  const { t, tx } = useT();
  const [baseRevision] = useState(revision);
  const [publicCIDRs, setPublicCIDRs] = useState<AddressEntry[]>(() =>
    entries(`${id}-public`, grant?.allow_cidrs ?? []));
  const [privateCIDRs, setPrivateCIDRs] = useState<AddressEntry[]>(() =>
    entries(`${id}-private`, grant?.allow_private_cidrs ?? []));
  const [denyCIDRs, setDenyCIDRs] = useState<AddressEntry[]>(() =>
    entries(`${id}-deny`, grant?.deny_cidrs ?? []));
  const [publicValidity, setPublicValidity] = useState(EMPTY_VALIDITY);
  const [privateValidity, setPrivateValidity] = useState(EMPTY_VALIDITY);
  const [denyValidity, setDenyValidity] = useState(EMPTY_VALIDITY);
  const [portsText, setPortsText] = useState(() => formatPortRanges(
    (grant?.allow_ports ?? []).map((range) => ({ start: range.from, end: range.to })),
  ));
  const [ports, setPorts] = useState<PortRange[]>(() =>
    (grant?.allow_ports ?? []).map((range) => ({ start: range.from, end: range.to })));
  const [portsValid, setPortsValid] = useState(grant !== null && grant.allow_ports.length > 0);

  const replacement = useMemo<NodeEgressGrant>(() => ({
    source_node_id: peer.node_id,
    network: 'tcp',
    allow_cidrs: enabledValues(publicCIDRs),
    allow_private_cidrs: enabledValues(privateCIDRs),
    deny_cidrs: enabledValues(denyCIDRs),
    allow_ports: ports.map((range) => ({ from: range.start, to: range.end })),
  }), [peer.node_id, publicCIDRs, privateCIDRs, denyCIDRs, ports]);

  const hasAllowedNetwork = replacement.allow_cidrs.length > 0
    || replacement.allow_private_cidrs.length > 0;
  const valid = hasAllowedNetwork
    && listIsValid(publicValidity)
    && listIsValid(privateValidity)
    && listIsValid(denyValidity)
    && portsValid
    && replacement.allow_ports.length > 0;
  const unchanged = sameGrant(replacement, grant);
  const stale = !current || revision !== baseRevision;
  const mode = nodeEgressGrantEditorMode(peer, grant);

  const reviewReplacement = () => onReview({
    operation: nodeEgressGrantPutOperation(peer, replacement),
    expectedRevision: baseRevision,
    title: t(mode === 'replace' ? 'peers.grant.replaceNamed' : 'peers.grant.createNamed', { name: peer.name }),
    description: t('peers.grant.replaceHelp', { nodeId: peer.node_id }),
    confirmLabel: mode === 'replace' ? t('peers.grant.replace') : t('peers.grant.create'),
  });

  return (
    <section aria-labelledby={`${id}-heading`} style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
      <div
        style={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 'var(--stratum-space-4)',
          flexWrap: 'wrap',
        }}
      >
        <div style={{ display: 'grid', gap: 'var(--stratum-space-2)', minInlineSize: 0 }}>
          <h2 id={`${id}-heading`} style={{ margin: 0, fontSize: 'var(--stratum-text-md)' }}>
            {t('peers.col.egress')}
          </h2>
          <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>
            {t('peers.grant.description')}
          </span>
        </div>
        <Badge variant={grant ? 'success' : 'neutral'} size="sm" icon={<IconShield />}>
          {grant ? t('peers.egress.granted') : t('peers.egress.defaultDeny')}
        </Badge>
      </div>

      <InlineMessage variant="info" size="sm">
        {tx('peers.grant.sourceNote', { nodeId: <Code>{peer.node_id}</Code> })}
      </InlineMessage>

      {stale && (
        <InlineMessage variant="warning" size="sm">
          {t('peers.grant.stale', { revision: baseRevision })}
        </InlineMessage>
      )}

      <FormGrid columns={2} minColumnWidth="15rem">
        <FormGridItem span="full">
          <Field
            label={t('peers.grant.public')}
            optional
            description={t('peers.grant.publicHelp')}
          >
            <AddressList
              entries={publicCIDRs}
              onChange={setPublicCIDRs}
              onValidityChange={setPublicValidity}
              accept={['cidr4', 'cidr6']}
              minEntries={0}
              reorderable={false}
              normalizeOnBlur
              label={t('peers.grant.public')}
              labelAdd={t('peers.grant.addPublic')}
              placeholder="8.8.8.0/24"
              size="sm"
            />
          </Field>
        </FormGridItem>

        <FormGridItem span="full">
          <Field
            label={t('peers.grant.private')}
            optional
            description={t('peers.grant.privateHelp')}
          >
            <AddressList
              entries={privateCIDRs}
              onChange={setPrivateCIDRs}
              onValidityChange={setPrivateValidity}
              accept={['cidr4', 'cidr6']}
              minEntries={0}
              reorderable={false}
              normalizeOnBlur
              label={t('peers.grant.private')}
              labelAdd={t('peers.grant.addPrivate')}
              placeholder="10.0.0.0/8"
              size="sm"
            />
          </Field>
        </FormGridItem>

        <FormGridItem span="full">
          <Field
            label={t('peers.grant.deny')}
            optional
            description={t('peers.grant.denyHelp')}
          >
            <AddressList
              entries={denyCIDRs}
              onChange={setDenyCIDRs}
              onValidityChange={setDenyValidity}
              accept={['cidr4', 'cidr6']}
              minEntries={0}
              reorderable={false}
              normalizeOnBlur
              label={t('peers.grant.deny')}
              labelAdd={t('peers.grant.addDeny')}
              placeholder="8.8.8.8/32"
              size="sm"
            />
          </Field>
        </FormGridItem>

        <FormGridItem span="full">
          <Field
            label={t('peers.grant.ports')}
            required
            description={t('peers.grant.portsHelp')}
          >
            <PortRangeInput
              value={portsText}
              onChange={setPortsText}
              onRangesChange={setPorts}
              onValidChange={(validation: PortRangeValidation) => setPortsValid(validation.valid)}
              required
              size="sm"
              placeholder="443, 8000-8099"
              aria-label={t('peers.grant.ports')}
            />
          </Field>
        </FormGridItem>
      </FormGrid>

      {!hasAllowedNetwork && (
        <InlineMessage variant="warning" size="sm">
          {t('peers.grant.needNetwork')}
        </InlineMessage>
      )}

      <FormActions align="end" divider>
        {grant && (
          <Button
            type="button"
            variant="danger"
            icon={<IconTrash />}
            onClick={() => onReview({
              operation: nodeEgressGrantRevokeOperation(peer),
              expectedRevision: baseRevision,
              title: t('peers.grant.revokeNamed', { name: peer.name }),
              description: t('peers.grant.revokeHelp'),
              confirmLabel: t('peers.grant.revokeConfirm'),
              destructive: true,
            })}
            disabled={stale}
          >
            {t('peers.grant.revoke')}
          </Button>
        )}
        <Button
          type="button"
          variant="primary"
          disabled={!valid || unchanged || stale}
          onClick={reviewReplacement}
        >
          {t('peers.grant.review')}
        </Button>
      </FormActions>
    </section>
  );
}
