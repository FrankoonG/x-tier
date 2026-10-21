import {
  Badge,
  Button,
  Code,
  Disclosure,
  Drawer,
  IconEdit,
  InlineMessage,
  SectionLabel,
  Separator,
  StateMatrix,
  Tag,
} from '@stratum/ui';
import type { PeerConfig } from '../../api/types';

export interface PeerDetailProps {
  peer: PeerConfig | null;
  onClose: () => void;
  onEdit?: (peer: PeerConfig) => void;
}

const DIRECTION: Record<string, string> = {
  outbound: 'We dial them',
  inbound: 'They dial us',
  bidirectional: 'Either way',
};

export function PeerDetail({ peer, onClose, onEdit }: PeerDetailProps) {
  return (
    <Drawer
      open={peer !== null}
      onOpenChange={(open) => !open && onClose()}
      side="right"
      size="lg"
      title={peer?.name ?? ''}
      footer={peer && onEdit ? (
        <Button variant="primary" icon={<IconEdit />} onClick={() => onEdit(peer)}>
          Edit peer
        </Button>
      ) : undefined}
    >
      {peer && (
        <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <SectionLabel>Configuration</SectionLabel>
          <StateMatrix
            label={`Configuration for ${peer.name}`}
            layout="stack"
            dimensions={[
              { key: 'name', label: 'Name', value: <Code variant="plain">{peer.name}</Code> },
              {
                key: 'node_id',
                label: 'Node ID',
                value: <Code variant="plain">{peer.node_id}</Code>,
              },
              { key: 'display_name', label: 'Display name', value: peer.display_name || 'Not set' },
              { key: 'direction', label: 'May dial', value: DIRECTION[peer.direction] },
              {
                key: 'addr',
                label: 'Address',
                value: peer.addr ? <Code variant="plain">{peer.addr}</Code> : 'Not set',
              },
              ...(peer.gateway_addr !== peer.addr ? [{
                key: 'gateway',
                label: 'Gateway address',
                value: peer.gateway_addr ? <Code variant="plain">{peer.gateway_addr}</Code> : 'Not set',
              }] : []),
              {
                key: 'nested',
                label: 'Transit permission',
                value: peer.nested_enabled ? 'Intermediate hop allowed' : 'Final hop only',
              },
              {
                key: 'profile',
                label: 'Transport profile',
                value: peer.xray_profile_id ? <Tag size="sm">{peer.xray_profile_id}</Tag> : 'Not set',
              },
              {
                key: 'enabled',
                label: 'Administrative state',
                value: <Badge variant="neutral">{peer.enabled ? 'Enabled' : 'Disabled'}</Badge>,
              },
              ...(!peer.enabled ? [{
                key: 'disabled_cause',
                label: 'Disabled reason',
                value: peer.disabled_cause || 'Not recorded',
              }] : []),
              {
                key: 'rendr',
                label: 'rendr capability',
                value: peer.rendr_capable ? 'Declared' : 'Not declared',
              },
            ]}
          />
          <Separator />
          <Disclosure title="Observations" meta={<Badge variant="unknown" size="sm">Not measured</Badge>}>
            <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
              <InlineMessage variant="info" size="sm">
                No peer probe or identity verification has been reported.
              </InlineMessage>
              <StateMatrix
                label={`Observations for ${peer.name}`}
                layout="stack"
                size="sm"
                dimensions={[
                  { key: 'reachable', label: 'Reachability', value: null },
                  { key: 'rendr', label: 'rendr transport', value: null },
                  {
                    key: 'relay',
                    label: 'Transit',
                    value: peer.nested_enabled ? null : 'Not permitted',
                  },
                  { key: 'identity', label: 'Identity verification', value: null },
                ]}
              />
            </div>
          </Disclosure>
        </div>
      )}
    </Drawer>
  );
}
