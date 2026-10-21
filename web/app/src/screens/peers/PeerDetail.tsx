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
import { useT, type MessageKey } from '../../i18n';

export interface PeerDetailProps {
  peer: PeerConfig | null;
  onClose: () => void;
  onEdit?: (peer: PeerConfig) => void;
}

const DIRECTION: Record<string, MessageKey> = {
  outbound: 'peers.dial.outbound',
  inbound: 'peers.dial.inbound',
  bidirectional: 'peers.dial.bidirectional',
};

export function PeerDetail({ peer, onClose, onEdit }: PeerDetailProps) {
  const { t } = useT();
  const notSet = t('peers.detail.notSet');
  return (
    <Drawer
      open={peer !== null}
      onOpenChange={(open) => !open && onClose()}
      side="right"
      size="lg"
      title={peer?.name ?? ''}
      footer={peer && onEdit ? (
        <Button variant="primary" icon={<IconEdit />} onClick={() => onEdit(peer)}>
          {t('peers.detail.edit')}
        </Button>
      ) : undefined}
    >
      {peer && (
        <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <SectionLabel>{t('peers.detail.configuration')}</SectionLabel>
          <StateMatrix
            label={t('peers.detail.configurationFor', { name: peer.name })}
            layout="stack"
            dimensions={[
              { key: 'name', label: t('peers.detail.name'), value: <Code variant="plain">{peer.name}</Code> },
              {
                key: 'node_id',
                label: t('peers.col.nodeId'),
                value: <Code variant="plain">{peer.node_id}</Code>,
              },
              { key: 'display_name', label: t('peers.detail.displayName'), value: peer.display_name || notSet },
              { key: 'direction', label: t('peers.col.mayDial'), value: DIRECTION[peer.direction] ? t(DIRECTION[peer.direction]!) : peer.direction },
              {
                key: 'addr',
                label: t('peers.col.address'),
                value: peer.addr ? <Code variant="plain">{peer.addr}</Code> : notSet,
              },
              ...(peer.gateway_addr !== peer.addr ? [{
                key: 'gateway',
                label: t('peers.detail.gateway'),
                value: peer.gateway_addr ? <Code variant="plain">{peer.gateway_addr}</Code> : notSet,
              }] : []),
              {
                key: 'nested',
                label: t('peers.detail.transit'),
                value: peer.nested_enabled ? t('peers.detail.hopAllowed') : t('peers.detail.finalHop'),
              },
              {
                key: 'profile',
                label: t('peers.form.profile'),
                value: peer.xray_profile_id ? <Tag size="sm">{peer.xray_profile_id}</Tag> : notSet,
              },
              {
                key: 'enabled',
                label: t('peers.detail.adminState'),
                value: <Badge variant="neutral">{peer.enabled ? t('peers.detail.enabled') : t('peers.detail.disabled')}</Badge>,
              },
              ...(!peer.enabled ? [{
                key: 'disabled_cause',
                label: t('peers.detail.disabledReason'),
                value: peer.disabled_cause || t('peers.detail.notRecorded'),
              }] : []),
              {
                key: 'rendr',
                label: t('peers.detail.rendrCapability'),
                value: peer.rendr_capable ? t('peers.detail.declared') : t('peers.detail.notDeclared'),
              },
            ]}
          />
          <Separator />
          <Disclosure title={t('peers.detail.observations')} meta={<Badge variant="unknown" size="sm">{t('peers.detail.notMeasured')}</Badge>}>
            <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
              <InlineMessage variant="info" size="sm">
                {t('peers.detail.noProbe')}
              </InlineMessage>
              <StateMatrix
                label={t('peers.detail.observationsFor', { name: peer.name })}
                layout="stack"
                size="sm"
                dimensions={[
                  { key: 'reachable', label: t('peers.detail.reachability'), value: null },
                  { key: 'rendr', label: t('peers.detail.rendrTransport'), value: null },
                  {
                    key: 'relay',
                    label: t('peers.col.transit'),
                    value: peer.nested_enabled ? null : t('peers.detail.notPermitted'),
                  },
                  { key: 'identity', label: t('peers.detail.identityVerification'), value: null },
                ]}
              />
            </div>
          </Disclosure>
        </div>
      )}
    </Drawer>
  );
}
