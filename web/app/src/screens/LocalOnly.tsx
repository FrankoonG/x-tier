/* Where a screen remote control cannot reach lands while another node is
 * managed (16 §2.3): its identity and the panel's certificates belong to the
 * node whose panel this is. Saying so beats showing this node's values under
 * the managed node's name. */
import { EmptyState, PageHeader, Screen } from '@stratum/ui';
import { useTarget } from '../state/target';
import { useT } from '../i18n';

export function LocalOnly() {
  const { t } = useT();
  const { target } = useTarget();
  return (
    <Screen header={<PageHeader title={t('target.localOnly.title')} />}>
      <EmptyState headingLevel={2} title={t('target.localOnly.empty', { name: target?.name ?? '' })} description={t('target.localOnly.help')} />
    </Screen>
  );
}
