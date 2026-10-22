/* Where a bookmark into the retired peer mesh lands (#/peers, #/addressBook,
 * #/nodeSecurity, #/forwarding). Saying so is better than silently showing the
 * overview: the operator learns the page is gone, not that the link is broken. */
import { EmptyState, PageHeader, Screen } from '@stratum/ui';
import { useT } from '../i18n';

export function Retired() {
  const { t } = useT();
  return (
    <Screen header={<PageHeader title={t('retired.title')} description={t('retired.description')} />}>
      <EmptyState headingLevel={2} title={t('retired.empty')} description={t('retired.emptyBody')} />
    </Screen>
  );
}
