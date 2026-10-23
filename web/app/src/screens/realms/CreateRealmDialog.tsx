/* New realm (16 §3.9): a display name, then the review, then the new realm's
 * page. This node becomes its only member. */
import { useState, type FormEvent } from 'react';
import { Button, Dialog, Field, FormActions, Input } from '@stratum/ui';
import { realmMutations, type RealmChange } from '../../api/realms';
import type { MutationResponse } from '../../api/types';
import { MutationDialog, useMutationDialog } from '../../components/MutationDialog';
import { useT } from '../../i18n';
import { RealmChangeSummary } from './RealmChangeSummary';

/** The realm store's display-name limit (realmstate.MaxNameBytes). */
export const MAX_REALM_NAME_BYTES = 128;

export function realmNameProblem(name: string): 'empty' | 'long' | 'control' | null {
  if (!name.trim()) return 'empty';
  if (new TextEncoder().encode(name).length > MAX_REALM_NAME_BYTES) return 'long';
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(name)) return 'control';
  return null;
}

export function CreateRealmDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (realmId: string) => void }) {
  const { t } = useT();
  const mutation = useMutationDialog();
  const [name, setName] = useState('');
  const [touched, setTouched] = useState(false);
  const problem = realmNameProblem(name);
  const close = () => { setName(''); setTouched(false); onClose(); };

  const review = (event: FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (problem) return;
    mutation.open({ revisionScope: 'realm',
      operation: realmMutations.create(name.trim()),
      title: t('realm.createNamed', { name: name.trim() }),
      description: t('realm.createHelp'),
      confirmLabel: t('realm.create'),
      summarise: (payload) => <RealmChangeSummary payload={payload} />,
    });
  };

  return (
    <>
      <Dialog open={open && mutation.spec === null} onOpenChange={(next) => !next && close()} title={t('realm.create')}
        description={t('realm.createDescription')} size="sm"
        footer={<FormActions>
          <Button type="button" variant="subtle" onClick={close}>{t('realm.cancel')}</Button>
          <Button type="submit" form="realm-create" variant="primary">{t('realm.review')}</Button>
        </FormActions>}>
        <form id="realm-create" onSubmit={review} noValidate>
          <Field label={t('realm.field.name')} required description={t('realm.field.nameHelp')}
            error={touched && problem ? t(`realm.name.${problem}`) : undefined}>
            <Input value={name} fullWidth autoComplete="off" autoFocus maxLength={MAX_REALM_NAME_BYTES}
              onChange={(event) => setName(event.currentTarget.value)} />
          </Field>
        </form>
      </Dialog>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') close();
      }} onApplied={(result) => {
        const id = ((result as MutationResponse<RealmChange> | null)?.result)?.realm_id;
        mutation.close();
        close();
        if (id) onCreated(id);
      }} />
    </>
  );
}
