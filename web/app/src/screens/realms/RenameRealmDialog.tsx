/* Rename a realm (16 §3.9): the ⋯ menu's first item. The name is a directory
 * record every member sees; the realm ID and key do not change. */
import { useEffect, useState, type FormEvent } from 'react';
import { Button, Dialog, Field, FormActions, Input } from '@stratum/ui';
import { realmMutations, type RealmSummary } from '../../api/realms';
import { MutationDialog, useMutationDialog } from '../../components/MutationDialog';
import { useT } from '../../i18n';
import { MAX_REALM_NAME_BYTES, realmNameProblem } from './CreateRealmDialog';
import { RealmChangeSummary } from './RealmChangeSummary';

export function RenameRealmDialog({ open, realm, onClose, onRenamed }: { open: boolean; realm: RealmSummary; onClose: () => void; onRenamed: () => void }) {
  const { t } = useT();
  const mutation = useMutationDialog();
  const [name, setName] = useState(realm.name);
  const [touched, setTouched] = useState(false);
  useEffect(() => { if (open) { setName(realm.name); setTouched(false); } }, [open, realm.name]);
  const problem = realmNameProblem(name) ?? (name.trim() === realm.name ? 'unchanged' : null);

  const review = (event: FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (problem) return;
    mutation.open({ revisionScope: 'realm',
      operation: realmMutations.rename(realm.realm_id, name.trim()),
      title: t('realm.renameNamed', { name: realm.name }),
      description: t('realm.renameHelp'),
      confirmLabel: t('realm.rename'),
      summarise: (payload) => <RealmChangeSummary payload={payload} />,
    });
  };

  return (
    <>
      <Dialog open={open && mutation.spec === null} onOpenChange={(next) => !next && onClose()} title={t('realm.renameNamed', { name: realm.name })} size="sm"
        footer={<FormActions>
          <Button type="button" variant="subtle" onClick={onClose}>{t('realm.cancel')}</Button>
          <Button type="submit" form="realm-rename" variant="primary">{t('realm.review')}</Button>
        </FormActions>}>
        <form id="realm-rename" onSubmit={review} noValidate>
          <Field label={t('realm.field.name')} required description={t('realm.field.nameHelp')}
            error={touched && problem ? t(`realm.name.${problem}`) : undefined}>
            <Input value={name} fullWidth autoComplete="off" autoFocus maxLength={MAX_REALM_NAME_BYTES}
              onChange={(event) => setName(event.currentTarget.value)} />
          </Field>
        </form>
      </Dialog>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') onClose();
      }} onApplied={() => { onClose(); onRenamed(); }} />
    </>
  );
}
