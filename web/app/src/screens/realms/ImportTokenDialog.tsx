/* ===========================================================================
 * IMPORT A TOKEN (16 §3.8)
 *
 * Someone gave this operator a join token. Two steps in one dialog:
 *
 *   1  PASTE    the shape is checked here; then the daemon reads the token,
 *               contacts a member it names and previews the join (`dry_run`,
 *               no password needed). The preview says which realm, how big,
 *               whether it is a top realm, and that holding the token is
 *               being a member.
 *   2  CONFIRM  what joining means (trusting every member, 10 §2.3), the Web
 *               password again (the join route needs a recent one, 11 §13.2),
 *               then the usual review and apply.
 *
 * Adopting a top realm under one of this node's realms uses the same token
 * and arrives with realm trees (M3); until then the purpose is join.
 *
 * The token lives in this component's state only. It is not put in the
 * address, in storage, or in any table preference, and it is dropped when the
 * dialog closes or the join is applied.
 * ======================================================================== */
import { useState } from 'react';
import {
  Banner, Button, DescriptionList, Dialog, Field, FormActions, InlineMessage, PasswordInput, StateMatrix, Steps, Textarea,
} from '@stratum/ui';
import { confirmPassword, normaliseToken, realmMutations, type RealmChange } from '../../api/realms';
import type { MutationResponse } from '../../api/types';
import { describeFailure, type FailureView } from '../../api/errors';
import { useControl } from '../../state/store';
import { MutationDialog, useMutationDialog } from '../../components/MutationDialog';
import { FailureNotice } from '../../components/FailureNotice';
import { Word } from '../../components/Word';
import { useT } from '../../i18n';
import { RealmChangeSummary, realmChangeOf } from './RealmChangeSummary';
import { shortRealmId } from './realmView';

interface Props {
  open: boolean;
  onClose: () => void;
  /** The joined realm, or null when the outcome is not known. */
  onJoined: (realmId: string | null) => void;
}

export function ImportTokenDialog({ open, onClose, onJoined }: Props) {
  const { t } = useT();
  const { mutate } = useControl();
  const mutation = useMutationDialog();
  const [step, setStep] = useState(0);
  const [text, setText] = useState('');
  const [shapeError, setShapeError] = useState(false);
  const [checking, setChecking] = useState(false);
  const [preview, setPreview] = useState<RealmChange | null>(null);
  const [failure, setFailure] = useState<FailureView | null>(null);
  const [password, setPassword] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [passwordFailure, setPasswordFailure] = useState<FailureView | null>(null);

  const reset = () => {
    setStep(0); setText(''); setShapeError(false); setChecking(false); setPreview(null); setFailure(null);
    setPassword(''); setConfirming(false); setPasswordFailure(null);
  };
  const close = () => { reset(); onClose(); };

  const check = async () => {
    const { token, ok } = normaliseToken(text);
    setFailure(null);
    setPreview(null);
    if (!ok) { setShapeError(true); return; }
    setShapeError(false);
    setChecking(true);
    try {
      const response = await mutate<MutationResponse<RealmChange>>(realmMutations.join(token), { dryRun: true });
      setPreview(realmChangeOf(response));
    } catch (error) {
      setFailure(describeFailure(error));
    } finally {
      setChecking(false);
    }
  };

  const review = async () => {
    const { token, ok } = normaliseToken(text);
    if (!ok || !password) return;
    setConfirming(true);
    setPasswordFailure(null);
    try {
      await confirmPassword(password);
      setPassword('');
      // The daemon previewed this join in step 1, by contacting a member the
      // token names. The review shows that answer rather than asking again:
      // a member answers one preview per joiner every few seconds, so a
      // second one at once would be refused.
      const checked = { result: preview };
      mutation.open({ revisionScope: 'realm',
        operation: realmMutations.join(token),
        title: t('realm.joinNamed', { name: preview?.join?.name ?? preview?.name ?? '' }),
        description: t('realm.joinReview'),
        confirmLabel: t('realm.join'),
        preview: 'none',
        unpreviewedNotice: t('realm.joinChecked'),
        summarise: () => <RealmChangeSummary payload={checked} />,
      });
    } catch (error) {
      setPasswordFailure(describeFailure(error));
    } finally {
      setConfirming(false);
    }
  };

  const join = preview?.join;
  const facts = join ? [
    { key: 'realm', label: t('realm.field.name'), value: join.name },
    { key: 'id', label: t('realm.field.id'), value: shortRealmId(join.realm_id) },
    { key: 'members', label: t('realm.col.members'), value: String(join.members) },
    { key: 'top', label: t('realm.field.topLevel'), value: t(join.parent ? 'realm.no' : 'realm.yes') },
  ] : [];
  const checks = join ? [
    { key: 'tree', label: t('realm.check.tree'), value: <Word>{t('realm.check.passed')}</Word>, status: 'ok' as const },
    { key: 'limit', label: t('realm.check.limit'), value: <Word>{t('realm.check.passed')}</Word>, status: 'ok' as const },
    { key: 'current', label: t('realm.check.current'), value: <Word>{t('realm.check.passed')}</Word>, status: 'ok' as const },
  ] : [];

  return (
    <>
      <Dialog open={open && mutation.spec === null} onOpenChange={(next) => !next && close()} size="lg"
        title={t('realm.import')} description={t('realm.importDescription')}
        footer={<FormActions>
          <Button type="button" variant="subtle" onClick={close}>{t('realm.cancel')}</Button>
          {step === 1 && <Button type="button" variant="default" onClick={() => { setStep(0); setPassword(''); setPasswordFailure(null); }}>{t('realm.back')}</Button>}
          {step === 0 && !join && <Button type="button" variant="primary" loading={checking} onClick={() => void check()}>{t('realm.checkToken')}</Button>}
          {step === 0 && join && <Button type="button" variant="primary" onClick={() => setStep(1)}>{t('realm.next')}</Button>}
          {step === 1 && <Button type="button" variant="primary" loading={confirming} disabled={!password}
            onClick={() => void review()}>{t('realm.review')}</Button>}
        </FormActions>}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <Steps size="sm" activeStep={step} label={t('realm.import')} steps={[
            { id: 'paste', label: t('realm.step.paste') },
            { id: 'confirm', label: t('realm.step.confirm') },
          ]} />
          {step === 0 && <>
            <Field label={t('realm.field.token')} description={t('realm.field.tokenHelp')}
              error={shapeError ? t('realm.tokenShape') : undefined}>
              <Textarea monospace fullWidth minRows={4} maxRows={8} value={text} spellCheck={false} autoComplete="off" autoCorrect="off"
                autoCapitalize="off" placeholder="XTJ1-…" onValueChange={(value) => { setText(value); setPreview(null); setFailure(null); setShapeError(false); }} />
            </Field>
            {failure && <FailureNotice failure={failure} />}
            {join && <>
              <DescriptionList layout="inline" labelWidth="10rem" items={facts} />
              <StateMatrix layout="stack" size="sm" label={t('realm.preview')} dimensions={checks} />
              <InlineMessage variant="warning">{t('realm.effect.tokenGrantsMembership')}</InlineMessage>
            </>}
          </>}
          {step === 1 && join && <>
            <Banner variant="warning" title={t('realm.joinTitle', { name: join.name })}>
              {t('realm.effect.trustEveryMember')}
            </Banner>
            <Field label={t('realm.field.password')} description={t('realm.field.passwordJoin')} error={passwordFailure ? passwordFailure.title : undefined}>
              <PasswordInput value={password} fullWidth autoComplete="current-password" autoFocus
                onChange={(event) => setPassword(event.currentTarget.value)}
                onKeyDown={(event) => { if (event.key === 'Enter' && password) { event.preventDefault(); void review(); } }} />
            </Field>
            {passwordFailure && passwordFailure.code !== 'webbridge.credential_invalid' && <FailureNotice failure={passwordFailure} variant="inline" />}
          </>}
        </div>
      </Dialog>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') { reset(); onJoined(null); }
      }} onApplied={(result) => {
        const id = realmChangeOf(result)?.realm_id ?? null;
        mutation.close();
        reset();
        onJoined(id);
      }} />
    </>
  );
}
