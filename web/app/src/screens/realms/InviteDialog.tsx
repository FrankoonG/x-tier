/* ===========================================================================
 * INVITE: HAND OUT THE JOIN TOKEN (16 §3.9)
 *
 *   1  the Web password again: the token route needs a recent one
 *      (11 §13.2), so a stolen session alone cannot carry the realm key away;
 *   2  the token, as text and as a QR code, with what it means: holding it is
 *      membership, it does not expire and is not single-use, it stays valid
 *      until the next rotation (11 §11.1).
 *
 * The token is shown once. It lives in this component's state only and is
 * dropped when the dialog closes; to use it again, generate it again.
 * ======================================================================== */
import { useState } from 'react';
import { Banner, Button, Dialog, Field, FormActions, PasswordInput, Row, Snippet, Steps } from '@stratum/ui';
import { confirmPassword, exportToken, type ExportedToken } from '../../api/realms';
import { describeFailure, type FailureView } from '../../api/errors';
import { FailureNotice } from '../../components/FailureNotice';
import { QrCode } from '../../components/QrCode';
import { useT } from '../../i18n';

export function InviteDialog({ open, realmId, realmName, onClose }: { open: boolean; realmId: string; realmName: string; onClose: () => void }) {
  const { t } = useT();
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<FailureView | null>(null);
  const [token, setToken] = useState<ExportedToken | null>(null);

  const close = () => { setPassword(''); setBusy(false); setFailure(null); setToken(null); onClose(); };

  const generate = async () => {
    if (!password) return;
    setBusy(true);
    setFailure(null);
    try {
      await confirmPassword(password);
      setPassword('');
      setToken(await exportToken(realmId));
    } catch (error) {
      setFailure(describeFailure(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()} size={token ? 'lg' : 'md'}
      title={t('realm.inviteNamed', { name: realmName })} description={t('realm.inviteDescription')}
      footer={<FormActions>
        {token
          ? <Button type="button" variant="primary" onClick={close}>{t('realm.done')}</Button>
          : <>
            <Button type="button" variant="subtle" onClick={close}>{t('realm.cancel')}</Button>
            <Button type="button" variant="primary" loading={busy} disabled={!password} onClick={() => void generate()}>{t('realm.generateToken')}</Button>
          </>}
      </FormActions>}>
      <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
        <Steps size="sm" activeStep={token ? 1 : 0} label={t('realm.invite')} steps={[
          { id: 'password', label: t('realm.step.password') },
          { id: 'token', label: t('realm.step.token') },
        ]} />
        {!token && <>
          <Field label={t('realm.field.password')} description={t('realm.field.passwordToken')}
            error={failure?.code === 'webbridge.credential_invalid' ? failure.title : undefined}>
            <PasswordInput value={password} fullWidth autoComplete="current-password" autoFocus
              onChange={(event) => setPassword(event.currentTarget.value)}
              onKeyDown={(event) => { if (event.key === 'Enter' && password) { event.preventDefault(); void generate(); } }} />
          </Field>
          {failure && failure.code !== 'webbridge.credential_invalid' && <FailureNotice failure={failure} />}
        </>}
        {token && <>
          <Banner variant="warning" title={t('realm.tokenWarningTitle')}>{t('realm.tokenWarning')}</Banner>
          <Row gap="var(--stratum-space-8)" align="flex-start" wrap={false}>
            <div style={{ flex: 1, minInlineSize: 0, display: 'grid', gap: 'var(--stratum-space-4)' }}>
              <Snippet value={token.token} wrap maxHeight={220} copyLabel={t('realm.copyToken')} copiedLabel={t('realm.copied')} />
              <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
                {t('realm.tokenEpoch', { epoch: token.epoch })}
              </span>
            </div>
            <QrCode value={token.token} size={196} label={t('realm.tokenQr')} />
          </Row>
        </>}
      </div>
    </Dialog>
  );
}
