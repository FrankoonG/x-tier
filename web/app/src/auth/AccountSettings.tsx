import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  Button, Disclosure, Field, FormActions, InlineMessage, Input, PasswordInput, setNativeInputValue,
} from '@stratum/ui';
import { readAccount, updateAccount } from '../api/session.ts';
import { accountFailureMessage } from './sessionFailure.ts';
import { passwordError, usernameError } from './accountValidation.ts';
import { isHTTPS } from './secureTransport.ts';
import { SecureConnectionRequired } from './SecureConnectionRequired.tsx';

/** Independent of daemon revisions: saving an account ends every web session. */
export function AccountSettings() {
  const usernameRef = useRef<HTMLInputElement | null>(null);
  const currentRef = useRef<HTMLInputElement | null>(null);
  const passwordRef = useRef<HTMLInputElement | null>(null);
  const confirmRef = useRef<HTMLInputElement | null>(null);
  const requestRef = useRef<AbortController | null>(null);
  const submittingRef = useRef(false);
  const liveRef = useRef(true);
  const [open, setOpen] = useState(false);
  const [username, setUsername] = useState('');
  const [accountReady, setAccountReady] = useState(false);
  const [reading, setReading] = useState(false);
  const [readFailure, setReadFailure] = useState<string | null>(null);
  const [readRetry, setReadRetry] = useState(0);
  const [pending, setPending] = useState(false);
  const [hasNewPassword, setHasNewPassword] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [fields, setFields] = useState<{ username?: string; current?: string; password?: string; confirm?: string }>({});
  const [blockedUntil, setBlockedUntil] = useState<number | null>(null);
  const [clock, setClock] = useState(() => Date.now());
  const wait = blockedUntil === null ? 0 : Math.max(0, Math.ceil((blockedUntil - clock) / 1000));

  useEffect(() => {
    liveRef.current = true;
    return () => { liveRef.current = false; requestRef.current?.abort(); };
  }, []);
  useEffect(() => {
    if (!open || !isHTTPS()) return undefined;
    let live = true;
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 15_000);
    setAccountReady(false);
    setReading(true);
    setReadFailure(null);
    void readAccount(controller.signal).then((outcome) => {
      if (!live) return;
      setReading(false);
      if (outcome.kind === 'ready') {
        setUsername(outcome.username);
        setAccountReady(true);
      } else {
        setReadFailure(outcome.kind === 'superseded'
          ? 'The session changed. Read the account again.' : accountFailureMessage(outcome));
      }
    }).finally(() => window.clearTimeout(timeout));
    return () => { live = false; controller.abort(); window.clearTimeout(timeout); };
  }, [open, readRetry]);
  useEffect(() => {
    if (blockedUntil === null) return undefined;
    const timer = window.setInterval(() => {
      const now = Date.now();
      setClock(now);
      if (now >= blockedUntil) setBlockedUntil(null);
    }, 250);
    return () => window.clearInterval(timer);
  }, [blockedUntil]);

  function clearPasswords() {
    for (const ref of [currentRef, passwordRef, confirmRef]) {
      if (ref.current) setNativeInputValue(ref.current, '');
    }
    setHasNewPassword(false);
  }

  function close() {
    if (submittingRef.current) return;
    clearPasswords();
    setFields({});
    setMessage(null);
    setAccountReady(false);
    setOpen(false);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isHTTPS() || submittingRef.current || wait > 0 || !accountReady) return;
    let currentPassword = currentRef.current?.value ?? '';
    let newPassword = passwordRef.current?.value ?? '';
    const errors = {
      username: usernameError(username) ?? undefined,
      current: currentPassword ? undefined : 'Enter your current password.',
      password: newPassword ? passwordError(newPassword) ?? undefined : undefined,
      confirm: newPassword && newPassword !== confirmRef.current?.value ? 'The passwords do not match.' : undefined,
    };
    setFields(errors);
    if (errors.username || errors.current || errors.password || errors.confirm) {
      (errors.username ? usernameRef : errors.current ? currentRef : errors.password ? passwordRef : confirmRef).current?.focus();
      return;
    }
    submittingRef.current = true;
    setPending(true);
    setMessage(null);
    const controller = new AbortController();
    requestRef.current = controller;
    const timeout = window.setTimeout(() => controller.abort(), 15_000);
    try {
      const outcome = await updateAccount({
        username, current_password: currentPassword, password: newPassword || currentPassword,
      }, controller.signal);
      if (!liveRef.current || outcome.kind === 'saved') return;
      if (outcome.kind === 'rejected') {
        setFields({ current: outcome.detail });
      } else {
        setMessage(outcome.kind === 'superseded'
          ? 'The session changed. Sign in again before changing your account.'
          : accountFailureMessage(outcome));
        if (outcome.kind === 'rate_limited' && outcome.retryAfterSeconds !== null) {
          setClock(Date.now());
          setBlockedUntil(Date.now() + outcome.retryAfterSeconds * 1000);
        }
      }
    } catch {
      if (liveRef.current) setMessage('No response received. The account may have changed; sign in again to check.');
    } finally {
      currentPassword = '';
      newPassword = '';
      window.clearTimeout(timeout);
      requestRef.current = null;
      submittingRef.current = false;
      if (liveRef.current) { clearPasswords(); setPending(false); }
    }
  }

  if (!isHTTPS()) return <SecureConnectionRequired />;

  return (
    <Disclosure title="Panel account" description="Change your sign-in username or password."
      variant="contained" headingLevel={2} open={open}
      onOpenChange={(next) => {
        if (next) { setAccountReady(false); setUsername(''); setOpen(true); }
        else close();
      }} unmountOnClose>
      <form onSubmit={submit} noValidate
        style={{ display: 'grid', gap: 'var(--stratum-space-8)', maxInlineSize: '30rem' }}>
        {reading && <InlineMessage variant="info">Reading account…</InlineMessage>}
        {readFailure && (
          <InlineMessage variant="warning">
            {readFailure}{' '}
            <Button type="button" size="xs" variant="ghost" onClick={() => setReadRetry((value) => value + 1)}>Try again</Button>
          </InlineMessage>
        )}
        <Field label="Username" required error={fields.username}>
          <Input ref={usernameRef} name="username" autoComplete="username" autoCapitalize="none"
            value={username} onValueChange={setUsername} spellCheck={false} maxLength={64}
            fullWidth readOnly={pending || !accountReady} invalid={Boolean(fields.username)} />
        </Field>
        <Field label="Current password" required error={fields.current}>
          <PasswordInput ref={currentRef} name="current-password" autoComplete="current-password"
            fullWidth readOnly={pending} invalid={Boolean(fields.current)} />
        </Field>
        <Field label="New password" description="Leave blank to keep your current password. Otherwise use 12–72 UTF-8 bytes."
          error={fields.password}>
          <PasswordInput ref={passwordRef} name="new-password" autoComplete="new-password"
            fullWidth readOnly={pending} invalid={Boolean(fields.password)}
            onValueChange={(value) => setHasNewPassword(value.length > 0)} />
        </Field>
        {hasNewPassword && (
          <Field label="Confirm new password" required error={fields.confirm}>
            <PasswordInput ref={confirmRef} name="confirm-new-password" autoComplete="new-password"
              fullWidth readOnly={pending} invalid={Boolean(fields.confirm)} />
          </Field>
        )}
        <InlineMessage variant="info">Saving signs out every browser session, including this one.</InlineMessage>
        {message && <InlineMessage variant="warning">{message}</InlineMessage>}
        {wait > 0 && <InlineMessage variant="warning">Try again in {wait} seconds.</InlineMessage>}
        <FormActions align="end">
          <Button type="button" variant="subtle" onClick={close} disabled={pending}>Cancel</Button>
          <Button type="submit" variant="primary" loading={pending} disabled={wait > 0 || !accountReady}>Save account</Button>
        </FormActions>
      </form>
    </Disclosure>
  );
}
