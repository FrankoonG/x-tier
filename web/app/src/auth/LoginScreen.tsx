import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  Button, Card, Code, Disclosure, Field, InlineMessage, Input, Mark, PasswordInput,
  setNativeInputValue,
} from '@stratum/ui';
import { FailureNotice } from '../components/FailureNotice.tsx';
import type { FailureView } from '../api/errors.ts';
import {
  createSession, readAccountStatus, setupAccount,
  type AccountStatus, type AccountSaveOutcome, type LoginOutcome,
} from '../api/session.ts';
import { accountFailureMessage } from './sessionFailure.ts';
import { passwordError, usernameError } from './accountValidation.ts';
import { isHTTPS } from './secureTransport.ts';
import { SecureConnectionRequired } from './SecureConnectionRequired.tsx';
import './login.css';
import { LanguageSwitcher, useT } from '../i18n';

const SIGN_IN_TIMEOUT_MS = 15_000;

export interface LoginScreenProps {
  onAuthenticated: () => void;
  entryNotice?: FailureView | null;
  entryMessage?: string;
  onRetryEntry?: () => void;
}

type Attempt =
  | { status: 'idle' }
  | { status: 'pending' }
  | { status: 'rejected'; message: string }
  | { status: 'failed'; message: string };

export function LoginScreen({ onAuthenticated, entryNotice, entryMessage, onRetryEntry }: LoginScreenProps) {
  const { t } = useT();
  // Passwords stay in uncontrolled inputs and the in-flight request only.
  const usernameRef = useRef<HTMLInputElement | null>(null);
  const passwordRef = useRef<HTMLInputElement | null>(null);
  const confirmRef = useRef<HTMLInputElement | null>(null);
  const submittingRef = useRef(false);
  const requestRef = useRef<AbortController | null>(null);
  const [attempt, setAttempt] = useState<Attempt>({ status: 'idle' });
  const [account, setAccount] = useState<AccountStatus | null>(null);
  const [statusFailure, setStatusFailure] = useState<string | null>(null);
  const [statusRetry, setStatusRetry] = useState(0);
  const [fields, setFields] = useState<{ username?: string; password?: string; confirm?: string }>({});
  const [revealed, setRevealed] = useState(false);
  const [dismissedEntry, setDismissedEntry] = useState(false);
  const [created, setCreated] = useState(false);
  const [blockedUntil, setBlockedUntil] = useState<number | null>(null);
  const [clock, setClock] = useState(() => Date.now());

  const pending = attempt.status === 'pending';
  const setup = account?.setupRequired === true;
  const remoteSetup = setup && !account.setupAllowed;
  const wait = blockedUntil === null ? 0 : Math.max(0, Math.ceil((blockedUntil - clock) / 1000));

  useEffect(() => {
    if (!isHTTPS()) return undefined;
    const controller = new AbortController();
    setStatusFailure(null);
    const timeout = window.setTimeout(() => controller.abort(), SIGN_IN_TIMEOUT_MS);
    let live = true;
    void readAccountStatus(controller.signal).then((result) => {
      if (!live) return;
      if (result.kind === 'ready') setAccount(result);
      else setStatusFailure(result.kind === 'superseded'
        ? 'The session changed. Check account status again.' : accountFailureMessage(result));
    }).finally(() => window.clearTimeout(timeout));
    return () => { live = false; controller.abort(); window.clearTimeout(timeout); };
  }, [statusRetry]);

  useEffect(() => () => { requestRef.current?.abort(); }, []);

  useEffect(() => {
    if (blockedUntil === null) return undefined;
    const tick = () => {
      const now = Date.now();
      setClock(now);
      if (now >= blockedUntil) setBlockedUntil(null);
    };
    const timer = window.setInterval(tick, 250);
    return () => window.clearInterval(timer);
  }, [blockedUntil]);

  function clearPasswords() {
    setRevealed(false);
    if (passwordRef.current) setNativeInputValue(passwordRef.current, '');
    if (confirmRef.current) setNativeInputValue(confirmRef.current, '');
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isHTTPS() || submittingRef.current || pending || wait > 0 || !account || remoteSetup) return;
    const username = usernameRef.current?.value ?? '';
    let password = passwordRef.current?.value ?? '';
    const errors = {
      username: usernameError(username) ?? undefined,
      password: (setup ? passwordError(password) : !password ? t('login.enterPassword') : null) ?? undefined,
      confirm: setup && password !== confirmRef.current?.value ? t('login.mismatch') : undefined,
    };
    setFields(errors);
    if (errors.username || errors.password || errors.confirm) {
      (errors.username ? usernameRef : errors.password ? passwordRef : confirmRef).current?.focus();
      return;
    }
    submittingRef.current = true;
    setDismissedEntry(true);
    setAttempt({ status: 'pending' });
    const controller = new AbortController();
    requestRef.current = controller;
    const timeout = window.setTimeout(() => controller.abort(), SIGN_IN_TIMEOUT_MS);
    let outcome: LoginOutcome | AccountSaveOutcome;
    try {
      outcome = setup
        ? await setupAccount({ username, password }, controller.signal)
        : await createSession({ username, password }, controller.signal);
    } catch {
      setAttempt({ status: 'failed', message: t('login.failed') });
      return;
    } finally {
      password = '';
      clearPasswords();
      window.clearTimeout(timeout);
      submittingRef.current = false;
      requestRef.current = null;
    }

    if (outcome.kind === 'authenticated') {
      setBlockedUntil(null);
      onAuthenticated();
      return;
    }
    if (outcome.kind === 'saved') {
      setAccount({ kind: 'ready', setupRequired: false, setupAllowed: false });
      setCreated(true);
      setAttempt({ status: 'idle' });
      passwordRef.current?.focus();
      return;
    }
    if (outcome.kind === 'rejected') {
      setAttempt({ status: 'rejected', message: outcome.detail });
    } else if (outcome.kind === 'superseded') {
      setAttempt({ status: 'failed', message: t('login.sessionChanged') });
    } else {
      setAttempt({ status: 'failed', message: accountFailureMessage(outcome) });
      if (outcome.kind === 'rate_limited' && outcome.retryAfterSeconds !== null) {
        setClock(Date.now());
        setBlockedUntil(Date.now() + outcome.retryAfterSeconds * 1000);
      }
      // A lost setup response may still have created the account. Re-read;
      // never automatically repeat the write or submit a password again.
      if (setup && (outcome.kind === 'unreachable' || outcome.kind === 'malformed'
        || outcome.code === 'webbridge.account_exists' || outcome.code === 'webbridge.setup_forbidden'
        || outcome.code === 'webbridge.account_commit_uncertain')) {
        setAccount(null);
        setStatusRetry((value) => value + 1);
      }
    }
    passwordRef.current?.focus();
  }

  if (!isHTTPS()) return <SecureConnectionRequired />;

  return (
    <main className="xtier-login">
      <div className="xtier-login__column">
        <div className="xtier-login__brand">
          <Mark size={26} />
          <span className="xtier-login__wordmark">X-Tier</span>
          <span style={{ marginInlineStart: 'auto' }}><LanguageSwitcher /></span>
        </div>
        <Card className="xtier-login__card" padding="lg">
          <Card.Body className="xtier-login__body">
            <h1 className="xtier-login__title">{setup ? t('login.createAdmin') : t('login.signIn')}</h1>
            {!dismissedEntry && entryMessage && <InlineMessage variant="info">{entryMessage}</InlineMessage>}
            {!dismissedEntry && entryNotice && (
              <FailureNotice failure={entryNotice} actions={onRetryEntry && (
                <Button size="sm" variant="default" onClick={onRetryEntry}>{t('login.tryAgain')}</Button>
              )} />
            )}
            {created && <InlineMessage variant="success">{t('login.created')}</InlineMessage>}
            {statusFailure ? (
              <>
                <InlineMessage variant="warning">{statusFailure}</InlineMessage>
                <Button variant="default" onClick={() => setStatusRetry((value) => value + 1)}>{t('login.tryAgain')}</Button>
              </>
            ) : !account ? (
              <InlineMessage variant="info">{t('login.checking')}</InlineMessage>
            ) : remoteSetup ? (
              <>
                <InlineMessage variant="info">
                  Create the administrator on the host running X-Tier, then return here to sign in.
                </InlineMessage>
                <Disclosure title="Set up from the host terminal" size="sm" headingLevel={2}>
                  <p style={{ marginBlockStart: 0 }}>Stop the daemon before running this command.</p>
                  <Code style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                    {'xtierctl --config <path> --offline web account set --username <name> --password-stdin'}
                  </Code>
                </Disclosure>
                <Button variant="default" onClick={() => setStatusRetry((value) => value + 1)}>{t('login.checkAgain')}</Button>
              </>
            ) : (
              <form className="xtier-login__form" onSubmit={submit} noValidate>
                {setup && <InlineMessage variant="info">{t('login.chooseAccount')}</InlineMessage>}
                <Field label={t('login.username')} required error={fields.username}>
                  <Input ref={usernameRef} name="username" autoComplete="username" autoFocus
                    autoCapitalize="none" spellCheck={false} maxLength={64}
                    fullWidth readOnly={pending} invalid={Boolean(fields.username)} />
                </Field>
                <Field label={t('login.password')} required
                  description={setup ? t('login.passwordHint') : undefined}
                  error={fields.password ?? (attempt.status === 'rejected' ? attempt.message : undefined)}>
                  <PasswordInput ref={passwordRef} name="password"
                    autoComplete={setup ? 'new-password' : 'current-password'} fullWidth
                    readOnly={pending} revealed={revealed} onRevealedChange={setRevealed}
                    invalid={Boolean(fields.password) || attempt.status === 'rejected'} />
                </Field>
                {setup && (
                  <Field label={t('login.confirmPassword')} required error={fields.confirm}>
                    <PasswordInput ref={confirmRef} name="confirm-password" autoComplete="new-password"
                      fullWidth readOnly={pending} invalid={Boolean(fields.confirm)} />
                  </Field>
                )}
                {attempt.status === 'failed' && <InlineMessage variant="danger">{attempt.message}</InlineMessage>}
                {wait > 0 && <InlineMessage variant="warning">Try again in {wait} seconds.</InlineMessage>}
                <Button type="submit" variant="primary" fullWidth loading={pending} disabled={wait > 0}
                  loadingLabel={setup ? t('login.creating') : t('login.signingIn')}>
                  {setup ? t('login.createAccount') : t('login.signIn')}
                </Button>
              </form>
            )}
          </Card.Body>
        </Card>
      </div>
    </main>
  );
}
