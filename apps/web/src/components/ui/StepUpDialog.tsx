import { useEffect, useRef, useState, useSyncExternalStore, type FormEvent } from 'react';
import { errorMessageKey, isApiError } from '@/api/errors';
import { useT } from '@/i18n';
import { useRuntime } from '@/app/providers/runtime';
import { Notice } from './Alert';
import { Button } from './Button';
import { Dialog } from './Dialog';
import { PasswordField, TextField } from './Field';

/**
 * Global step-up verification dialog (07 §2.6, 06 §8.6, 02 §4.1):
 * - POST /session/step-up keeps the session/cookie/CSRF; the pending Fresh action retries once.
 * - 403 step_up_failed / 429 rate_limited / 503 verifier_upgrade_failed / network errors stay
 *   inline in this dialog; drafts behind the dialog and the pending action are preserved.
 * - Only a real 401 session_invalid expires the session (handled by the API client, which
 *   aborts this dialog and routes to sign-in).
 */
export function StepUpDialog() {
  const { api, authStore, stepUpManager } = useRuntime();
  const t = useT();
  const req = useSyncExternalStore(stepUpManager.subscribe, stepUpManager.getState, stepUpManager.getState);
  const auth = useSyncExternalStore(authStore.subscribe, authStore.getState, authStore.getState);
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState<string | null>(null);
  const [retryAt, setRetryAt] = useState<number | null>(null);
  const [clock, setClock] = useState(() => Date.now());
  const passwordRef = useRef<HTMLInputElement>(null);
  const totpRequired = auth.session?.totpRequired ?? true;
  const nonFresh = auth.session !== null && auth.session.fresh === false;

  // Reset the form whenever a new prompt opens (sequence increments).
  useEffect(() => {
    if (req.open) {
      setPassword('');
      setCode('');
      setErrorKey(null);
      setRetryAt(null);
      setBusy(false);
    }
  }, [req.sequence, req.open]);

  useEffect(() => {
    if (retryAt === null) return undefined;
    const timer = setInterval(() => {
      const now = Date.now();
      setClock(now);
      if (now >= retryAt) {
        setRetryAt(null);
        setErrorKey(null);
      }
    }, 250);
    return () => clearInterval(timer);
  }, [retryAt]);

  const secondsLeft = retryAt !== null ? Math.max(0, Math.ceil((retryAt - clock) / 1000)) : 0;
  const rateLimited = retryAt !== null && secondsLeft > 0;

  const close = () => {
    if (busy) return;
    stepUpManager.settle(false);
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || rateLimited) return;
    if (!password) {
      setErrorKey('stepUp.passwordRequired');
      passwordRef.current?.focus();
      return;
    }
    if (totpRequired && code.trim() === '') {
      setErrorKey('stepUp.codeRequired');
      return;
    }
    setBusy(true);
    setErrorKey(null);
    try {
      const result = await api.session.stepUp(password, code.trim() || undefined);
      authStore.markFresh(result.freshUntil);
      setBusy(false);
      stepUpManager.settle(true);
    } catch (error) {
      setBusy(false);
      if (!isApiError(error)) {
        setErrorKey('errors.generic');
        return;
      }
      if (error.status === 401) {
        // Session truly expired: the API client already expired the session and aborted us.
        return;
      }
      if (error.status === 403 && error.code === 'step_up_failed') {
        setErrorKey('errors.stepUpFailed');
        setPassword('');
        setCode('');
        window.setTimeout(() => passwordRef.current?.focus(), 0);
        return;
      }
      if (error.status === 429) {
        const seconds = Math.max(1, error.retryAfterS ?? 30);
        const now = Date.now();
        setClock(now);
        setRetryAt(now + seconds * 1000);
        setErrorKey('errors.rateLimited');
        return;
      }
      setErrorKey(errorMessageKey(error));
    }
  };

  return (
    <Dialog
      open={req.open}
      onClose={close}
      busy={busy}
      layer="stepup"
      title={t('stepUp.title')}
      description={t('stepUp.body')}
      testId="stepup-dialog"
      footer={
        <>
          <Button variant="secondary" onClick={close} disabled={busy}>
            {t('stepUp.cancel')}
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="stepup-form"
            loading={busy}
            loadingLabel={t('stepUp.verifying')}
            disabled={rateLimited}
          >
            {t('stepUp.verify')}
          </Button>
        </>
      }
    >
      <form id="stepup-form" className="om-form" onSubmit={(e) => void submit(e)} noValidate>
        {nonFresh ? <Notice tone="info">{t('stepUp.trustedNotice')}</Notice> : null}
        {errorKey ? (
          <Notice tone={errorKey === 'errors.rateLimited' ? 'warn' : 'danger'} live>
            {t(errorKey)}
            {rateLimited ? ` ${t('common.retryIn', { seconds: secondsLeft })}` : null}
          </Notice>
        ) : null}
        <PasswordField
          label={t('stepUp.passwordLabel')}
          placeholder={t('stepUp.passwordPlaceholder')}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          inputRef={passwordRef}
          autoComplete="current-password"
          autoFocus
          showPasswordLabel={t('common.showPassword')}
          hidePasswordLabel={t('common.hidePassword')}
          disabled={busy}
          required
        />
        {totpRequired ? (
          <TextField
            label={t('stepUp.codeLabel')}
            placeholder={t('stepUp.codePlaceholder')}
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, '').slice(0, 8))}
            inputMode="numeric"
            autoComplete="one-time-code"
            hint={t('auth.totpHint')}
            disabled={busy}
          />
        ) : null}
      </form>
    </Dialog>
  );
}
