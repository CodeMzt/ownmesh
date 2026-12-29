import { useContext, useEffect, useRef, useState, type FormEvent } from 'react';
import { errorMessageKey, isApiError } from '@/api/errors';
import { useRestoreStatusQuery } from '@/api/queries';
import { BrandWordmark } from '@/components/Brand';
import { Weave } from '@/components/Weave';
import { Notice } from '@/components/ui/Alert';
import { Button } from '@/components/ui/Button';
import { PasswordField, TextField } from '@/components/ui/Field';
import { useI18n } from '@/i18n';
import { NativeLoginWait, useAuthState, useRuntime } from '@/app/providers/runtime';
import { LanguageToggle, ThemeToggle } from '@/app/layout/Toggles';
import { readDeviceKeyMetadata, signChallenge } from '@/platform/deviceKey';
import './login.css';

function loopbackHost(): boolean {
  const host = window.location.hostname;
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
}

export default function LoginPage() {
  const { t } = useI18n();
  const { api, authStore, nativeDeviceLogin, nativeSessionHttps } = useRuntime();
  const auth = useAuthState();
  const connecting = useContext(NativeLoginWait);
  const restore = useRestoreStatusQuery({ enabled: !connecting });
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState<string | null>(null);
  const [retryAt, setRetryAt] = useState<number | null>(null);
  const [clock, setClock] = useState(() => Date.now());
  const [deviceKeyAvailable, setDeviceKeyAvailable] = useState(false);
  const [deviceKeyBusy, setDeviceKeyBusy] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);
  const codeRef = useRef<HTMLInputElement>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const quarantined = restore.data?.quarantined === true;
  const insecure = window.location.protocol === 'http:' && !loopbackHost() &&
    !(nativeDeviceLogin && nativeSessionHttps === true);

  useEffect(() => {
    if (nativeDeviceLogin) return;
    try {
      setDeviceKeyAvailable(readDeviceKeyMetadata() !== null);
    } catch {
      setDeviceKeyAvailable(false);
    }
  }, [nativeDeviceLogin]);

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

  const afterLogin = async (): Promise<boolean> => {
    const session = await api.session.get();
    authStore.setSession(session);
    if (session.authenticated) return true;
    if (mountedRef.current) setErrorKey('errors.sessionInvalid');
    return false;
  };

  const handleLoginError = (error: unknown) => {
    if (!isApiError(error)) {
      setErrorKey('errors.generic');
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
    if (error.status === 401 && error.code === 'invalid_credentials') {
      setErrorKey('errors.wrongPassword');
      setPassword('');
      setCode('');
      window.setTimeout(() => passwordRef.current?.focus(), 0);
      return;
    }
    if (error.code === 'invalid_code' || (error.status === 401 && error.code === 'invalid_code')) {
      setErrorKey('errors.invalidCode');
      setCode('');
      window.setTimeout(() => codeRef.current?.focus(), 0);
      return;
    }
    setErrorKey(errorMessageKey(error));
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (connecting || busy || deviceKeyBusy || rateLimited || quarantined) return;
    if (!password) {
      setErrorKey('stepUp.passwordRequired');
      passwordRef.current?.focus();
      return;
    }
    setBusy(true);
    setErrorKey(null);
    try {
      await api.session.login({ password, code: code.trim() || undefined });
      if (!(await afterLogin()) && mountedRef.current) setBusy(false);
    } catch (error) {
      if (mountedRef.current) {
        setBusy(false);
        handleLoginError(error);
      }
    }
  };

  const signInWithDeviceKey = async () => {
    if (connecting || deviceKeyBusy || busy || rateLimited || quarantined) return;
    setDeviceKeyBusy(true);
    setErrorKey(null);
    try {
      if (nativeDeviceLogin) {
        const status = await nativeDeviceLogin();
        if (status !== 'signed-in') {
          setErrorKey(status === 'vault-unavailable' ? 'auth.desktopVaultUnavailable' : 'auth.desktopKeyUnavailable');
          return;
        }
      } else {
        const meta = readDeviceKeyMetadata();
        if (!meta) {
          setErrorKey('auth.deviceKeyUnavailable');
          return;
        }
        const challenge = await api.pairing.challenge('login');
        const signature = await signChallenge(meta.deviceId, challenge.message);
        await api.pairing.login({ nonce: challenge.nonce, public: meta.publicKey, signature });
      }
      await afterLogin();
    } catch (error) {
      handleLoginError(error);
    } finally {
      setDeviceKeyBusy(false);
    }
  };

  const noticeKey = auth.notice === 'session_expired' ? 'auth.sessionExpiredNotice' : auth.notice === 'signed_out' ? 'auth.signedOutNotice' : null;

  return (
    <div className="om-login">
      <header className="om-login__top">
        <span className="om-login__brand">
          <BrandWordmark markSize={26} />
        </span>
        <div className="om-login__utils">
          <ThemeToggle />
          <LanguageToggle />
        </div>
      </header>
      <div className="om-login__grid">
        <section className="om-login__hero" aria-labelledby="login-pitch">
          <div className="om-login__hero-text">
            <h1 id="login-pitch" className="om-login__pitch">
              {t('auth.brandPitch')}
            </h1>
            <p>{t('auth.brandPoint1')}</p>
          </div>
          <div className="om-login__art"><Weave intro start={160} /></div>
        </section>

        <section className="om-login__panel" aria-labelledby="login-title">
          <div className="om-login__card">
            <div className="om-login__card-head">
              <h2 id="login-title" className="om-login__title">
                {t('auth.welcomeTitle')}
              </h2>
              {connecting ?? <p className="om-login__subtitle">{t('auth.subtitle')}</p>}
            </div>

            {noticeKey ? (
              <Notice tone={auth.notice === 'session_expired' ? 'warn' : 'info'} live={false}>
                {t(noticeKey)}
              </Notice>
            ) : null}
            {insecure ? <Notice tone="warn">{t('auth.httpsWarning')}</Notice> : null}

            {quarantined ? (
              <Notice tone="danger" icon="shield-alert" title={t('quarantine.title')} live>
                {t('quarantine.loginBlocked')}
              </Notice>
            ) : (
              <>
                <form className="om-form" onSubmit={(e) => void submit(e)} noValidate data-testid="login-form">
                  {errorKey ? (
                    <Notice tone={errorKey === 'errors.rateLimited' ? 'warn' : 'danger'} live>
                      <span data-testid="login-error">{t(errorKey)}</span>
                      {rateLimited ? ` ${t('common.retryIn', { seconds: secondsLeft })}` : null}
                    </Notice>
                  ) : null}
                  <PasswordField
                    label={t('auth.passwordLabel')}
                    placeholder={t('auth.passwordPlaceholder')}
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    inputRef={passwordRef}
                    autoComplete={connecting ? 'off' : 'current-password'}
                    autoFocus={!connecting}
                    showPasswordLabel={t('common.showPassword')}
                    hidePasswordLabel={t('common.hidePassword')}
                    disabled={busy || deviceKeyBusy}
                    required
                  />
                  <TextField
                    label={t('auth.codeLabel')}
                    placeholder={t('auth.codePlaceholder')}
                    value={code}
                    onChange={(event) => setCode(event.target.value.replace(/[^\d]/g, '').slice(0, 8))}
                    inputRef={codeRef}
                    inputMode="numeric"
                    autoComplete={connecting ? 'off' : 'one-time-code'}
                    hint={t('auth.totpHint')}
                    disabled={busy || deviceKeyBusy}
                  />
                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    block
                    loading={busy}
                    loadingLabel={t('auth.signingIn')}
                    disabled={!!connecting || rateLimited || deviceKeyBusy}
                    data-testid="login-submit"
                  >
                    {t('auth.signIn')}
                  </Button>
                </form>

                {nativeDeviceLogin || deviceKeyAvailable ? (
                  <>
                    <div className="om-login__divider" role="separator" aria-label={t('auth.or')}>
                      <span>{t('auth.or')}</span>
                    </div>
                    <div className="om-login__devicekey">
                      <Button
                        variant="secondary"
                        size="lg"
                        block
                        icon="key"
                        loading={deviceKeyBusy}
                        loadingLabel={t('auth.deviceKeySigning')}
                        onClick={() => void signInWithDeviceKey()}
                        disabled={!!connecting || busy || rateLimited}
                        data-testid="device-key-signin"
                      >
                        {t(nativeDeviceLogin ? 'auth.desktopKeySignIn' : 'auth.browserSignIn')}
                      </Button>
                      <p className="om-login__hint">{t('auth.desktopKeyHint')}</p>
                    </div>
                  </>
                ) : null}
              </>
            )}
          </div>
          <p className="om-login__foot">{t('auth.forgotPasswordHint')}</p>
        </section>
      </div>
    </div>
  );
}
