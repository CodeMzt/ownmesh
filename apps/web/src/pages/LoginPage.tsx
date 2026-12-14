import { useEffect, useRef, useState, type FormEvent } from 'react';
import { errorMessageKey, isApiError } from '@/api/errors';
import { useRestoreStatusQuery } from '@/api/queries';
import { BrandWordmark } from '@/components/Brand';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { Button } from '@/components/ui/Button';
import { PasswordField, TextField } from '@/components/ui/Field';
import { useI18n } from '@/i18n';
import { useAuthState, useRuntime } from '@/app/providers/runtime';
import { LanguageToggle, ThemeToggle } from '@/app/layout/Toggles';
import { readDeviceKeyMetadata, signChallenge } from '@/platform/deviceKey';
import './login.css';

function OrbitArt() {
  return (
    <svg viewBox="0 0 560 520" className="om-login__svg" role="presentation" focusable="false" aria-hidden="true">
      <g fill="none" stroke="currentColor" strokeWidth="1">
        <circle cx="280" cy="260" r="86" strokeDasharray="3 7" opacity="0.2" />
        <circle cx="280" cy="260" r="158" strokeDasharray="3 7" opacity="0.17" />
        <circle cx="280" cy="260" r="224" strokeDasharray="3 7" opacity="0.13" />
        <path d="M280 260 432 158M280 260 128 172M280 260 412 382M280 260 150 356" opacity="0.14" />
      </g>
      <circle cx="280" cy="260" r="58" fill="var(--om-surface-card)" stroke="currentColor" strokeOpacity="0.14" />
      <circle cx="280" cy="260" r="42" fill="none" stroke="currentColor" strokeOpacity="0.1" />
      <path d="M298 244a22 22 0 1 1-18-9" fill="none" stroke="currentColor" strokeWidth="5" strokeLinecap="round" />
      <circle cx="296" cy="251" r="6.5" fill="var(--om-accent)" />
      <g className="om-login__node">
        <rect x="408" y="134" width="48" height="48" rx="14" fill="var(--om-surface-card)" stroke="currentColor" strokeOpacity="0.12" />
        <rect x="421" y="150" width="22" height="14" rx="3" fill="none" stroke="currentColor" strokeOpacity="0.45" />
        <path d="M425 168h14" stroke="currentColor" strokeOpacity="0.45" strokeLinecap="round" />
      </g>
      <g className="om-login__node om-login__node--slow">
        <rect x="104" y="148" width="48" height="48" rx="14" fill="var(--om-surface-card)" stroke="currentColor" strokeOpacity="0.12" />
        <rect x="122" y="158" width="12" height="22" rx="4" fill="none" stroke="currentColor" strokeOpacity="0.45" />
        <circle cx="128" cy="175" r="1.2" fill="currentColor" opacity="0.5" />
      </g>
      <g className="om-login__node">
        <rect x="388" y="358" width="48" height="48" rx="14" fill="var(--om-surface-card)" stroke="currentColor" strokeOpacity="0.12" />
        <rect x="402" y="370" width="20" height="7" rx="2" fill="none" stroke="currentColor" strokeOpacity="0.45" />
        <rect x="402" y="381" width="20" height="7" rx="2" fill="none" stroke="currentColor" strokeOpacity="0.45" />
        <circle cx="407" cy="373.5" r="1" fill="var(--om-accent)" />
        <circle cx="407" cy="384.5" r="1" fill="currentColor" opacity="0.5" />
      </g>
      <g className="om-login__node om-login__node--slow">
        <rect x="126" y="332" width="48" height="48" rx="14" fill="var(--om-surface-card)" stroke="currentColor" strokeOpacity="0.12" />
        <circle cx="150" cy="356" r="10" fill="none" stroke="currentColor" strokeOpacity="0.45" />
        <path d="M140 356h20M150 346a13 13 0 0 1 0 20 13 13 0 0 1 0-20" fill="none" stroke="currentColor" strokeOpacity="0.35" />
      </g>
      <circle cx="184" cy="132" r="4" fill="var(--om-accent)" opacity="0.9" />
      <circle cx="462" cy="300" r="3" fill="var(--om-ink-tertiary)" opacity="0.6" />
      <circle cx="98" cy="268" r="2.5" fill="var(--om-ink-tertiary)" opacity="0.5" />
    </svg>
  );
}

function loopbackHost(): boolean {
  const host = window.location.hostname;
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
}

export default function LoginPage() {
  const { t } = useI18n();
  const { api, authStore } = useRuntime();
  const auth = useAuthState();
  const restore = useRestoreStatusQuery();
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

  const quarantined = restore.data?.quarantined === true;
  const insecure = window.location.protocol === 'http:' && !loopbackHost();

  useEffect(() => {
    let alive = true;
    try {
      const meta = readDeviceKeyMetadata();
      if (alive) setDeviceKeyAvailable(meta !== null);
    } catch {
      if (alive) setDeviceKeyAvailable(false);
    }
    return () => {
      alive = false;
    };
  }, []);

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

  const afterLogin = async () => {
    const session = await api.session.get();
    authStore.setSession(session);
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
    if (busy || rateLimited || quarantined) return;
    if (!password) {
      setErrorKey('stepUp.passwordRequired');
      passwordRef.current?.focus();
      return;
    }
    setBusy(true);
    setErrorKey(null);
    try {
      await api.session.login({ password, code: code.trim() || undefined });
      await afterLogin();
    } catch (error) {
      setBusy(false);
      handleLoginError(error);
    }
  };

  const signInWithDeviceKey = async () => {
    if (deviceKeyBusy || busy || rateLimited || quarantined) return;
    setDeviceKeyBusy(true);
    setErrorKey(null);
    try {
      const meta = readDeviceKeyMetadata();
      if (!meta) {
        setErrorKey('auth.deviceKeyUnavailable');
        return;
      }
      const challenge = await api.pairing.challenge('login');
      const signature = await signChallenge(meta.deviceId, challenge.message);
      await api.pairing.login({ nonce: challenge.nonce, public: meta.publicKey, signature });
      await afterLogin();
    } catch (error) {
      setDeviceKeyBusy(false);
      handleLoginError(error);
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
          <div className="om-login__art">
            <OrbitArt />
          </div>
          <div className="om-login__hero-text">
            <p className="om-login__eyebrow">OwnMesh</p>
            <h1 id="login-pitch" className="om-login__pitch">
              {t('auth.brandPitch')}
            </h1>
            <ul className="om-login__points">
              <li>
                <span className="om-login__point-icon" aria-hidden="true">
                  <Icon name="orbit" size={16} />
                </span>
                <span>{t('auth.brandPoint1')}</span>
              </li>
              <li>
                <span className="om-login__point-icon" aria-hidden="true">
                  <Icon name="globe" size={16} />
                </span>
                <span>{t('auth.brandPoint2')}</span>
              </li>
              <li>
                <span className="om-login__point-icon" aria-hidden="true">
                  <Icon name="shield-check" size={16} />
                </span>
                <span>{t('auth.brandPoint3')}</span>
              </li>
            </ul>
          </div>
        </section>

        <section className="om-login__panel" aria-labelledby="login-title">
          <div className="om-login__card">
            <div className="om-login__card-head">
              <h2 id="login-title" className="om-login__title">
                {t('auth.welcomeTitle')}
              </h2>
              <p className="om-login__subtitle">{t('auth.subtitle')}</p>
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
                    autoComplete="current-password"
                    autoFocus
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
                    autoComplete="one-time-code"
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
                    disabled={rateLimited || deviceKeyBusy}
                    data-testid="login-submit"
                  >
                    {t('auth.signIn')}
                  </Button>
                </form>

                <div className="om-login__divider" role="separator" aria-label={t('auth.or')}>
                  <span>{t('auth.or')}</span>
                </div>

                <div className="om-login__devicekey">
                  {deviceKeyAvailable ? (
                    <>
                      <Button
                        variant="secondary"
                        size="lg"
                        block
                        icon="key"
                        loading={deviceKeyBusy}
                        loadingLabel={t('auth.deviceKeySigning')}
                        onClick={() => void signInWithDeviceKey()}
                        disabled={busy || rateLimited}
                        data-testid="device-key-signin"
                      >
                        {t('auth.deviceKeySignIn')}
                      </Button>
                      <p className="om-login__hint">{t('auth.deviceKeyHint')}</p>
                    </>
                  ) : (
                    <p className="om-login__hint">{t('auth.deviceKeyUnavailable')}</p>
                  )}
                </div>
              </>
            )}
          </div>
          <p className="om-login__foot">{t('auth.forgotPasswordHint')}</p>
        </section>
      </div>
    </div>
  );
}
