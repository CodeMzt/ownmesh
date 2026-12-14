import { Icon } from '@/components/icons';
import { Link } from '@/app/router';
import { useI18n } from '@/i18n';
import './static.css';

/**
 * Web build never registers remote/files routes or loads desktop chunks (07 §1.1, 08 §3);
 * deep links land here with an explanatory state.
 */
export default function DesktopOnlyPage() {
  const { t } = useI18n();
  return (
    <div className="om-card st-page">
      <span className="st-page__icon" aria-hidden="true">
        <Icon name="monitor" size={34} strokeWidth={1.5} />
      </span>
      <h1 className="st-page__title" tabIndex={-1}>
        {t('errors.desktopOnlyTitle')}
      </h1>
      <p className="st-page__body">{t('errors.desktopOnlyBody')}</p>
      <div className="st-page__actions">
        <Link to="/overview" className="om-btn om-btn--primary">
          <span className="om-btn__label">{t('errors.notFoundHome')}</span>
        </Link>
        <Link to="/devices" className="om-btn om-btn--secondary">
          <span className="om-btn__label">{t('nav.devices')}</span>
        </Link>
      </div>
    </div>
  );
}
