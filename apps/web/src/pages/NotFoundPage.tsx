import { Icon } from '@/components/icons';
import { Link } from '@/app/router';
import { useI18n } from '@/i18n';
import './static.css';

export default function NotFoundPage() {
  const { t } = useI18n();
  return (
    <div className="om-card st-page">
      <span className="st-page__code" aria-hidden="true">
        404
      </span>
      <h1 className="st-page__title" tabIndex={-1}>
        {t('errors.notFoundTitle')}
      </h1>
      <p className="st-page__body">{t('errors.notFoundBody')}</p>
      <Link to="/overview" className="om-btn om-btn--primary">
        <Icon name="orbit" size={16} />
        <span className="om-btn__label">{t('errors.notFoundHome')}</span>
      </Link>
    </div>
  );
}
