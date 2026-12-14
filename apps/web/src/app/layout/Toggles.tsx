import { Icon, type IconName } from '@/components/icons';
import { IconButton } from '@/components/ui/Button';
import { useI18n } from '@/i18n';
import { useTheme } from '@/app/providers/ThemeProvider';
import type { ThemePreference } from '@/stores/theme';

function themeKey(preference: ThemePreference): string {
  return preference === 'light' ? 'common.themeLight' : preference === 'dark' ? 'common.themeDark' : 'common.themeSystem';
}

/** Cycles system → light → dark. Label describes the current theme. */
export function ThemeToggle() {
  const t = useI18n().t;
  const { preference, setPreference } = useTheme();
  const order: ThemePreference[] = ['system', 'light', 'dark'];
  const next = order[(order.indexOf(preference) + 1) % order.length];
  const icon: IconName = preference === 'system' ? 'monitor' : preference === 'light' ? 'sun' : 'moon';
  return (
    <IconButton
      icon={icon}
      label={`${t('common.theme')}: ${t(themeKey(preference))}`}
      onClick={() => setPreference(next)}
      data-testid="theme-toggle"
    />
  );
}

/** Toggles between English and Simplified Chinese; the label is the target language autonym. */
export function LanguageToggle() {
  const { locale, setLocale, t } = useI18n();
  const next = locale === 'en' ? 'zh-CN' : 'en';
  return (
    <button
      type="button"
      className="om-langbtn"
      aria-label={`${t('common.language')}: ${t(locale === 'en' ? 'common.languageEn' : 'common.languageZh')}`}
      title={t('common.language')}
      onClick={() => setLocale(next)}
      data-testid="language-toggle"
    >
      <Icon name="languages" size={16} />
      <span className="om-langbtn__text">{t(next === 'zh-CN' ? 'common.languageZh' : 'common.languageEn')}</span>
    </button>
  );
}
