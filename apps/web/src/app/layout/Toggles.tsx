import { Icon, type IconName } from '@/components/icons';
import { MenuButton } from '@/components/ui/Menu';
import { useI18n } from '@/i18n';
import { useTheme } from '@/app/providers/ThemeProvider';
import type { ThemePreference } from '@/stores/theme';

const choices = [
  ['system', 'monitor', 'common.themeSystem'],
  ['light', 'sun', 'common.themeLight'],
  ['dark', 'moon', 'common.themeDark'],
] as const satisfies ReadonlyArray<readonly [ThemePreference, IconName, string]>;

export function ThemeToggle() {
  const { t } = useI18n();
  const { preference, setPreference } = useTheme();
  const [, icon, label] = choices.find(([id]) => id === preference) ?? choices[0];
  return (
    <MenuButton
      className="om-theme"
      icon={icon}
      label={t('common.theme') + ' · ' + t(label)}
      items={choices.map(([id, glyph, key]) => ({
        id, icon: glyph, label: t(key), checked: preference === id, onSelect: () => setPreference(id),
      }))}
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
