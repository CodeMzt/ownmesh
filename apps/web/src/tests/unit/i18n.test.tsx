import { describe, expect, it } from 'vitest';
import enCatalog from '@/i18n/catalogs/en.json';
import zhCatalog from '@/i18n/catalogs/zh-CN.json';
import { createTranslator, detectLocale, ensureCatalog, interpolate, I18nProvider, translate, useI18n } from '@/i18n';
import { checkParity, findForbiddenTerms, groupCatalog, logicalKeyOf, placeholdersOf, validateCatalog, type Catalog } from '@/i18n/parity';
import { render, screen, act } from '@testing-library/react';
import { useState } from 'react';

describe('i18n catalog parity (contracts/i18n, 06 §9, 08 §5)', () => {
  it('merged en + zh-CN catalogs pass logical-key, placeholder and plural-category parity', () => {
    expect(checkParity(enCatalog as Catalog, zhCatalog as Catalog)).toEqual([]);
    expect(validateCatalog(enCatalog as Catalog, 'en')).toEqual([]);
    expect(validateCatalog(zhCatalog as Catalog, 'zh-CN')).toEqual([]);
  });

  it('normalizes plural suffixes: en has _one/_other, zh-CN has only _other for the same logical key', () => {
    const en = enCatalog as Catalog;
    const zh = zhCatalog as Catalog;
    expect(en['devices.count_one']).toBeDefined();
    expect(en['devices.count_other']).toBeDefined();
    expect(zh['devices.count_one']).toBeUndefined();
    expect(zh['devices.count_other']).toBeDefined();
    expect(logicalKeyOf('devices.count_one')).toBe('devices.count');
    expect(logicalKeyOf('devices.count_other')).toBe('devices.count');
    const enGroups = groupCatalog(en);
    const zhGroups = groupCatalog(zh);
    expect([...enGroups.keys()].sort()).toEqual([...zhGroups.keys()].sort());
  });

  it('rejects missing logical keys, placeholder drift, wrong plural categories, duplicates, empty values and HTML', () => {
    const en: Catalog = { 'a.only': 'Only {name}', 'a.plural_one': '{count} item', 'a.plural_other': '{count} items' };
    const zhBase: Catalog = { 'a.only': '只有 {name}', 'a.plural_other': '{count} 项' };
    expect(checkParity(en, zhBase)).toEqual([]);

    const missing = checkParity(en, { 'a.plural_other': '{count} 项' });
    expect(missing.some((e) => e.includes('a.only') && e.includes('missing in zh-CN'))).toBe(true);

    const placeholderDrift = checkParity({ ...en, 'a.only': 'Only {name}' }, { ...zhBase, 'a.only': '只有 {user}' });
    expect(placeholderDrift.some((e) => e.includes('placeholders for "a.only" differ'))).toBe(true);

    const wrongPluralZh = checkParity(en, { ...zhBase, 'a.plural_one': '{count} 项' });
    expect(wrongPluralZh.some((e) => e.includes('plural key "a.plural"'))).toBe(true);

    const unpairedEn = checkParity({ 'a.only': 'Only {name}', 'a.plural_one': '{count} item' }, zhBase);
    expect(unpairedEn.some((e) => e.includes('plural key "a.plural"'))).toBe(true);

    const dup = validateCatalog({ 'x.dup': '{count} of {count}' }, 'en');
    expect(dup.some((e) => e.includes('repeats placeholder'))).toBe(true);

    const empty = validateCatalog({ 'x.empty': '   ' }, 'en');
    expect(empty.some((e) => e.includes('non-empty'))).toBe(true);

    const html = validateCatalog({ 'x.html': 'Click <b>here</b>' }, 'en');
    expect(html.some((e) => e.includes('HTML markup'))).toBe(true);

    const brace = validateCatalog({ 'x.brace': 'Hello {name' }, 'en');
    expect(brace.some((e) => e.includes('unbalanced'))).toBe(true);

    const printf = validateCatalog({ 'x.printf': 'Hello %s' }, 'en');
    expect(printf.some((e) => e.includes('printf'))).toBe(true);
  });

  it('keeps forbidden glossary terminology out of both catalogs', () => {
    const forbidden = ['总览', '首页', '安全设置', '管理员口令', '动态口令', '通行密钥', 'passkey', '代理节点', 'Billing cycle', '套餐周期'];
    expect(findForbiddenTerms(zhCatalog as Catalog, forbidden)).toEqual([]);
    expect(findForbiddenTerms(enCatalog as Catalog, forbidden)).toEqual([]);
    expect(findForbiddenTerms({ 'x.bad': '返回首页' }, ['首页'])).toEqual([{ key: 'x.bad', term: '首页' }]);
  });

  it('retains the desktop remote pacing strings in both generated catalogs', () => {
    const keys = [
      'remote.pacingAriaLabel',
      'remote.pacingBalanced',
      'remote.pacingHint',
      'remote.pacingLabel',
      'remote.pacingLow',
      'remote.pacingSmooth',
    ];
    const en = enCatalog as Catalog;
    const zh = zhCatalog as Catalog;
    for (const key of keys) {
      expect(en[key], key).toBeTruthy();
      expect(zh[key], key).toBeTruthy();
      expect(en[key], key).not.toBe(key);
      expect(zh[key], key).not.toBe(key);
    }
  });
});

describe('translation, plurals and placeholders', () => {
  it('renders English plural fixtures for zero, one, many', () => {
    const en = enCatalog as Catalog;
    const t = createTranslator('en', en);
    expect(t('devices.count', { count: 0 })).toBe('0 devices');
    expect(t('devices.count', { count: 1 })).toBe('1 device');
    expect(t('devices.count', { count: 2 })).toBe('2 devices');
    expect(t('devices.count', { count: 42 })).toBe('42 devices');
    expect(t('bundle.expiresInMinutes', { count: 1 })).toBe('Expires in 1 minute');
    expect(t('bundle.expiresInMinutes', { count: 15 })).toBe('Expires in 15 minutes');
  });

  it('renders Simplified Chinese plural fixtures using _other for every count', () => {
    const zh = zhCatalog as Catalog;
    const t = createTranslator('zh-CN', zh);
    expect(t('devices.count', { count: 0 })).toBe('0 台设备');
    expect(t('devices.count', { count: 1 })).toBe('1 台设备');
    expect(t('devices.count', { count: 5 })).toBe('5 台设备');
    expect(t('bundle.expiresInMinutes', { count: 1 })).toBe('将在 1 分钟后过期');
    expect(t('bundle.expiresInMinutes', { count: 30 })).toBe("将在 30 分钟后过期");
  });

  it('substitutes only matching placeholders and leaves unknown ones intact', () => {
    expect(interpolate('{a} + {b} = {c}', { a: 1, b: 2, c: 3 })).toBe('1 + 2 = 3');
    expect(interpolate('Hello {name}', { other: 'x' })).toBe('Hello {name}');
    expect(interpolate('No params', { a: 1 })).toBe('No params');
    expect(placeholdersOf('{source} → {target} ({source})')).toEqual(['source', 'target', 'source']);
  });

  it('returns the key for missing messages instead of falling back to another locale', () => {
    const t = createTranslator('zh-CN', zhCatalog as Catalog);
    expect(translate('zh-CN', 'does.not.exist', undefined, zhCatalog as Catalog)).toBe('does.not.exist');
    expect(t('auth.title')).toBe('登录');
  });

  it('detects locale from stored preference then navigator languages then English', () => {
    expect(detectLocale('zh-CN', ['en-US'])).toBe('zh-CN');
    expect(detectLocale('en', ['zh-CN'])).toBe('en');
    expect(detectLocale(null, ['zh-TW', 'en'])).toBe('zh-CN');
    expect(detectLocale(undefined, ['zh-Hans-CN'])).toBe('zh-CN');
    expect(detectLocale('bogus', ['fr-FR', 'de'])).toBe('en');
  });

  it('lazy-loads the zh-CN catalog chunk and switches locale in the provider', async () => {
    function Switcher() {
      const { t, locale, setLocale } = useI18n();
      const [count, setCount] = useState(1);
      return (
        <div>
          <span data-testid="title">{t('auth.title')}</span>
          <span data-testid="locale">{locale}</span>
          <span data-testid="count">{t('devices.count', { count })}</span>
          <button type="button" onClick={() => void ensureCatalog('zh-CN').then(() => setLocale('zh-CN'))}>
            zh
          </button>
          <button type="button" onClick={() => setCount(2)}>
            two
          </button>
        </div>
      );
    }
    render(
      <I18nProvider initialLocale="en">
        <Switcher />
      </I18nProvider>,
    );
    expect(screen.getByTestId('title')).toHaveTextContent('Sign in');
    expect(screen.getByTestId('count')).toHaveTextContent('1 device');
    await act(async () => {
      screen.getByText('zh').click();
      await Promise.resolve();
    });
    expect(await screen.findByText('登录')).toBeInTheDocument();
    expect(screen.getByTestId('locale')).toHaveTextContent('zh-CN');
    expect(screen.getByTestId('count')).toHaveTextContent('1 台设备');
    await act(async () => {
      screen.getByText('two').click();
    });
    expect(screen.getByTestId('count')).toHaveTextContent('2 台设备');
    expect(document.documentElement.getAttribute('lang')).toBe('zh-CN');
    expect(localStorage.getItem('ownmesh.locale')).toBe('zh-CN');
  });
});
