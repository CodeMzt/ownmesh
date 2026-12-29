import type { ReactNode } from 'react';
import { AppShell as ManagementShell } from '../../web/src/app/layout/AppShell';
export * from '../../web/src/app/layout/AppShell';
import { Link, useRouter } from '@/app/router';
import { Icon } from '@/components/icons';
import { useI18n } from '@/i18n';

export function DesktopTools({ all = false }: { all?: boolean }) {
  const zh = useI18n().locale === 'zh-CN';
  const label = all ? (zh ? '全部电脑' : 'All computers') : (zh ? '桌面工具' : 'Desktop tools');
  return <nav className="desk-nav" aria-label={label}>
    {all && <span>{label}</span>}
    <Link to="/remote">
      <Icon name="monitor" size={16} />{zh ? '远程桌面' : 'Remote desktop'}
    </Link>
    <Link to="/files">
      <Icon name="file-text" size={16} />{zh ? '文件浏览' : 'Files'}
    </Link>
  </nav>;
}

export function AppShell({ children }: { children: ReactNode }) {
  const { location } = useRouter();
  const section = location.pathname.split('/')[1];
  return <ManagementShell>
    {section !== 'overview' && section !== 'remote' && section !== 'files' && <DesktopTools />}
    {children}
  </ManagementShell>;
}
