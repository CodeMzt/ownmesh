import type { ReactNode } from 'react';
import { AppShell as ManagementShell } from '../../web/src/app/layout/AppShell';
export * from '../../web/src/app/layout/AppShell';
import { Link, useRouter } from '@/app/router';
import { Icon } from '@/components/icons';
import { useI18n } from '@/i18n';

export function AppShell({ children }: { children: ReactNode }) {
  const zh = useI18n().locale === 'zh-CN';
  const { location } = useRouter();
  return <ManagementShell>
    <nav className="desk-nav" aria-label={zh ? '桌面工具' : 'Desktop tools'}>
      <Link to="/remote" aria-current={location.pathname.startsWith('/remote') ? 'page' : undefined}>
        <Icon name="monitor" size={16} />{zh ? '远程桌面' : 'Remote desktop'}
      </Link>
      <Link to="/files" aria-current={location.pathname.startsWith('/files') ? 'page' : undefined}>
        <Icon name="file-text" size={16} />{zh ? '文件浏览' : 'Files'}
      </Link>
    </nav>
    {children}
  </ManagementShell>;
}
