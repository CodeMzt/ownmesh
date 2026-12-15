import { useLayoutEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/Button';
import { StatusPill } from '@/components/ui/Badge';
import { Icon } from '@/components/icons';
import { useI18n } from '@/i18n';
import { desktop, type FileEntry, type FileSession, type Target } from './bridge';

function size(bytes: string | null, locale: string) {
  if (!bytes || !/^\d{1,20}$/.test(bytes)) return '—';
  return new Intl.NumberFormat(locale).format(BigInt(bytes)) + ' B';
}

function date(value: number | null, locale: string) {
  if (value == null) return '—';
  return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(value * 1000);
}

function release(session: FileSession | null) {
  if (session) void desktop.closeFiles(session.session_id).catch(() => undefined);
}

export function Files({ target, describe }: { target: Target; describe: (err: unknown, zh: boolean) => string }) {
  const { locale } = useI18n();
  const zh = locale === 'zh-CN';
  const session = useRef<FileSession | null>(null);
  const request = useRef(0);
  const [pending, setPending] = useState(false);
  const [entries, setEntries] = useState<FileEntry[] | null>(null);
  const [path, setPath] = useState<string[]>([]);
  const [error, setError] = useState('');
  const clear = () => {
    request.current++;
    release(session.current);
    session.current = null;
  };
  const stop = () => {
    clear();
    setEntries(null);
    setPath([]);
    setError('');
    setPending(false);
  };
  useLayoutEffect(() => {
    window.addEventListener('pagehide', stop);
    return () => { clear(); window.removeEventListener('pagehide', stop); };
  }, []);

  const browse = async (parts: string[]) => {
    const id = ++request.current;
    setPending(true);
    setError('');
    try {
      if (!session.current) {
        const connected = await desktop.openFiles(target.target_id);
        if (id !== request.current) return release(connected);
        session.current = connected;
        if (!connected.read_only || connected.target_id !== target.target_id) throw { code: 'GRANT_DENIED' };
      }
      const next = await desktop.list(session.current, parts.join('/'));
      if (id !== request.current) return;
      setPath(parts);
      setEntries(next);
    } catch (err) {
      if (id !== request.current) return;
      stop();
      setError(describe(err, zh));
    } finally {
      if (id === request.current) setPending(false);
    }
  };

  return <>
    <div className="desk-bar">
      <StatusPill tone="neutral" icon="shield-check">{zh ? '只读' : 'Read only'}</StatusPill>
      <div>
        {entries && <Button icon="refresh" variant="ghost" size="sm" disabled={pending} onClick={() => browse(path)}>
          {zh ? '刷新' : 'Refresh'}
        </Button>}
        {entries || pending
          ? <Button icon="x" size="sm" onClick={stop}>{zh ? '断开' : 'Disconnect'}</Button>
          : <Button icon="file-text" size="sm" variant="primary" onClick={() => browse([])}>
              {zh ? '浏览文件' : 'Browse files'}
            </Button>}
      </div>
    </div>
    {error && <p role="alert" className="desk-error">{error}</p>}
    {!entries || pending ? <div role="status" className="desk-empty" aria-busy={pending}>
      <Icon name={pending ? 'loader' : 'file-text'} size={34} strokeWidth={1.4} />
      {pending ? zh ? '正在读取目录…' : 'Loading directory…'
        : zh ? '浏览主机共享目录中的名称、大小和修改时间。' : 'Browse names, sizes and modification times in the shared folder.'}
    </div> : <>
      <nav className="desk-breadcrumb" aria-label={zh ? '目录路径' : 'Folder path'}>
        {[zh ? '共享目录' : 'Shared folder', ...path].map((name, i) =>
          <span key={i}>{i > 0 && <Icon name="chevron-right" size={14} />}
            <button type="button" aria-current={i === path.length ? 'page' : undefined}
              disabled={i === path.length} onClick={() => browse(path.slice(0, i))}><bdi>{name}</bdi></button>
          </span>)}
      </nav>
      {entries.length === 0 ? <p className="desk-empty" role="status">{zh ? '空目录' : 'Empty folder'}</p> :
        <div className="desk-table">
          <table>
            <thead><tr><th>{zh ? '名称' : 'Name'}</th><th>{zh ? '大小' : 'Size'}</th><th>{zh ? '修改时间' : 'Modified'}</th></tr></thead>
            <tbody>{entries.map(entry => <tr key={entry.name}>
              <td>{entry.directory
                ? <button type="button" onClick={() => browse([...path, entry.name])}>
                    <Icon name="chevron-right" size={16} /><bdi>{entry.name}</bdi>
                  </button>
                : <span><Icon name="file-text" size={16} /><bdi>{entry.name}</bdi></span>}</td>
              <td>{size(entry.size_bytes, locale)}</td>
              <td>{date(entry.modified_unix_s, locale)}</td>
            </tr>)}</tbody>
          </table>
        </div>}
    </>}
  </>;
}
