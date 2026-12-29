import { useEffect, useRef, useState, type ComponentPropsWithoutRef, type PointerEvent } from 'react';
import { Icon } from '@/components/icons';
import type { Target } from './bridge';
import { DeviceBeam } from './DeviceBeam';

interface StageProps {
  targets: Target[];
  recent: string;
  zh: boolean;
  focus: boolean;
  open: (target: Target, where: 'remote' | 'files') => void;
}

interface ContactProps extends Omit<ComponentPropsWithoutRef<'button'>, 'onClick'> {
  activate: () => void;
  preview?: (held: boolean) => void;
}

// Capture keeps the hit area stable while the ink bends. A release outside,
// loss of focus or pointer cancellation must not open or select a computer.
function Contact({ activate, preview, children, ...props }: ContactProps) {
  const contact = useRef<{ id: number; box: DOMRect } | null>(null);
  const blocked = useRef(false);
  const button = useRef<HTMLButtonElement>(null);

  function move(e: PointerEvent<HTMLButtonElement>) {
    const held = contact.current;
    if (!held || held.id !== e.pointerId) return;
    const { left, right, top, bottom, width } = held.box;
    const inside = e.clientX >= left && e.clientX <= right && e.clientY >= top && e.clientY <= bottom;
    const node = e.currentTarget;
    if (node.hasAttribute('data-held') !== inside) {
      node.toggleAttribute('data-held', inside);
      preview?.(inside);
    }
    if (!inside) return;
    const x = Math.min(94, Math.max(6, (e.clientX - left) * 100 / width));
    node.style.setProperty('--touch', x + '%');
    const path = node.querySelector('.desk-nib path');
    if (path) {
      const a = Math.max(0, x - 39), b = Math.min(99, x + 39);
      const m = (a + x) / 2;
      path.setAttribute('d', `M0 45H${a} C${m} 45 ${m} 49 ${x} 49 S${(x + b) / 2} 45 ${b} 45 H99V30`);
    }
  }

  function end(cancel = true) {
    if (!contact.current) return;
    contact.current = null;
    blocked.current = cancel || !button.current?.hasAttribute('data-held');
    button.current?.removeAttribute('data-held');
    preview?.(false);
  }

  return <button type="button" ref={button} {...props}
    onPointerDown={e => {
      if (!e.isPrimary || e.button !== 0) return;
      blocked.current = false;
      contact.current = { id: e.pointerId, box: e.currentTarget.getBoundingClientRect() };
      e.currentTarget.setPointerCapture?.(e.pointerId);
      move(e);
    }}
    onPointerMove={move}
    onPointerUp={e => { if (e.pointerId === contact.current?.id) { move(e); end(false); } }}
    onPointerCancel={() => end()} onLostPointerCapture={() => end()} onBlur={() => end()}
    onKeyDown={e => { if (e.key === 'Escape') end(); }}
    onClick={e => { if (!e.detail || !blocked.current) activate(); }}>
    {children}
  </button>;
}

function permissions(t: Target, zh: boolean) {
  const { remote, files } = t.grant;
  return [
    remote === 'control' ? (zh ? '可接管' : 'Control') : remote === 'view' && (zh ? '仅观看' : 'View only'),
    files === 'write' ? (zh ? '文件读写' : 'Read & write') : files === 'read' && (zh ? '文件只读' : 'Read only'),
  ].filter(Boolean).join(' · ');
}

export function ComputerStage({ targets, recent, focus, zh, open }: StageProps) {
  const [choice, select] = useState('');
  const [press, setPress] = useState('');
  const selected = targets.find(t => t.target_id === choice) ?? targets[0];
  const aimed = targets.find(t => t.target_id === press) ?? selected;
  const previewing = aimed !== selected;
  useEffect(() => {
    const reset = () => setPress('');
    reset();
    window.addEventListener('blur', reset);
    return () => window.removeEventListener('blur', reset);
  }, [focus]);

  function actions(t: Target) {
    const list = (['remote', 'files'] as const).filter(mode => mode === 'remote'
      ? ['view', 'control'].includes(t.grant.remote)
      : ['read', 'write'].includes(t.grant.files));
    return <div className="desk-actions" role="group" aria-label={t.name} inert={focus && previewing}>
      {list.map((mode, i) =>
        <Contact className="desk-open" key={mode} activate={() => open(t, mode)}
          preview={focus ? held => setPress(held ? t.target_id : '') : undefined}>
          {!focus && <svg className="desk-nib" viewBox="0 0 100 50" preserveAspectRatio="none" aria-hidden="true">
            <path vectorEffect="non-scaling-stroke" d="M0 45H99V36" />
          </svg>}
          <Icon name={mode === 'remote' ? 'monitor' : 'file-text'} size={19} />
          <span>{mode === 'remote' ? (zh ? '远程桌面' : 'Remote') : (zh ? '文件' : 'Files')}</span>
          {i === 0 && <Icon name="arrow-right" size={17} />}
        </Contact>)}
    </div>;
  }

  return <div className={focus ? 'desk-focus' : 'desk-lines'} data-files-only={aimed.grant.remote === 'deny'}>
    <ul className="desk-index">
      {targets.map(t => {
        const id = t.target_id;
        const name = <span className="desk-identity">
          <bdi title={t.name}>{t.name}</bdi>
          <small>{id === recent && <span>{zh ? '最近使用' : 'Recently used'}</span>}{permissions(t, zh)}</small>
        </span>;
        return <li key={id} className="desk-computer" data-selected={selected === t} data-aimed={aimed === t}>
          {focus ? <Contact className="desk-station" aria-pressed={selected === t} activate={() => select(id)}
            preview={held => setPress(held ? id : '')}>{name}</Contact>
            : <>{name}{actions(t)}</>}
        </li>;
      })}
    </ul>
    {focus && <>
      <DeviceBeam target={aimed.target_id} pressed={!!press} />
      {actions(aimed)}
    </>}
  </div>;
}
