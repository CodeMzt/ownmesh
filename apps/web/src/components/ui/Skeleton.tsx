import { useT } from '@/i18n';

export function Skeleton({ className }: { className?: string }) {
  return <span className={['om-skel', className].filter(Boolean).join(' ')} aria-hidden="true" />;
}

/** Loading placeholder rows with aria-busy and a visually-hidden loading label (06 §8.10). */
export function SkeletonRows({ rows = 5, label, className }: { rows?: number; label?: string; className?: string }) {
  const t = useT();
  return (
    <div className={['om-skel-group', className].filter(Boolean).join(' ')} aria-busy="true" aria-live="polite">
      <span className="om-sr-only">{label ?? t('common.loading')}</span>
      {Array.from({ length: rows }, (_, i) => (
        <div className="om-skel-row" key={i}>
          <Skeleton className="om-skel--chip" />
          <div className="om-skel-row__lines">
            <Skeleton className="om-skel--line om-skel--w40" />
            <Skeleton className="om-skel--line om-skel--w60" />
          </div>
          <Skeleton className="om-skel--pill" />
        </div>
      ))}
    </div>
  );
}
