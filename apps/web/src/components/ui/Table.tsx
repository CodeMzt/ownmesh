import type { ReactNode } from 'react';

export function Table({ children, className, label }: { children: ReactNode; className?: string; label?: string }) {
  return (
    <div className={['om-table-wrap', className].filter(Boolean).join(' ')}>
      <table className="om-table" aria-label={label}>
        {children}
      </table>
    </div>
  );
}
