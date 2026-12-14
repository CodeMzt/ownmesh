import type { ReactNode } from 'react';

export function PageHeader({ title, subtitle, actions }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="om-pagehead">
      <div className="om-pagehead__text">
        <h1 className="om-pagehead__title" tabIndex={-1}>
          {title}
        </h1>
        {subtitle ? <p className="om-pagehead__subtitle">{subtitle}</p> : null}
      </div>
      {actions ? <div className="om-pagehead__actions">{actions}</div> : null}
    </header>
  );
}
