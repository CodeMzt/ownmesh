import wordmarkOnlyLight from '@/assets/brand/ownmesh-wordmark-only.svg';
import wordmarkOnlyDark from '@/assets/brand/ownmesh-wordmark-only-dark.svg';
import { useTheme } from '@/app/providers/ThemeProvider';

/**
 * OwnMesh Orbit mark (geometry from design/brand/ownmesh-mark.svg, 32-unit grid).
 * Ring uses currentColor so it follows ink tokens; the node uses the accent token.
 */
export function BrandMark({ size = 24, className }: { size?: number; className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 32 32"
      width={size}
      height={size}
      fill="none"
      className={className}
      aria-hidden="true"
      focusable="false"
    >
      <path d="M25 14.655A9.1 9.1 0 1 1 17.658 7.052" stroke="currentColor" strokeWidth="2.8" strokeLinecap="round" />
      <circle cx="22.546" cy="9.679" r="3" fill="var(--om-accent)" />
    </svg>
  );
}

/** Mark + outlined wordmark (theme-specific canonical SVG from design/brand/). */
export function BrandWordmark({ className, markSize = 26 }: { className?: string; markSize?: number }) {
  const { resolved } = useTheme();
  return (
    <span className={['om-brandmark', className].filter(Boolean).join(' ')}>
      <BrandMark size={markSize} className="om-brandmark__mark" />
      <img
        src={resolved === 'dark' ? wordmarkOnlyDark : wordmarkOnlyLight}
        alt="OwnMesh"
        className="om-brandmark__word"
        draggable={false}
      />
    </span>
  );
}
