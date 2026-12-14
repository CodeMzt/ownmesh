import { useMemo } from 'react';
import { QrCapacityError, encodeQr, qrSvgPath } from '@/lib/qr';

export interface QRCodeProps {
  /** The compact locator only — never a bundle, token, or membership key. */
  value: string;
  label: string;
  fallbackLabel: string;
  className?: string;
}

/**
 * Renders a QR code as an inline SVG path. Uses the QR matrix encoder in src/lib/qr.ts and
 * picks light modules on a dark canvas in dark mode (dark canvas on light modules in light
 * mode) via tokens, so it stays scannable in both themes without raw colors.
 */
export function QRCode({ value, label, fallbackLabel, className }: QRCodeProps) {
  const result = useMemo(() => {
    try {
      return { ok: true as const, matrix: encodeQr(value) };
    } catch (error) {
      if (error instanceof QrCapacityError) return { ok: false as const };
      return { ok: false as const };
    }
  }, [value]);
  if (!result.ok) {
    return (
      <p className={['om-qr-fallback', className].filter(Boolean).join(' ')} role="note">
        {fallbackLabel}
      </p>
    );
  }
  const { path, viewBox } = qrSvgPath(result.matrix);
  return (
    <div className={['om-qr', className].filter(Boolean).join(' ')} data-qr-version={result.matrix.version}>
      <svg viewBox={viewBox} role="img" aria-label={label} className="om-qr__svg" shapeRendering="crispEdges">
        <path d={path} fill="currentColor" />
      </svg>
    </div>
  );
}
