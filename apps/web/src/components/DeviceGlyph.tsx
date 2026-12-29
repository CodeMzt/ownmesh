import { Icon, iconForKind } from '@/components/icons';

const KIND_ICON = {
  client: 'laptop',
  target: 'monitor',
  infrastructure: 'server',
  proxy_only: 'globe',
} as const;

/** Rounded-square device glyph chip. Offline devices are dimmed with a dashed ring (06 §3.4). */
export function DeviceGlyph({
  kind,
  platform,
  status,
  online,
  selected = false,
  size = 'md',
}: {
  kind: string;
  platform?: string | null;
  status?: string;
  online?: boolean;
  selected?: boolean;
  size?: 'sm' | 'md' | 'lg';
}) {
  const mobile = kind === 'client' && /^(android|harmony|harmonyos)$/i.test(platform ?? '');
  const glyph = mobile ? 'smartphone' : KIND_ICON[kind as keyof typeof KIND_ICON] ?? iconForKind(kind);
  const offline = status === 'disabled' || status === 'revoked' || (status === 'active' && online === false);
  const classes = [
    'om-glyph',
    `om-glyph--${size}`,
    selected ? 'is-selected' : '',
    offline ? 'is-offline' : '',
    kind === 'proxy_only' ? 'is-proxy' : '',
  ]
    .filter(Boolean)
    .join(' ');
  return (
    <span className={classes} aria-hidden="true">
      <Icon name={glyph} size={size === 'lg' ? 26 : size === 'sm' ? 15 : 19} strokeWidth={1.6} />
    </span>
  );
}
