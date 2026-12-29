// SPDX-License-Identifier: GPL-3.0-or-later
export const start: (
  config: string,
  tunFd: number,
  workDir: string,
  iface: string,
  tunName: string,
  netId: number,
) => Promise<boolean>;
export const ready: () => boolean;
export const stop: () => Promise<void>;
export const tunName: (fd: number, ipv4: string, ipv6: string) => string;

declare const bridge: { start: typeof start; ready: typeof ready; stop: typeof stop; tunName: typeof tunName };
export default bridge;
