import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { desktop, type RemotePacing } from './bridge';
import { openViewer, type ViewerHandle } from './screen';

const mocks = vi.hoisted(() => {
  class FakeRfb {
    static instances: FakeRfb[] = [];
    options: { shared: boolean; ownmeshClipboardGranted: boolean; ownmeshPacingPreset: string };
    viewOnly = false;
    scaleViewport = false;
    resizeSession = false;
    focusOnClick = false;
    pacingCalls: string[] = [];
    _url: string | null;
    _canvas?: HTMLCanvasElement;
    _display?: { _backbuffer?: HTMLCanvasElement; _renderQ?: unknown[] };

    constructor(_element: HTMLElement, url: string, options: {
      shared: boolean; ownmeshClipboardGranted: boolean; ownmeshPacingPreset: string;
    }) {
      this.options = options;
      this._url = url;
      FakeRfb.instances.push(this);
    }

    addEventListener(): void {}
    disconnect(): void {}
    setRequestPacing(preset: string): void { this.pacingCalls.push(preset); }
  }
  return { FakeRfb, instances: FakeRfb.instances };
});

vi.mock('../third_party/novnc/dist/novnc/core/rfb.js', () => ({ default: mocks.FakeRfb }));
vi.mock('../third_party/novnc/dist/novnc/core/util/logging.js', () => ({ initLogging: vi.fn() }));

const session = {
  session_id: 's1', target_id: 'dev_target', effective_mode: 'view', host_key_verified: true,
};
const bridge = {
  session_id: 's1', single_use: true, port: 4321,
  ws_url: 'ws://127.0.0.1:4321/rfb?token=' + 'a'.repeat(43),
};
const quality = (preset: RemotePacing) => ({
  session_id: 's1', preset, requested_updates_per_s: preset === 'smooth' ? 60 : preset === 'balanced' ? 30 : 15,
  interval_ms: 1000 / (preset === 'smooth' ? 60 : preset === 'balanced' ? 30 : 15),
  continuous_updates: false, enforced_by: 'test',
});

function deferred<T>() {
  let resolve!: (arg: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

async function started(options: { preset?: RemotePacing } = {}): Promise<{ handle: ViewerHandle; rfb: InstanceType<typeof mocks.FakeRfb>; notify: ReturnType<typeof vi.fn> }> {
  const holder = document.createElement('div');
  document.body.append(holder);
  const notify = vi.fn();
  const handle = openViewer(holder, 'dev_target', notify, options);
  await vi.waitFor(() => expect(mocks.instances.length).toBe(1));
  return { handle, rfb: mocks.instances[0], notify };
}

beforeEach(() => {
  mocks.instances.length = 0;
  document.body.innerHTML = '';
  vi.restoreAllMocks();
  vi.spyOn(desktop, 'onDisconnect').mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'openScreen').mockResolvedValue(session);
  vi.spyOn(desktop, 'start').mockResolvedValue(bridge);
  vi.spyOn(desktop, 'closeScreen').mockResolvedValue();
  vi.spyOn(desktop, 'setQuality').mockImplementation(async (_id, preset) => quality(preset));
});
afterEach(() => {
  vi.restoreAllMocks();
  document.body.innerHTML = '';
});

it('uses balanced without an IPC call and keeps view-only permissions while applying a non-default initial preset', async () => {
  const first = await started();
  expect(first.rfb.options).toEqual({
    shared: false, ownmeshClipboardGranted: false, ownmeshPacingPreset: 'balanced',
  });
  expect(first.rfb.viewOnly).toBe(true);
  expect(first.rfb.scaleViewport).toBe(true);
  expect(first.rfb.resizeSession).toBe(false);
  expect(desktop.setQuality).not.toHaveBeenCalled();
  first.handle.stop();

  vi.restoreAllMocks();
  vi.spyOn(desktop, 'onDisconnect').mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'openScreen').mockResolvedValue(session);
  vi.spyOn(desktop, 'start').mockResolvedValue(bridge);
  vi.spyOn(desktop, 'closeScreen').mockResolvedValue();
  const setQuality = vi.spyOn(desktop, 'setQuality').mockResolvedValue(quality('low'));
  mocks.instances.length = 0;
  const second = await started({ preset: 'low' });
  expect(setQuality).toHaveBeenCalledWith('s1', 'low');
  expect(second.rfb.options.ownmeshPacingPreset).toBe('low');
  expect(second.rfb.options.ownmeshClipboardGranted).toBe(false);
  expect(second.rfb.viewOnly).toBe(true);
  second.handle.stop();
});

it('coalesces rapid preset switches to the latest selection without mismatching renderer and Rust', async () => {
  const { handle, rfb, notify } = await started();
  const low = deferred<ReturnType<typeof quality>>();
  const smooth = deferred<ReturnType<typeof quality>>();
  const calls = [low, smooth];
  let index = 0;
  vi.mocked(desktop.setQuality).mockImplementation(() => calls[index++].promise);

  handle.setPacing('low');
  await vi.waitFor(() => expect(index).toBe(1));
  handle.setPacing('smooth');
  expect(index).toBe(1);
  low.resolve(quality('low'));
  await vi.waitFor(() => expect(index).toBe(2));
  expect(rfb.pacingCalls).toEqual([]);
  smooth.resolve(quality('smooth'));
  await vi.waitFor(() => expect(rfb.pacingCalls).toEqual(['smooth']));
  expect(notify).not.toHaveBeenCalledWith('failed', expect.anything());
  expect(desktop.setQuality).toHaveBeenNthCalledWith(1, 's1', 'low');
  expect(desktop.setQuality).toHaveBeenNthCalledWith(2, 's1', 'smooth');
  handle.stop();
});

it('ignores a stale rejected request, fails closed on the latest rejection, and cleans up pending switches on stop', async () => {
  const { handle, notify } = await started();
  const stale = deferred<ReturnType<typeof quality>>();
  const latest = deferred<ReturnType<typeof quality>>();
  const calls = [stale, latest];
  let index = 0;
  vi.mocked(desktop.setQuality).mockImplementation(() => calls[index++].promise);
  handle.setPacing('low');
  await vi.waitFor(() => expect(index).toBe(1));
  handle.setPacing('smooth');
  stale.reject({ code: 'stale_failure' });
  await vi.waitFor(() => expect(index).toBe(2));
  expect(notify).not.toHaveBeenCalledWith('failed', expect.anything());
  latest.resolve(quality('smooth'));
  await vi.waitFor(() => expect(handle.stop).toBeTypeOf('function'));
  expect(desktop.closeScreen).not.toHaveBeenCalled();
  handle.stop();
  expect(desktop.closeScreen).toHaveBeenCalledWith('s1');

  const failure = new Error('quality rejected');
  mocks.instances.length = 0;
  vi.restoreAllMocks();
  vi.spyOn(desktop, 'onDisconnect').mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'openScreen').mockResolvedValue(session);
  vi.spyOn(desktop, 'start').mockResolvedValue(bridge);
  vi.spyOn(desktop, 'closeScreen').mockResolvedValue();
  vi.spyOn(desktop, 'setQuality').mockRejectedValue(failure);
  const second = await started();
  const pending = deferred<ReturnType<typeof quality>>();
  vi.mocked(desktop.setQuality).mockReturnValue(pending.promise);
  second.handle.setPacing('low');
  await vi.waitFor(() => expect(desktop.setQuality).toHaveBeenCalledWith('s1', 'low'));
  second.handle.stop();
  pending.reject(failure);
  await Promise.resolve();
  expect(second.notify).not.toHaveBeenCalledWith('failed', failure);
});

it('fails closed when the latest remote_quality update fails', async () => {
  const { handle, notify } = await started();
  const failure = new Error('quality rejected');
  vi.spyOn(desktop, 'setQuality').mockRejectedValue(failure);
  handle.setPacing('low');
  await vi.waitFor(() => expect(notify).toHaveBeenCalledWith('failed', failure));
  expect(desktop.closeScreen).toHaveBeenCalledWith('s1');
});
