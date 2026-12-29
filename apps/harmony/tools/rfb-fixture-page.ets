// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated RFB fixture test page. Copied only into the disposable fixture HAP
// by tools/build-rfb-fixture-hap.py; never part of the default application.
import native from 'libownmeshremote.so';
import {
  NapiNativeBridge, OwnMeshNativeModule, PostureFrameSink, setNativeBridge,
} from '../services/NativeBridge';
import { parseJsonObject, jsonStr, jsonNum, jsonBool } from '../services/Json';
import { RFB_ALLOWED_ENCODINGS } from '../core/remote';
import { RemoteSurface } from '../pages/RemoteSurface';

class NativeModuleAdapter implements OwnMeshNativeModule {
  engineInfo(): string { return native.engineInfo(); }
  trustVerifyBundle(rawJson: string, expectedFingerprintHex: string, nowMs: number): Promise<string> {
    return native.trustVerifyBundle(rawJson, expectedFingerprintHex, nowMs);
  }
  trustVerifyInventory(rawJson: string, trustStateJson: string, nowMs: number): Promise<string> {
    return native.trustVerifyInventory(rawJson, trustStateJson, nowMs);
  }
  trustSignPairingChallenge(message: string): Promise<string> {
    return native.trustSignPairingChallenge(message);
  }
  remoteOpen(requestJson: string): Promise<string> { return native.remoteOpen(requestJson); }
  remoteClose(sessionId: string): Promise<string> { return native.remoteClose(sessionId); }
  remoteSetPixelFormatCanonical(sessionId: string): Promise<string> {
    return native.remoteSetPixelFormatCanonical(sessionId);
  }
  remoteOfferEncodings(sessionId: string, encodings: number[]): Promise<string> {
    return native.remoteOfferEncodings(sessionId, encodings);
  }
  remoteSetRequestedCadence(sessionId: string, updatesPerSecond: number): Promise<string> {
    return native.remoteSetRequestedCadence(sessionId, updatesPerSecond);
  }
  remotePointer(sessionId: string, buttons: number, x: number, y: number): Promise<string> {
    return native.remotePointer(sessionId, buttons, x, y);
  }
  remoteKey(sessionId: string, keysym: number, down: boolean): Promise<string> {
    return native.remoteKey(sessionId, keysym, down);
  }
  remoteClipboardSend(sessionId: string, text: string): Promise<string> {
    return native.remoteClipboardSend(sessionId, text);
  }
  remoteClipboardReceive(sessionId: string): Promise<string> {
    return native.remoteClipboardReceive(sessionId);
  }
  remoteSelectDisplay(sessionId: string, displayIndex: number): Promise<string> {
    return native.remoteSelectDisplay(sessionId, displayIndex);
  }
  remotePreparePassword(sessionId: string): Promise<string> { return native.remotePreparePassword(sessionId); }
  remoteSubmitPassword(sessionId: string, password: string, remember: boolean): Promise<string> {
    return native.remoteSubmitPassword(sessionId, password, remember);
  }
  registerCallbacks(onState: (sessionId: string, state: string, detailJson: string) => void,
    onClipboard: (sessionId: string, text: string) => void): void {
    native.registerCallbacks(onState, onClipboard);
  }
  attachSurface(sessionId: string, surfaceId: string, width: number, height: number): number {
    return native.attachSurface(sessionId, surfaceId, width, height);
  }
  surfaceStatus(handle: number): number { return native.surfaceStatus(handle); }
  detachSurface(handle: number): number { return native.detachSurface(handle); }
  remoteFrameStats(sessionId: string): string { return native.remoteFrameStats(sessionId); }
  filesBeginUpload(requestJson: string): Promise<string> { return native.filesBeginUpload(requestJson); }
  filesResumeUpload(requestJson: string): Promise<string> { return native.filesResumeUpload(requestJson); }
  filesCommitUpload(transferId: string): Promise<string> { return native.filesCommitUpload(transferId); }
  filesAbortUpload(transferId: string): Promise<string> { return native.filesAbortUpload(transferId); }
  filesTransferStatus(transferId: string): Promise<string> { return native.filesTransferStatus(transferId); }
  filesOpenDirectory(): Promise<string> { return native.filesOpenDirectory(); }
  filesListRemote(sessionId: string, requestJson: string): Promise<string> {
    return native.filesListRemote(sessionId, requestJson);
  }
  async filesDownload(_request: string, _fd: number): Promise<string> { return '{"ok":false,"code":"unsupported"}'; }
  async filesUpload(_request: string, _fd: number): Promise<string> { return '{"ok":false,"code":"unsupported"}'; }
  filesCancelTransfer(_fd: number): boolean { return false; }
}

class FixtureSink implements PostureFrameSink {
  private page: Index;

  constructor(page: Index) {
    this.page = page;
  }

  onFrame(_width: number, _height: number, _sequence: number): void {
  }

  onState(sessionId: string, state: string, detail: string): void {
    this.page.onEngineState(sessionId, state, detail);
  }

  onClipboard(_text: string): void {
  }
}

@Entry
@ComponentV2
struct Index {
  @Local resultLine: string = '';
  @Local statusText: string = 'boot';
  @Local errorText: string = '';
  @Local eventText: string = '';
  @Local lifecycleLine: string = '';
  @Local surfaceVisible: boolean = true;
  private surface: RemoteSurface = new RemoteSurface();
  private bridge: NapiNativeBridge | null = null;
  private sessionId: string = '';
  private pfHex: string = '';
  private offerText: string = '';
  private timer: number = -1;
  private awaiting: string = '';
  private rebuildSawDown: boolean = false;
  private reopenBusy: boolean = false;

  aboutToAppear(): void {
    this.start();
  }

  aboutToDisappear(): void {
    if (this.timer >= 0) {
      clearInterval(this.timer);
      this.timer = -1;
    }
    this.surface.stop();
  }

  onEngineState(_sessionId: string, state: string, detail: string): void {
    const obj = parseJsonObject(detail);
    const code = jsonStr(obj, 'code', '');
    const seq = jsonNum(obj, 'sequence', 0);
    this.eventText = state + (code.length > 0 ? ':' + code : '') + (seq > 0 ? ':' + seq.toString() : '');
    if (state === 'error') {
      this.errorText = 'engine_error ' + code;
    }
  }

  private async start(): Promise<void> {
    try {
      const bridge = new NapiNativeBridge(new NativeModuleAdapter());
      setNativeBridge(bridge);
      this.bridge = bridge;
      bridge.remote().registerSink(new FixtureSink(this));
      const info = bridge.info();
      if (!info.linked) {
        this.errorText = 'bridge_not_linked ' + info.detail;
        this.statusText = 'not_linked';
        return;
      }
      this.statusText = 'engine ' + info.engineVersion;
      if (this.timer < 0) {
        this.timer = setInterval(() => {
          this.poll();
        }, 100);
      }
      await this.connectSession('initial');
    } catch (e) {
      this.errorText = 'exception ' + (e as Error).message;
    }
  }

  private async connectSession(phase: string): Promise<void> {
    const bridge = this.bridge;
    if (bridge === null) {
      return;
    }
    this.statusText = phase === 'initial' ? 'opening' : 'reopening';
    const request = '{"target_id":"fixture-target-01","host":"127.0.0.1","port":5901,' +
      '"transport":"tcp","ssh_host_fingerprint":"SHA256:fixture","remote_grant":"view",' +
      '"clipboard":false,"requested_fps":15,"desktop_password":"ownmesh-fixture-passphrase-v1"}';
    const opened = await bridge.remote().open(request);
    if (!opened.ok) {
      this.errorText = 'open_failed ' + opened.code + ' ' + opened.payload;
      this.statusText = 'open_failed';
      if (phase === 'reopen') {
        this.lifecycleLine = 'close reopen FAILED ' + opened.code;
        this.awaiting = '';
      }
      return;
    }
    const openedData = parseJsonObject(opened.payload);
    const session = jsonStr(openedData, 'sessionId', '');
    const width = jsonNum(openedData, 'width', 0);
    const height = jsonNum(openedData, 'height', 0);
    if (session.length === 0 || width <= 0 || height <= 0) {
      this.errorText = 'invalid_open_payload';
      this.statusText = 'open_payload_error';
      if (phase === 'reopen') {
        this.lifecycleLine = 'close reopen FAILED payload';
        this.awaiting = '';
      }
      return;
    }
    this.sessionId = session;
    this.statusText = 'opened ' + session + ' ' + width.toString() + 'x' + height.toString();
    const pixelFormat = await bridge.remote().setPixelFormatCanonical(session);
    const encodings = await bridge.remote().offerEncodings(session, RFB_ALLOWED_ENCODINGS);
    const cadence = await bridge.remote().setRequestedCadence(session, 15);
    if (!pixelFormat.ok || !encodings.ok || !cadence.ok) {
      this.errorText = 'assert_failed pf=' + pixelFormat.ok.toString() + ' enc=' + encodings.ok.toString() +
        ' cadence=' + cadence.ok.toString();
      this.statusText = 'assert_failed';
      if (phase === 'reopen') {
        this.lifecycleLine = 'close reopen FAILED assertions';
        this.awaiting = '';
      }
      return;
    }
    const pfData = parseJsonObject(pixelFormat.payload);
    const encData = parseJsonObject(encodings.payload);
    this.pfHex = jsonStr(pfData, 'pixel_format_hex', '');
    const encHex = jsonStr(encData, 'encodings_hex', '');
    if (this.pfHex.length !== 40 || encHex.length !== 64) {
      this.errorText = 'missing_protocol_hex';
      this.statusText = 'protocol_hex_error';
      if (phase === 'reopen') {
        this.lifecycleLine = 'close reopen FAILED protocol_hex';
        this.awaiting = '';
      }
      return;
    }
    this.offerText = '[' + RFB_ALLOWED_ENCODINGS.join(',') + ']';
    if (phase === 'reopen') {
      this.awaiting = 'reopen';
    }
    this.surface.start(session, width, height);
    this.statusText = phase === 'initial'
      ? 'attached ' + session + ' ' + width.toString() + 'x' + height.toString()
      : 'reopened ' + session + ' ' + width.toString() + 'x' + height.toString();
  }

  private async closeAndReopen(): Promise<void> {
    const bridge = this.bridge;
    if (bridge === null || this.reopenBusy || this.awaiting.length > 0) {
      return;
    }
    this.reopenBusy = true;
    const oldSession = this.sessionId;
    this.lifecycleLine = '';
    this.surface.stop();
    this.sessionId = '';
    if (oldSession.length > 0) {
      // Fire the close and immediately open a new session without waiting.
      bridge.remote().close(oldSession);
    }
    await this.connectSession('reopen');
    this.reopenBusy = false;
  }

  private rebuildSurface(): void {
    if (this.awaiting.length > 0) {
      return;
    }
    this.lifecycleLine = '';
    this.rebuildSawDown = false;
    this.awaiting = 'rebuild';
    this.surfaceVisible = false;
    setTimeout(() => {
      this.surfaceVisible = true;
    }, 700);
  }

  private poll(): void {
    const bridge = this.bridge;
    if (bridge === null || this.sessionId.length === 0) {
      return;
    }
    const stats = bridge.remote().frameStats(this.sessionId);
    if (!stats.ok) {
      return;
    }
    const obj = parseJsonObject(stats.payload);
    if (obj === null) {
      return;
    }
    const sequence = jsonNum(obj, 'sequence', 0);
    const width = jsonNum(obj, 'width', 0);
    const height = jsonNum(obj, 'height', 0);
    const crc = jsonStr(obj, 'crc32', '');
    const center = jsonStr(obj, 'center', '');
    const status = jsonNum(obj, 'status', 0);
    const presented = jsonBool(obj, 'presented', false);
    if (presented && sequence > 0 && this.resultLine.length === 0 && crc.length === 8 && center.length === 8) {
      // The device line displays presenter CRC plus the locally asserted
      // canonical offer/pf constants. Actual wire bytes are asserted from the
      // host rfbfixture trace (wire-trace-*.json), not from this line.
      this.resultLine = 'frame OK seq=' + sequence.toString() + ' size=' + width.toString() + 'x' +
        height.toString() + ' crc=' + crc + ' offer=' + this.offerText + ' pf=' + this.pfHex;
    }
    if (this.awaiting === 'reopen' && presented && sequence > 0 && crc.length === 8 && center.length === 8) {
      this.lifecycleLine = 'close reopen OK seq=' + sequence.toString() + ' size=' + width.toString() + 'x' +
        height.toString() + ' crc=' + crc + ' center=' + center;
      this.awaiting = '';
    }
    if (this.awaiting === 'rebuild') {
      if (!presented) {
        this.rebuildSawDown = true;
      } else if (this.rebuildSawDown && sequence > 0 && crc.length === 8 && center.length === 8) {
        this.lifecycleLine = 'surface rebuild OK seq=' + sequence.toString() + ' size=' + width.toString() + 'x' +
          height.toString() + ' crc=' + crc + ' center=' + center;
        this.awaiting = '';
      }
    }
    this.statusText = 'presented=' + presented.toString() + ' status=' + status.toString() +
      ' seq=' + sequence.toString() + ' center=' + center + ' crc=' + crc +
      ' size=' + width.toString() + 'x' + height.toString();
  }

  build() {
    Column({ space: 4 }) {
      Text(this.resultLine.length > 0 ? this.resultLine : ('status: ' + this.statusText))
        .fontSize(14)
        .fontColor(Color.Black)
        .width('100%')
        .height(44)
        .backgroundColor(Color.White)
        .padding(4)
      Text('status: ' + this.statusText + ' | error: ' + this.errorText + ' | event: ' + this.eventText)
        .fontSize(11)
        .fontColor(Color.Black)
        .width('100%')
        .height(40)
        .backgroundColor(Color.White)
        .padding(4)
      Text(this.lifecycleLine.length > 0 ? this.lifecycleLine : 'lifecycle: idle')
        .fontSize(12)
        .fontColor(Color.Black)
        .width('100%')
        .height(28)
        .backgroundColor(Color.White)
        .padding(4)
      Row({ space: 8 }) {
        Button('CloseReopen')
          .fontSize(12)
          .height(28)
          .onClick(() => {
            this.closeAndReopen();
          })
        Button('RebuildSurface')
          .fontSize(12)
          .height(28)
          .onClick(() => {
            this.rebuildSurface();
          })
      }
      .width('100%')
      .height(32)
      Stack({ alignContent: Alignment.Center }) {
        if (this.surfaceVisible) {
          XComponent({ type: XComponentType.SURFACE, controller: this.surface })
            .width('100%')
            .height('100%')
        }
      }
      .id('rfbSurfaceBox')
      .width('100%')
      // 600vp at 320dpi is 1200px = 48 * 25 (odd scale), matching 2880px =
      // 64 * 45 so bilinear texel centers land on integer screenshot pixels.
      .height(600)
      .backgroundColor(Color.White)
    }
    .width('100%')
    .height('100%')
    .padding(0)
    .backgroundColor(Color.White)
  }
}
