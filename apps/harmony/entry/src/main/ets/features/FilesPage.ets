// SPDX-License-Identifier: GPL-3.0-or-later
// Files workspace (07 §3.7): direct remote directory browsing for the active
// computer, system picker download with saved-location display and open action,
// upload-to-current-directory hidden for read-only grants, rename/cancel on
// name conflict without overwriting, and a single-line progress/cancel bar.
// Folder selection and queue simulation stay gated behind previewMode.

import { arrive, settle } from '../components/Motion';
import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, deviceDisplayName } from '../services/Models';
import { getNativeBridge } from '../services/NativeBridge';
import { RemoteEntry, displayRemotePath, parentRemotePath, joinRemotePath } from '../services/RemoteDirectory';
import { DeviceListStatus, surfaceRadius, NoticeBar, StatusPill, OmButton, InlineButton, SectionTitle, BigTitle, SegmentedTabs } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_LG, RADIUS_SM, FONT_TITLE2, FONT_HEADLINE,
  FONT_BODY, FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_FAMILY_MONO, FIELD_HEIGHT,
  CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE, BREAKPOINT_MEDIUM, BREAKPOINT_EXPANDED, LIST_ROW_MIN_HEIGHT,
} from '../theme/Tokens';
import { TransferItem, percentOf, MAX_QUEUE_DEPTH, ConflictDecision } from '../core/transfers';
import { formatBytes } from '../core/format';

interface PreviewRemoteEntry {
  name: string;
  size: string;
  folder: boolean;
}

@ComponentV2
export struct FilesPage {
  @Param store: AppStore = appStore;
  @Local showQueue: boolean = false;
  private directoryScroll: Scroller = new Scroller();

  @Monitor('store.remotePath', 'store.files.targetId')
  onDirectoryChanged(): void {
    // A refresh of the same folder keeps the reader's place. Navigating
    // to a different folder starts at the top, with the path in view.
    if (!this.store.previewMode && this.store.remoteDirectory.length > 0) {
      this.directoryScroll.scrollToIndex(0, false);
    }
  }

  private pagePadding(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? CONTENT_PADDING_WIDE : CONTENT_PADDING_COMPACT;
  }

  private isWide(): boolean {
    return this.store.widthVp >= BREAKPOINT_EXPANDED;
  }

  private target(): DeviceRecord | null {
    return this.store.filesTarget();
  }

  private selectedTargetName(): string {
    const t = this.target();
    return t !== null ? deviceDisplayName(t) : '';
  }

  private remoteEntries(): PreviewRemoteEntry[] {
    return [
      { name: 'Documents', size: '', folder: true },
      { name: 'Projects', size: '', folder: true },
      { name: 'quarterly-report.pdf', size: '2.4 MiB', folder: false },
      { name: 'backup-2025.tar', size: '18.0 MiB', folder: false },
    ];
  }

  private remoteBrowsingLinked(): boolean {
    return getNativeBridge().info().linked;
  }

  private currentRemotePath(): string {
    return displayRemotePath(this.store.remotePath);
  }

  private canNavigateUp(): boolean {
    return this.remoteBrowsingLinked() && !this.store.remoteListing && !this.store.remoteFileBusy &&
      this.currentRemotePath() !== '/';
  }

  private canRefreshRemote(): boolean {
    return this.remoteBrowsingLinked() && !this.store.remoteListing && !this.store.remoteFileBusy;
  }

  private canUploadRemote(): boolean {
    return this.remoteBrowsingLinked() && !this.store.remoteListing && !this.store.remoteFileBusy &&
      this.store.fileWriteAllowed();
  }

  private canDownloadRemote(): boolean {
    return this.canRefreshRemote() && this.store.fileReadAllowed();
  }

  private openRemoteDirectory(path: string): void {
    if (!this.remoteBrowsingLinked() || this.store.remoteListing || this.store.remoteFileBusy) {
      return;
    }
    this.store.listRemoteDirectory(path);
  }

  private queueCount(): number {
    return this.store.files.items.length;
  }

  private rateOptions(): string[] {
    return ['unlimited', '256', '1024', '4096', '10240'];
  }

  private rateLabels(): string[] {
    return [this.store.t('files.rateUnlimited'), '256 KiB/s', '1 MiB/s', '4 MiB/s', '10 MiB/s'];
  }

  private rateSelected(): string {
    const r = this.store.files.rateLimit;
    return r === null ? 'unlimited' : r.toString();
  }

  private noticeText(): string {
    const key = this.store.files.noticeKey;
    if (key.length === 0) {
      return '';
    }
    if (key === 'files.folderChosen') {
      return this.store.t(key, { 'root': this.store.files.rootToken });
    }
    if (key === 'files.resumedFrom') {
      return this.store.t(key, { 'percent': this.resumedPercent() });
    }
    return this.store.t(key);
  }

  private resumedPercent(): string {
    for (let i = 0; i < this.store.files.items.length; i++) {
      const pct = this.store.files.items[i].resumedFromPercent;
      if (pct !== null) {
        return pct.toString();
      }
    }
    return '0';
  }

  private stateLabelKey(state: string): string {
    if (state === 'queued') return 'files.stateQueued';
    if (state === 'transferring') return 'files.stateTransferring';
    if (state === 'paused') return 'files.statePaused';
    if (state === 'verifying') return 'files.stateVerifying';
    if (state === 'completed') return 'files.stateCompleted';
    if (state === 'failed') return 'files.stateFailed';
    if (state === 'canceled') return 'files.stateCanceled';
    return 'files.stateNeedsReselect';
  }

  private stateTone(state: string): string {
    if (state === 'completed') return 'ok';
    if (state === 'transferring' || state === 'verifying') return 'info';
    if (state === 'failed' || state === 'needs_reselect') return 'danger';
    if (state === 'paused' || state === 'queued') return 'warn';
    return 'neutral';
  }

  private directionLabel(direction: string): string {
    return this.store.t(direction === 'upload' ? 'files.upload' : 'files.download');
  }

  private progressText(item: TransferItem): string {
    const pct = percentOf(item);
    return formatBytes(item.bytesDone) + ' / ' + formatBytes(item.bytesTotal) + (pct !== null ? '  ·  ' + pct.toString() + '%' : '');
  }

  private itemDetail(item: TransferItem): string {
    if (item.conflict === 'pending') return this.store.t('files.conflictWaiting');
    if (item.state === 'needs_reselect') return this.store.t('files.stateNeedsReselect');
    if (item.state === 'failed' && item.errorCode.length > 0) return item.errorCode;
    if (item.restartedFromZero) return this.store.t('files.conflictBody');
    if (item.resumedFromPercent !== null) return this.store.t('files.resumeFrom', { 'percent': item.resumedFromPercent.toString() });
    return '';
  }

  private savedLocationText(): string {
    const f = this.store.files;
    if (f.savedFolder.length > 0) {
      return f.savedFolder + '/' + f.savedName;
    }
    return f.savedName;
  }

  private activeProgressText(): string {
    const f = this.store.files;
    if (f.activeDirection === 'download' && f.activeFileName.length > 0) {
      return this.store.t('files.downloadingFile', { 'name': f.activeFileName });
    }
    if (f.activeDirection === 'upload' && f.activeFileName.length > 0) {
      return this.store.t('files.uploadingFile', { 'name': f.activeFileName });
    }
    return this.store.t('files.transferring');
  }

  @Builder
  targetRow() {
    if (this.store.fileTargets().length === 0 && (!this.store.devicesLoaded || this.store.devicesStale)) {
      DeviceListStatus({ store: this.store })
    } else if (this.store.fileTargets().length === 0) {
      Column({ space: SPACE_2 }) {
        Text(this.store.t('files.noTargetTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.t('files.noTargetBody'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(20)
          .width('100%')
      }
      .width('100%')
      .padding(SPACE_4)
      .backgroundColor($r('app.color.om_status_info_soft'))
      .borderRadius(surfaceRadius(RADIUS_MD))
    } else if (this.store.fileTargets().length > 1) {
      Scroll() {
        Row({ space: SPACE_2 }) {
          ForEach(this.store.fileTargets(), (device: DeviceRecord) => {
            InlineButton({
              label: deviceDisplayName(device),
              kind: this.store.files.targetId === device.id ? 'primary' : 'secondary',
              active: !this.store.remoteFileBusy,
              onTap: () => {
                if (this.store.files.targetId !== device.id) {
                  this.store.selectFilesTarget(device.id);
                }
              },
            })
          }, (device: DeviceRecord) => device.id + ':' + device.access.files + ':' + deviceDisplayName(device))
        }
      }
      .scrollable(ScrollDirection.Horizontal)
      .scrollBar(BarState.Off)
      .align(Alignment.Start)
      .width('100%')
    }
  }

  @Builder
  localPane() {
    Column({ space: SPACE_3 }) {
      Column({ space: SPACE_2 }) {
        Text(this.store.t('files.chooseFolder'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.files.rootToken.length > 0 ? this.store.t('files.folderChosen', { 'root': this.store.files.rootToken }) : this.store.t('files.noFolder'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
        InlineButton({
          label: this.store.t('files.chooseFolder'),
          kind: 'secondary',
          active: this.store.previewMode,
          onTap: () => {
            if (this.store.previewMode) {
              this.store.filesChooseFolder();
            }
          },
        })
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)
      if (this.store.files.rootToken.length > 0) {
        if (!this.store.previewMode) {
          Text(this.store.t('files.engineNotLinkedBody'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .lineHeight(18)
            .width('100%')
        } else {
          Column({ space: 2 }) {
            ForEach(['Documents', 'Projects', 'design-notes.pdf'], (name: string) => {
              Row({ space: SPACE_3 }) {
                Text(name)
                  .fontSize(FONT_CALLOUT)
                  .fontColor($r('app.color.om_ink_primary'))
                  .layoutWeight(1)
              }
              .width('100%')
              .constraintSize({ minHeight: 44 })
            }, (name: string) => name)
          }
          .width('100%')
          .padding({ left: SPACE_4, right: SPACE_4, top: SPACE_2, bottom: SPACE_2 })
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(surfaceRadius(RADIUS_MD))
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        }
      }
      if (this.store.fileWriteAllowed()) {
        OmButton({
          label: this.store.t('files.upload'),
          kind: 'primary',
          active: this.store.previewMode && this.store.files.rootToken.length > 0 && this.store.fileWriteAllowed(),
          onTap: () => {
            this.store.filesUpload();
          },
        })
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
    .transition(arrive())
  }

  @Builder
  fileNotice() {
    NoticeBar({
      text: this.noticeText(),
      tone: this.store.files.cleanupWarning || this.store.files.noticeKey === 'files.transferFailed' ||
        this.store.files.noticeKey === 'files.transferInterrupted' ? 'warn' : 'info',
    })
  }

  @Builder
  savedLocationBar() {
    Row({ space: SPACE_3 }) {
      Column({ space: 2 }) {
        Text(this.store.t('files.savedAt'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_status_ok'))
        Text(this.savedLocationText())
          .fontSize(FONT_CALLOUT)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_primary'))
          .maxLines(2)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
      if (this.store.files.savedUri.length > 0) {
        InlineButton({
          label: this.store.t('files.openSaved'),
          kind: 'secondary',
          onTap: () => {
            this.store.openLastSavedFile();
          },
        })
      }
    }
    .width('100%')
    .padding(SPACE_3)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(VerticalAlign.Center)
    .transition(arrive())
  }

  @Builder
  directoryHeading() {
    Column({ space: 4 }) {
      Row({ space: SPACE_2 }) {
        Text(this.selectedTargetName().length > 0 ? this.selectedTargetName() : this.store.t('files.title'))
          .fontSize(this.store.heightVp < 500 ? FONT_HEADLINE : FONT_TITLE2)
          .fontFamily(this.store.focusTheme() ? 'HarmonyOS Sans' : 'serif')
          .fontWeight(this.store.focusTheme() ? FontWeight.Bold : FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .layoutWeight(1)
        if (!this.store.fileWriteAllowed() && this.target() !== null) {
          StatusPill({ text: this.store.t('permissions.readOnly'), tone: 'neutral' })
        }
      }
      .width('100%')
      Text(this.store.previewMode ? '/home/' + (this.selectedTargetName().length > 0 ? this.selectedTargetName() : 'remote') : this.currentRemotePath())
        .fontSize(FONT_CAPTION)
        .fontFamily(FONT_FAMILY_MONO)
        .fontColor($r('app.color.om_ink_secondary'))
        .width('100%')
        .maxLines(this.store.heightVp < 500 ? 1 : 2)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .ellipsisMode(this.store.heightVp < 500 ? EllipsisMode.START : EllipsisMode.END)
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  directoryActions() {
    if (this.currentRemotePath() !== '/') {
      InlineButton({
        label: this.store.t('files.up'),
        kind: 'secondary',
        active: this.canNavigateUp(),
        onTap: () => {
          this.openRemoteDirectory(parentRemotePath(this.store.remotePath));
        },
      })
    }
    InlineButton({
      label: this.store.t(this.store.remoteListing ? 'transfer.cancel' :
        this.store.directoryFailure !== null ? 'common.retry' : 'common.refresh'),
      kind: 'secondary',
      active: this.store.remoteListing || this.canRefreshRemote(),
      onTap: () => {
        if (this.store.remoteListing) this.store.cancelRemoteListing();
        else this.openRemoteDirectory(this.store.directoryFailure?.path ?? this.store.remotePath);
      },
    })
    if (this.store.fileWriteAllowed()) {
      InlineButton({
        label: this.store.t('files.upload'),
        kind: 'primary',
        active: this.canUploadRemote(),
        onTap: () => {
          this.store.uploadRemoteFile();
        },
      })
    }
  }

  @Builder
  actionStrip() {
    Scroll() {
      Row({ space: SPACE_2 }) {
        this.directoryActions()
      }
    }
    .scrollable(ScrollDirection.Horizontal)
    .scrollBar(BarState.Off)
    .align(this.store.widthVp >= BREAKPOINT_MEDIUM ? Alignment.End : Alignment.Start)
    .constraintSize({ maxWidth: this.store.widthVp >= BREAKPOINT_MEDIUM ? '62%' : '100%' })
  }

  @Builder
  remotePane() {
    Column({ space: SPACE_3 }) {
      Column({ space: SPACE_2 }) {
        if (this.store.widthVp >= BREAKPOINT_MEDIUM && !this.store.previewMode && this.remoteBrowsingLinked()) {
          Row({ space: SPACE_2 }) {
            Column() { this.directoryHeading() }.layoutWeight(1)
            this.actionStrip()
          }.width('100%')
        } else {
          this.directoryHeading()
          if (!this.store.previewMode && this.remoteBrowsingLinked()) {
            this.actionStrip()
          }
        }
      }
      .width('100%')
      .padding({ bottom: SPACE_2 })
      .border({ width: { bottom: 1 }, color: $r('app.color.om_border_strong') })
      .alignItems(HorizontalAlign.Start)

      if (!this.store.previewMode) {
        if (this.store.directoryFailure !== null) {
          NoticeBar({ text: this.store.t(this.store.directoryFailure.key), tone: 'warn' })
        }
        if (!this.remoteBrowsingLinked()) {
          Column({ space: SPACE_2 }) {
            Text(this.store.t('files.remotePathUnavailable'))
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_secondary'))
              .width('100%')
            Text(this.store.t('files.engineNotLinkedBody'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
              .lineHeight(18)
              .width('100%')
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(surfaceRadius(RADIUS_MD))
        } else if (this.store.remoteListing && this.store.remoteDirectory.length === 0) {
          Row({ space: SPACE_3 }) {
            if (!this.store.reduceMotion) {
              LoadingProgress().width(20).height(20).color($r('app.color.om_accent'))
            }
            Text(this.store.t('files.loadingDirectory'))
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_secondary'))
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(surfaceRadius(RADIUS_MD))
        } else if (this.store.remoteDirectory.length === 0 && this.store.directoryFailure === null) {
          Column({ space: SPACE_2 }) {
            Text(this.store.t('files.directoryEmpty'))
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_secondary'))
              .width('100%')
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(surfaceRadius(RADIUS_MD))
        } else if (this.store.remoteDirectory.length > 0) {
          List({ scroller: this.directoryScroll }) {
            Repeat<RemoteEntry>(this.store.remoteDirectory)
              .each((row: RepeatItem<RemoteEntry>) => {
                ListItem() {
                  if (row.item.isDirectory) {
                    Button({ type: ButtonType.Normal }) {
                      Row({ space: SPACE_3 }) {
                        Text('▸').fontSize(FONT_HEADLINE).fontColor($r('app.color.om_accent'))
                        Text(row.item.name)
                          .fontSize(FONT_CALLOUT)
                          .fontWeight(FontWeight.Medium)
                          .fontColor($r('app.color.om_ink_primary'))
                          .maxLines(1)
                          .textOverflow({ overflow: TextOverflow.Ellipsis })
                          .layoutWeight(1)
                      }
                      .width('100%')
                    }
                    .width('100%')
                    .padding({ top: SPACE_2, bottom: SPACE_2 })
                    .constraintSize({ minHeight: LIST_ROW_MIN_HEIGHT })
                    .backgroundColor(Color.Transparent)
                    .enabled(this.canRefreshRemote())
                    .onClick(() => {
                      const next = joinRemotePath(this.store.remotePath, row.item.name);
                      if (next !== null) this.openRemoteDirectory(next);
                    })
                  } else {
                    Row({ space: SPACE_3 }) {
                      Column({ space: 2 }) {
                        Text(row.item.name)
                          .fontSize(FONT_CALLOUT)
                          .fontColor($r('app.color.om_ink_primary'))
                          .maxLines(1)
                          .textOverflow({ overflow: TextOverflow.Ellipsis })
                        Text(formatBytes(row.item.size))
                          .fontSize(FONT_CAPTION)
                          .fontFamily(FONT_FAMILY_MONO)
                          .fontColor($r('app.color.om_ink_secondary'))
                      }
                      .layoutWeight(1)
                      .alignItems(HorizontalAlign.Start)
                      InlineButton({
                        label: this.store.t('files.download'),
                        kind: 'secondary',
                        active: this.canDownloadRemote(),
                        onTap: () => {
                          if (this.canDownloadRemote()) this.store.downloadRemoteFile(row.item);
                        },
                      })
                    }
                    .width('100%')
                    .constraintSize({ minHeight: LIST_ROW_MIN_HEIGHT })
                    .padding({ top: SPACE_2, bottom: SPACE_2 })
                  }
                }
              })
              .key((entry: RemoteEntry) => entry.kind + ':' + entry.name)
              .virtualScroll()
          }
          .layoutWeight(1)
          .divider({ strokeWidth: 1, color: $r('app.color.om_border_subtle') })
          .edgeEffect(EdgeEffect.Spring)
          .scrollBar(BarState.Auto)
          .opacity(this.store.remoteListing ? 0.64 : 1)
          .animation(settle())
          .transition(arrive(5))
          .width('100%')
          .padding({ left: SPACE_4, right: SPACE_4 })
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(surfaceRadius(RADIUS_MD))
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        }
      } else {
        Column() {
          ForEach(this.remoteEntries(), (entry: PreviewRemoteEntry) => {
            Row({ space: SPACE_3 }) {
              Text(entry.folder ? '▸' : '·')
                .fontSize(FONT_CALLOUT)
                .fontColor($r('app.color.om_ink_tertiary'))
              Text(entry.name)
                .fontSize(FONT_CALLOUT)
                .fontColor($r('app.color.om_ink_primary'))
                .layoutWeight(1)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
              Text(entry.size)
                .fontSize(FONT_CAPTION)
                .fontFamily(FONT_FAMILY_MONO)
                .fontColor($r('app.color.om_ink_tertiary'))
            }
            .width('100%')
            .constraintSize({ minHeight: 44 })
          }, (entry: PreviewRemoteEntry) => entry.name)
        }
        .width('100%')
        .padding({ left: SPACE_4, right: SPACE_4, top: SPACE_2, bottom: SPACE_2 })
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius(surfaceRadius(RADIUS_MD))
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
        OmButton({
          label: this.store.t('files.download'),
          kind: 'primary',
          active: this.store.previewMode && this.store.fileReadAllowed(),
          onTap: () => {
            this.store.filesDownload();
          },
        })
      }
    }
    .width('100%')
    .layoutWeight(this.store.previewMode ? 0 : 1)
    .alignItems(HorizontalAlign.Start)
    .transition(arrive())
  }

  @Builder
  queueActions(item: TransferItem) {
    Row({ space: SPACE_2 }) {
      if (item.state === 'transferring' || item.state === 'queued' || item.state === 'verifying') {
        InlineButton({ label: this.store.t('transfer.pause'), kind: 'secondary', onTap: () => { this.store.filesPause(item.id); } })
        InlineButton({ label: this.store.t('transfer.cancel'), kind: 'danger', onTap: () => { this.store.filesCancel(item.id); } })
      } else if (item.state === 'paused') {
        InlineButton({
          label: this.store.t('transfer.resume'), kind: 'secondary', active: item.conflict !== 'pending',
          onTap: () => { this.store.filesResume(item.id); },
        })
        InlineButton({ label: this.store.t('transfer.cancel'), kind: 'danger', onTap: () => { this.store.filesCancel(item.id); } })
      } else if (item.state === 'failed') {
        InlineButton({ label: this.store.t('files.retry'), kind: 'primary', onTap: () => { this.store.filesRetry(item.id); } })
        InlineButton({ label: this.store.t('files.remove'), kind: 'secondary', onTap: () => { this.store.filesRemove(item.id); } })
      } else if (item.state === 'needs_reselect') {
        InlineButton({ label: this.store.t('files.reselect'), kind: 'primary', onTap: () => { this.store.filesReselectRequest(item.id); } })
        InlineButton({ label: this.store.t('files.remove'), kind: 'secondary', onTap: () => { this.store.filesRemove(item.id); } })
      } else {
        InlineButton({ label: this.store.t('files.remove'), kind: 'secondary', onTap: () => { this.store.filesRemove(item.id); } })
      }
    }
    .width('100%')
  }

  @Builder
  queueSection() {
    Column({ space: SPACE_3 }) {
      Row({ space: SPACE_3 }) {
        Text(this.store.t('files.queue'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        Text(this.queueCount().toString() + ' / ' + MAX_QUEUE_DEPTH.toString())
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_tertiary'))
      }
      .width('100%')
      SegmentedTabs({
        options: this.rateOptions(),
        labels: this.rateLabels(),
        selected: this.rateSelected(),
        compactMode: true,
        onPick: (value: string) => {
          this.store.filesSetRateLimit(value === 'unlimited' ? null : Number(value));
        },
      })
      Row({ space: SPACE_2 }) {
        InlineButton({ label: this.store.t('files.pauseAll'), kind: 'secondary', active: this.queueCount() > 0, onTap: () => { this.store.filesPauseAll(); } })
        InlineButton({ label: this.store.t('files.resumeAll'), kind: 'secondary', active: this.queueCount() > 0, onTap: () => { this.store.filesResumeAll(); } })
      }
      .width('100%')
      if (this.queueCount() === 0) {
        Text(this.store.t('files.queueEmpty'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      } else {
        ForEach(this.store.files.items, (item: TransferItem) => {
          Column({ space: SPACE_2 }) {
            Row({ space: SPACE_2 }) {
              StatusPill({ text: this.directionLabel(item.direction), tone: item.direction === 'upload' ? 'info' : 'ok' })
              Text(item.displayName)
                .fontSize(FONT_HEADLINE)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.om_ink_primary'))
                .layoutWeight(1)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
              StatusPill({ text: this.store.t(this.stateLabelKey(item.state)), tone: this.stateTone(item.state) })
            }
            .width('100%')
            if (item.bytesTotal > 0) {
              Progress({ value: item.bytesDone, total: item.bytesTotal, type: ProgressType.Linear })
                .width('100%')
                .color(item.state === 'failed' || item.state === 'needs_reselect' ? $r('app.color.om_status_danger') :
                  (item.state === 'completed' ? $r('app.color.om_status_ok') : $r('app.color.om_accent')))
                .backgroundColor($r('app.color.om_skeleton_base'))
            }
            Text(this.progressText(item))
              .fontSize(FONT_CAPTION)
              .fontFamily(FONT_FAMILY_MONO)
              .fontColor($r('app.color.om_ink_secondary'))
              .width('100%')
            if (this.itemDetail(item).length > 0) {
              Text(this.itemDetail(item))
                .fontSize(FONT_CAPTION)
                .fontColor(item.state === 'failed' || item.state === 'needs_reselect' ? $r('app.color.om_status_danger') : $r('app.color.om_ink_tertiary'))
                .width('100%')
            }
            this.queueActions(item)
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(surfaceRadius(RADIUS_MD))
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
          .alignItems(HorizontalAlign.Start)
        }, (item: TransferItem) => item.id + item.state + item.displayName + (item.resumedFromPercent !== null ? 'r' + item.resumedFromPercent.toString() : '') + (item.restartedFromZero ? 'z' : ''))
      }
    }
    .width('100%')
    .padding(SPACE_4)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
    .transition(arrive())
  }

  @Builder
  uploadConflictOverlay() {
    Stack({ alignContent: Alignment.Center }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
      Column({ space: SPACE_3 }) {
        Text(this.store.t('files.conflictTitle'))
          .fontSize(FONT_TITLE2)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.t('files.conflictRenameHint', { 'name': this.store.files.uploadConflictName }))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(20)
          .width('100%')
        SectionTitle({ text: this.store.t('files.conflictRenameLabel') })
        TextInput({ placeholder: this.store.t('files.conflictRenameLabel'), text: this.store.files.uploadConflictDraft })
          .height(FIELD_HEIGHT)
          .width('100%')
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(surfaceRadius(RADIUS_SM))
          .fontSize(FONT_BODY)
          .fontColor($r('app.color.om_ink_primary'))
          .onChange((value: string) => {
            this.store.uploadConflictDraftChanged(value);
          })
        if (this.store.files.uploadConflictError.length > 0) {
          NoticeBar({ text: this.store.t(this.store.files.uploadConflictError), tone: 'danger' })
        }
        Row({ space: SPACE_2 }) {
          InlineButton({
            label: this.store.t('common.cancel'),
            kind: 'secondary',
            onTap: () => {
              this.store.cancelUploadConflict();
            },
          })
          Blank()
          InlineButton({
            label: this.store.t('files.conflictRename'),
            kind: 'primary',
            onTap: () => {
              this.store.confirmUploadRename();
            },
          })
        }
        .width('100%')
      }
      .width('90%')
      .transition(arrive(10))
      .constraintSize({ maxWidth: 440 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(surfaceRadius(RADIUS_LG))
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  conflictOverlay() {
    Stack({ alignContent: Alignment.Center }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
      Column({ space: SPACE_3 }) {
        Text(this.store.t('files.conflictTitle'))
          .fontSize(FONT_TITLE2)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.t('files.conflictBody'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(20)
          .width('100%')
        SectionTitle({ text: this.store.t('files.conflictRenameLabel') })
        TextInput({ placeholder: this.store.t('files.conflictRenameLabel'), text: this.store.files.conflictDraftName })
          .height(FIELD_HEIGHT)
          .width('100%')
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(surfaceRadius(RADIUS_SM))
          .fontSize(FONT_BODY)
          .fontColor($r('app.color.om_ink_primary'))
          .onChange((value: string) => {
            this.store.filesConflictDraftChanged(value);
          })
        if (this.store.files.conflictError.length > 0) {
          NoticeBar({ text: this.store.t(this.store.files.conflictError), tone: 'danger' })
        }
        Row({ space: SPACE_2 }) {
          InlineButton({ label: this.store.t('files.conflictRename'), kind: 'primary', onTap: () => { this.store.filesResolveConflict('rename'); } })
          InlineButton({ label: this.store.t('files.conflictSkip'), kind: 'secondary', onTap: () => { this.store.filesResolveConflict('skip'); } })
          InlineButton({ label: this.store.t('common.cancel'), kind: 'danger', onTap: () => { this.store.filesResolveConflict('cancel'); } })
        }
        .width('100%')
      }
      .width('90%')
      .transition(arrive(10))
      .constraintSize({ maxWidth: 460 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(surfaceRadius(RADIUS_LG))
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  reselectOverlay() {
    Stack({ alignContent: Alignment.Center }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
        .onClick(() => {
          this.store.cancelFilesReselect();
        })
      Column({ space: SPACE_3 }) {
        Text(this.store.t('files.reselectTitle'))
          .fontSize(FONT_TITLE2)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.t('files.reselectBody'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(20)
          .width('100%')
        OmButton({ label: this.store.t('files.reselect'), kind: 'primary', onTap: () => { this.store.filesReselectConfirm(); } })
        OmButton({ label: this.store.t('common.cancel'), kind: 'secondary', onTap: () => { this.store.cancelFilesReselect(); } })
      }
      .width('90%')
      .transition(arrive(10))
      .constraintSize({ maxWidth: 440 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(surfaceRadius(RADIUS_LG))
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .height('100%')
  }

  build() {
    Stack({ alignContent: Alignment.TopStart }) {
      Column() {
        if (!this.store.previewMode && this.store.fileTargets().length > 0) {
          // Give the list a bounded viewport. The target, path and operations
          // stay available even when the folder contains thousands of entries.
          Column({ space: this.store.heightVp < 500 ? SPACE_2 : SPACE_4 }) {
            this.targetRow()
            this.remotePane()
          }
          .width('100%')
          .layoutWeight(1)
          .padding({ left: this.pagePadding(), right: this.pagePadding(), top: this.store.heightVp < 500 ? SPACE_2 : SPACE_4, bottom: SPACE_2 })
          .constraintSize({ maxWidth: 1120 })
        } else {
          Scroll() {
            Column({ space: this.store.heightVp < 500 ? SPACE_2 : SPACE_4 }) {
              BigTitle({ title: this.store.t('files.title') })
              if (this.store.previewMode) {
                NoticeBar({ text: this.store.t('shell.previewHint'), tone: 'warn' })
                if (this.noticeText().length > 0) {
                  this.fileNotice()
                }
              }
              this.targetRow()
              if (this.store.previewMode && this.store.fileTargets().length > 0) {
                if (this.isWide()) {
                  Row({ space: SPACE_4 }) {
                    Column() { this.localPane() }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                    Column() { this.remotePane() }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                  }
                  .width('100%')
                  .alignItems(VerticalAlign.Top)
                } else {
                  SegmentedTabs({
                    options: ['remote', 'local'],
                    labels: [this.store.t('files.remote'), this.store.t('files.local')],
                    selected: this.store.files.pane,
                    onPick: (value: string) => { this.store.setFilesPane(value); },
                  })
                  if (this.store.files.pane === 'local') {
                    this.localPane()
                  } else {
                    this.remotePane()
                  }
                }
                if (this.showQueue) {
                  this.queueSection()
                }
              }
            }
            .width('100%')
            .padding({ left: this.pagePadding(), right: this.pagePadding(), top: this.store.heightVp < 500 ? SPACE_2 : SPACE_4, bottom: 24 })
            .constraintSize({ maxWidth: 1120 })
          }
          .width('100%')
          .layoutWeight(1)
          .align(Alignment.Top)
          .scrollBar(BarState.Off)
          .edgeEffect(EdgeEffect.Spring)
        }

        // Single-line active transfer bar with Cancel (07 §3.7).
        if (this.store.remoteFileBusy) {
          Row({ space: SPACE_3 }) {
            if (!this.store.reduceMotion) {
              LoadingProgress().width(20).height(20).color($r('app.color.om_accent'))
            }
            Text(this.activeProgressText())
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_primary'))
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .layoutWeight(1)
            InlineButton({
              label: this.store.t('transfer.cancel'),
              kind: 'danger',
              onTap: () => {
                this.store.cancelRemoteFile();
              },
            })
          }
          .width('100%')
          .padding({ left: SPACE_4, right: SPACE_4, top: SPACE_3, bottom: SPACE_3 })
          .backgroundColor($r('app.color.om_surface_card'))
          .border({ width: { top: 1 }, color: $r('app.color.om_border_subtle') })
          .transition(arrive(8))
          .alignItems(VerticalAlign.Center)
        } else if (!this.store.previewMode && this.store.files.savedName.length > 0 &&
          (this.store.files.noticeKey === 'files.downloadDone' || this.store.files.noticeKey.length === 0)) {
          // Keep completion actions in the progress bar's place, even far down a long listing.
          this.savedLocationBar()
        } else if (!this.store.previewMode && this.noticeText().length > 0) {
          this.fileNotice()
        } else if (this.store.previewMode && this.queueCount() > 0) {
          Row({ space: SPACE_3 }) {
            Text(this.store.t('files.queue') + ' · ' + this.queueCount().toString())
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_primary'))
              .layoutWeight(1)
            InlineButton({
              label: this.store.t(this.showQueue ? 'common.close' : 'common.details'),
              kind: 'secondary',
              onTap: () => {
                this.showQueue = !this.showQueue;
              },
            })
          }
          .width('100%')
          .padding({ left: SPACE_4, right: SPACE_4, top: SPACE_2, bottom: SPACE_2 })
          .backgroundColor($r('app.color.om_surface_card'))
          .border({ width: { top: 1 }, color: $r('app.color.om_border_subtle') })
          .transition(arrive(8))
          .alignItems(VerticalAlign.Center)
        }
      }
      .width('100%')
      .height('100%')
      .transition(arrive())

      if (this.store.files.uploadConflictName.length > 0) {
        this.uploadConflictOverlay()
      }
      if (this.store.files.conflictItemId.length > 0) {
        this.conflictOverlay()
      }
      if (this.store.files.reselectItemId.length > 0) {
        this.reselectOverlay()
      }
    }
    .width('100%')
    .height('100%')
  }
}
