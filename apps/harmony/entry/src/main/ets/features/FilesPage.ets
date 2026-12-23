// SPDX-License-Identifier: GPL-3.0-or-later
// Files: target selection (files grant from the signed inventory), local/remote
// panes, transfer queue (upload/download/pause/resume/cancel/retry, bounded depth
// 32, one active upload + one active download), no-overwrite conflict prompt
// (Rename / Skip / Cancel), needs_reselect recovery, and host ownmesh-transfer
// semantics (opaque host transfer_id, never client temp paths). The Go files
// engine and host ownmesh-transfer are NOT linked in this build: real mode moves
// no bytes; Preview data simulates queue states locally.

import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, deviceDisplayName } from '../services/Models';
import { NoticeBar, StatusPill, OmButton, InlineButton, SectionTitle, BigTitle, SegmentedTabs } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_LG, RADIUS_SM, RADIUS_PILL, FONT_TITLE2, FONT_HEADLINE,
  FONT_BODY, FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_FAMILY_MONO, FIELD_HEIGHT, PRIMARY_BUTTON_HEIGHT,
  CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE, BREAKPOINT_EXPANDED, BREAKPOINT_MEDIUM, LIST_ROW_MIN_HEIGHT,
} from '../theme/Tokens';
import { TransferItem, percentOf, MAX_QUEUE_DEPTH, RATE_LIMIT_OPTIONS_KIB, ConflictDecision } from '../core/transfers';
import { formatBytes, formatPercentBytes } from '../core/format';

interface RemoteEntry {
  name: string;
  size: string;
  folder: boolean;
}

@ComponentV2
export struct FilesPage {
  @Param store: AppStore = appStore;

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

  private remoteEntries(): RemoteEntry[] {
    return [
      { name: 'Documents', size: '', folder: true },
      { name: 'Projects', size: '', folder: true },
      { name: 'quarterly-report.pdf', size: '2.4 MiB', folder: false },
      { name: 'backup-2025.tar', size: '18.0 MiB', folder: false },
    ];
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
    if (state === 'queued') {
      return 'files.stateQueued';
    }
    if (state === 'transferring') {
      return 'files.stateTransferring';
    }
    if (state === 'paused') {
      return 'files.statePaused';
    }
    if (state === 'verifying') {
      return 'files.stateVerifying';
    }
    if (state === 'completed') {
      return 'files.stateCompleted';
    }
    if (state === 'failed') {
      return 'files.stateFailed';
    }
    if (state === 'canceled') {
      return 'files.stateCanceled';
    }
    return 'files.stateNeedsReselect';
  }

  private stateTone(state: string): string {
    if (state === 'completed') {
      return 'ok';
    }
    if (state === 'transferring' || state === 'verifying') {
      return 'info';
    }
    if (state === 'failed' || state === 'needs_reselect') {
      return 'danger';
    }
    if (state === 'paused' || state === 'queued') {
      return 'warn';
    }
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
    if (item.conflict === 'pending') {
      return this.store.t('files.conflictWaiting');
    }
    if (item.state === 'needs_reselect') {
      return this.store.t('files.stateNeedsReselect');
    }
    if (item.state === 'failed' && item.errorCode.length > 0) {
      return item.errorCode;
    }
    if (item.restartedFromZero) {
      return this.store.t('files.conflictBody');
    }
    if (item.resumedFromPercent !== null) {
      return this.store.t('files.resumeFrom', { 'percent': item.resumedFromPercent.toString() });
    }
    return '';
  }

  @Builder
  targetRow() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('files.target') })
      if (this.store.fileTargets().length === 0) {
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
        .borderRadius(RADIUS_MD)
      } else {
        Flex({ wrap: FlexWrap.Wrap }) {
          ForEach(this.store.fileTargets(), (device: DeviceRecord) => {
            Column() {
              InlineButton({
                label: deviceDisplayName(device) + ' · ' + (device.access.files === 'write' ? this.store.t('permissions.readWrite') : this.store.t('permissions.readOnly')),
                kind: this.store.files.targetId === device.id ? 'primary' : 'secondary',
                onTap: () => {
                  this.store.selectFilesTarget(device.id);
                },
              })
            }
            .margin({ right: SPACE_2, bottom: SPACE_2 })
          }, (device: DeviceRecord) => device.id)
        }
        .width('100%')
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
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
          onTap: () => {
            this.store.filesChooseFolder();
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
          .borderRadius(RADIUS_MD)
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        }
      }
      OmButton({
        label: this.store.t('files.upload'),
        kind: 'primary',
        active: this.store.files.rootToken.length > 0 && this.store.fileWriteAllowed(),
        onTap: () => {
          this.store.filesUpload();
        },
      })
      if (!this.store.fileWriteAllowed() && this.target() !== null) {
        Text(this.store.t('files.permissionReadOnly'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  remotePane() {
    Column({ space: SPACE_3 }) {
      Row({ space: SPACE_3 }) {
        Text('/home/' + (this.selectedTargetName().length > 0 ? this.selectedTargetName() : 'remote'))
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_secondary'))
          .layoutWeight(1)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .width('100%')
      if (!this.store.previewMode) {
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
        .borderRadius(RADIUS_MD)
      } else {
        Column() {
          ForEach(this.remoteEntries(), (entry: RemoteEntry) => {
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
          }, (entry: RemoteEntry) => entry.name)
        }
        .width('100%')
        .padding({ left: SPACE_4, right: SPACE_4, top: SPACE_2, bottom: SPACE_2 })
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius(RADIUS_MD)
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
      }
      OmButton({
        label: this.store.t('files.download'),
        kind: 'primary',
        active: this.store.fileReadAllowed(),
        onTap: () => {
          this.store.filesDownload();
        },
      })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  queueActions(item: TransferItem) {
    Row({ space: SPACE_2 }) {
      if (item.state === 'transferring' || item.state === 'queued' || item.state === 'verifying') {
        InlineButton({
          label: this.store.t('transfer.pause'),
          kind: 'secondary',
          onTap: () => {
            this.store.filesPause(item.id);
          },
        })
        InlineButton({
          label: this.store.t('transfer.cancel'),
          kind: 'danger',
          onTap: () => {
            this.store.filesCancel(item.id);
          },
        })
      } else if (item.state === 'paused') {
        InlineButton({
          label: this.store.t('transfer.resume'),
          kind: 'secondary',
          active: item.conflict !== 'pending',
          onTap: () => {
            this.store.filesResume(item.id);
          },
        })
        InlineButton({
          label: this.store.t('transfer.cancel'),
          kind: 'danger',
          onTap: () => {
            this.store.filesCancel(item.id);
          },
        })
      } else if (item.state === 'failed') {
        InlineButton({
          label: this.store.t('files.retry'),
          kind: 'primary',
          onTap: () => {
            this.store.filesRetry(item.id);
          },
        })
        InlineButton({
          label: this.store.t('files.remove'),
          kind: 'secondary',
          onTap: () => {
            this.store.filesRemove(item.id);
          },
        })
      } else if (item.state === 'needs_reselect') {
        InlineButton({
          label: this.store.t('files.reselect'),
          kind: 'primary',
          onTap: () => {
            this.store.filesReselectRequest(item.id);
          },
        })
        InlineButton({
          label: this.store.t('files.remove'),
          kind: 'secondary',
          onTap: () => {
            this.store.filesRemove(item.id);
          },
        })
      } else {
        InlineButton({
          label: this.store.t('files.remove'),
          kind: 'secondary',
          onTap: () => {
            this.store.filesRemove(item.id);
          },
        })
      }
    }
    .width('100%')
  }

  @Builder
  queueSection() {
    Column({ space: SPACE_3 }) {
      Row({ space: SPACE_3 }) {
        Text(this.store.t('files.queue'))
          .fontSize(FONT_TITLE2)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        Text(this.queueCount().toString() + ' / ' + MAX_QUEUE_DEPTH.toString())
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_tertiary'))
      }
      .width('100%')
      Column({ space: SPACE_2 }) {
        SectionTitle({ text: this.store.t('files.rateLimit') })
        SegmentedTabs({
          options: this.rateOptions(),
          labels: this.rateLabels(),
          selected: this.rateSelected(),
          compactMode: true,
          onPick: (value: string) => {
            this.store.filesSetRateLimit(value === 'unlimited' ? null : Number(value));
          },
        })
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)
      Row({ space: SPACE_2 }) {
        InlineButton({
          label: this.store.t('files.pauseAll'),
          kind: 'secondary',
          active: this.queueCount() > 0,
          onTap: () => {
            this.store.filesPauseAll();
          },
        })
        InlineButton({
          label: this.store.t('files.resumeAll'),
          kind: 'secondary',
          active: this.queueCount() > 0,
          onTap: () => {
            this.store.filesResumeAll();
          },
        })
      }
      .width('100%')
      if (this.queueCount() === 0) {
        Text(this.store.t('files.queueEmpty'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
          .padding({ top: 12, bottom: 12 })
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
              StatusPill({
                text: this.store.t(this.stateLabelKey(item.state)),
                tone: this.stateTone(item.state),
              })
            }
            .width('100%')
            if (item.bytesTotal > 0) {
              Progress({ value: item.bytesDone, total: item.bytesTotal, type: ProgressType.Linear })
                .width('100%')
                .color(item.state === 'failed' || item.state === 'needs_reselect' ? $r('app.color.om_status_danger') :
                  (item.state === 'completed' ? $r('app.color.om_status_ok') : $r('app.color.om_accent')))
                .backgroundColor($r('app.color.om_skeleton_base'))
            }
            Row({ space: SPACE_2 }) {
              Text(this.progressText(item))
                .fontSize(FONT_CAPTION)
                .fontFamily(FONT_FAMILY_MONO)
                .fontColor($r('app.color.om_ink_secondary'))
                .layoutWeight(1)
              if (item.transferId.length > 0) {
                Text('transfer ' + item.transferId.substring(Math.max(0, item.transferId.length - 8)))
                  .fontSize(FONT_CAPTION)
                  .fontFamily(FONT_FAMILY_MONO)
                  .fontColor($r('app.color.om_ink_tertiary'))
              }
            }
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
          .borderRadius(RADIUS_MD)
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
          .alignItems(HorizontalAlign.Start)
        }, (item: TransferItem) => item.id + item.state + item.displayName + (item.resumedFromPercent !== null ? 'r' + item.resumedFromPercent.toString() : '') + (item.restartedFromZero ? 'z' : ''))
      }
      Text(this.store.t('files.queueDepth', { 'max': MAX_QUEUE_DEPTH.toString() }))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .width('100%')
      Text(this.store.t('files.hostSemantics'))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .lineHeight(17)
        .width('100%')
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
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
        Text(this.store.files.conflictDraftName)
          .fontSize(FONT_SUBHEAD)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
        SectionTitle({ text: this.store.t('files.conflictRenameLabel') })
        TextInput({ placeholder: this.store.t('files.conflictRenameLabel'), text: this.store.files.conflictDraftName })
          .height(FIELD_HEIGHT)
          .width('100%')
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(RADIUS_SM)
          .fontSize(FONT_BODY)
          .fontColor($r('app.color.om_ink_primary'))
          .onChange((value: string) => {
            this.store.filesConflictDraftChanged(value);
          })
        if (this.store.files.conflictError.length > 0) {
          NoticeBar({ text: this.store.t(this.store.files.conflictError), tone: 'danger' })
        }
        Row({ space: SPACE_2 }) {
          InlineButton({
            label: this.store.t('files.conflictRename'),
            kind: 'primary',
            onTap: () => {
              this.store.filesResolveConflict('rename');
            },
          })
          InlineButton({
            label: this.store.t('files.conflictSkip'),
            kind: 'secondary',
            onTap: () => {
              this.store.filesResolveConflict('skip');
            },
          })
          InlineButton({
            label: this.store.t('common.cancel'),
            kind: 'danger',
            onTap: () => {
              this.store.filesResolveConflict('cancel');
            },
          })
        }
        .width('100%')
      }
      .width('90%')
      .constraintSize({ maxWidth: 460 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(RADIUS_LG)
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
        OmButton({
          label: this.store.t('files.reselect'),
          kind: 'primary',
          onTap: () => {
            this.store.filesReselectConfirm();
          },
        })
        OmButton({
          label: this.store.t('common.cancel'),
          kind: 'secondary',
          onTap: () => {
            this.store.cancelFilesReselect();
          },
        })
      }
      .width('90%')
      .constraintSize({ maxWidth: 460 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(RADIUS_LG)
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .height('100%')
  }

  @Builder
  paneBody() {
    Column({ space: SPACE_4 }) {
      SegmentedTabs({
        options: ['local', 'remote'],
        labels: [this.store.t('files.local'), this.store.t('files.remote')],
        selected: this.store.files.pane,
        onPick: (value: string) => {
          this.store.setFilesPane(value);
        },
      })
      if (this.store.files.pane === 'local') {
        this.localPane()
      } else {
        this.remotePane()
      }
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Stack() {
      Scroll() {
        Column({ space: SPACE_5 }) {
          BigTitle({ title: this.store.t('files.title'), subtitle: this.store.t('files.subtitle') })
          NoticeBar({ text: this.store.t('files.engineNotLinkedBody'), tone: 'warn' })
          if (this.store.previewMode) {
            NoticeBar({ text: this.store.t('files.previewSimulated'), tone: 'info' })
          }
          if (this.noticeText().length > 0) {
            NoticeBar({ text: this.noticeText(), tone: 'info' })
          }
          this.targetRow()
          if (this.store.fileTargets().length > 0) {
            if (this.isWide()) {
              Row({ space: SPACE_4 }) {
                Column() {
                  this.paneBody()
                }
                .layoutWeight(1)
                Column() {
                  this.queueSection()
                }
                .layoutWeight(1)
              }
              .width('100%')
              .alignItems(VerticalAlign.Top)
            } else {
              this.paneBody()
              this.queueSection()
            }
          }
        }
        .width('100%')
        .padding({ left: this.pagePadding(), right: this.pagePadding(), top: SPACE_4, bottom: 32 })
        .constraintSize({ maxWidth: 1240 })
      }
      .width('100%')
      .height('100%')
      .align(Alignment.Top)
      .scrollBar(BarState.Off)
      .edgeEffect(EdgeEffect.Spring)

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
