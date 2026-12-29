// SPDX-License-Identifier: GPL-3.0-or-later
// Small reactive helper states used by overlay sheets and the step-up dialog.
// They live in their own file so AppStore and overlay components can share types
// without circular imports.

import { TransferItem } from '../core/transfers';

@ObservedV2
export class StepUpState {
  @Trace actionLabelKey: string = '';
  @Trace password: string = '';
  @Trace code: string = '';
  @Trace busy: boolean = false;
  @Trace errorKey: string = '';

  constructor(actionLabelKey: string) {
    this.actionLabelKey = actionLabelKey;
  }
}

@ObservedV2
export class ConfirmState {
  @Trace titleKey: string = '';
  @Trace bodyKey: string = '';
  @Trace confirmLabelKey: string = '';
  @Trace actionId: string = '';
  @Trace targetId: string = '';
  @Trace busy: boolean = false;
  @Trace errorKey: string = '';
  @Trace danger: boolean = true;

  constructor(actionId: string, titleKey: string, bodyKey: string, confirmLabelKey: string, targetId: string, danger: boolean) {
    this.actionId = actionId;
    this.titleKey = titleKey;
    this.bodyKey = bodyKey;
    this.confirmLabelKey = confirmLabelKey;
    this.targetId = targetId;
    this.danger = danger;
  }
}

@ObservedV2
export class RemoteUiState {
  @Trace targetId: string = '';
  @Trace sessionId: string = '';
  @Trace sessionState: string = 'idle';
  @Trace errorKey: string = '';
  @Trace errorCode: string = '';
  @Trace controlling: boolean = false;
  @Trace cadenceTier: string = 'balanced';
  @Trace requestedRate: number = 30;
  @Trace achievedFps: number | null = null;
  @Trace noticeKey: string = '';
  @Trace passwordPrompt: boolean = false;
  @Trace rememberPassword: boolean = false;
  @Trace canRememberPassword: boolean = false;
  @Trace passwordSaved: boolean = false;
  @Trace passwordDraft: string = '';
  @Trace passwordError: string = '';
  @Trace frameWidth: number = 0;
  @Trace frameHeight: number = 0;
  // Sequence belongs to the engine. The native surface paints frames directly.
  frameSequence: number = 0;
  @Trace title: string = '';
  @Trace pointerX: number = -1;
  @Trace pointerY: number = -1;
  @Trace modCtrl: boolean = false;
  @Trace modAlt: boolean = false;
  @Trace modShift: boolean = false;
  @Trace reconnecting: boolean = false;
  @Trace resumeControlNotice: boolean = false;
  @Trace gestureHintVisible: boolean = true;
}

@ObservedV2
export class FilesUiState {
  @Trace targetId: string = '';
  @Trace pane: string = 'remote';
  @Trace rootToken: string = '';
  @Trace items: TransferItem[] = [];
  @Trace rateLimit: number | null = null;
  @Trace noticeKey: string = '';
  @Trace activeFileName: string = '';
  @Trace activeDirection: string = '';
  @Trace savedUri: string = '';
  @Trace savedName: string = '';
  @Trace savedFolder: string = '';
  @Trace cleanupWarning: boolean = false;
  @Trace uploadConflictName: string = '';
  @Trace uploadConflictDraft: string = '';
  @Trace uploadConflictError: string = '';
  @Trace conflictItemId: string = '';
  @Trace conflictDraftName: string = '';
  @Trace conflictError: string = '';
  @Trace reselectItemId: string = '';
  @Trace queueMessageKey: string = '';
  @Trace simulatedDownloads: number = 0;
  @Trace simulatedUploads: number = 0;
}
