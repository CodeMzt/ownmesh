// SPDX-License-Identifier: GPL-3.0-or-later
// Application shell: onboarding / sign-in gates, responsive navigation (bottom tab
// bar on compact & medium widths, navigation rail from the expanded breakpoint),
// full-screen immersive remote surface, back-press handling, and global overlays.

import { common } from '@kit.AbilityKit';
import {
  appStore, AppStore, GATE_LOADING, GATE_ONBOARDING, GATE_SIGNIN, GATE_SHELL, SHEET_DEVICE, SHEET_CREATE,
  SHEET_BUNDLE, SHEET_CONFIRM,
} from '../services/AppStore';
import {
  StepUpDialog, DeviceSheet, CreateSheet, BundleSheet, ConfirmSheet, ToastBar,
} from '../components/Overlays';
import { OnboardingView } from '../features/OnboardingView';
import { SignInView } from '../features/SignInView';
import { OverviewPage } from '../features/OverviewPage';
import { DevicesPage } from '../features/DevicesPage';
import { RemotePage } from '../features/RemotePage';
import { FilesPage } from '../features/FilesPage';
import { SettingsPage } from '../features/SettingsPage';
import { SecurityPage } from '../features/SecurityPage';
import { StatusPill, useNavigationRail } from '../components/Ui';
import {
  RADIUS_MD, FONT_SUBHEAD, FONT_MICRO, TAB_ITEM_HEIGHT,
  SPACE_2, SPACE_3, SPACE_4,
} from '../theme/Tokens';
import { settle } from '../components/Motion';

interface NavItem {
  route: string;
  labelKey: string;
  icon: Resource;
}

@Entry
@ComponentV2
struct Index {
  @Local store: AppStore = appStore;
  private started: boolean = false;

  aboutToAppear(): void {
    this.bootstrap();
  }

  onBackPress(): boolean {
    if (this.store.gate === GATE_ONBOARDING) {
      const mode = this.store.onboardingMode;
      // Applying can consume a one-time bundle. Leave cancellation to the explicit action.
      if (mode === 'applying') return true;
      if (mode === 'entry' && this.store.trust === null) return false;
      if (mode === 'entry' || mode === 'done') {
        this.store.onboardingCancel();
      } else {
        this.store.onboardingBackToEntry();
      }
      return true;
    }
    if (this.store.gate === GATE_SHELL) {
      return this.store.handleBackPress();
    }
    return false;
  }

  private async bootstrap(): Promise<void> {
    if (this.started) {
      return;
    }
    this.started = true;
    try {
      const context = this.getUIContext().getHostContext() as common.UIAbilityContext;
      await this.store.init(context);
    } catch (e) {
      // Initialization failures leave the loading state visible rather than guessing trust.
    }
    const pending = AppStorage.get<string>('ownmeshDeepLink');
    if (typeof pending === 'string' && pending.length > 0) {
      AppStorage.setOrCreate('ownmeshDeepLink', '');
      this.store.onDeepLink(pending as string);
    }
  }

  private isWide(): boolean {
    return useNavigationRail(this.store.widthVp, this.store.heightVp);
  }

  private isImmersiveRemote(): boolean {
    return this.store.route === 'remote';
  }

  private tabs(): NavItem[] {
    return [
      { route: 'overview', labelKey: 'nav.overview', icon: $r('app.media.ic_overview') },
      { route: 'devices', labelKey: 'nav.devices', icon: $r('app.media.ic_devices') },
      { route: 'remote', labelKey: 'nav.remote', icon: $r('app.media.ic_remote') },
      { route: 'files', labelKey: 'nav.files', icon: $r('app.media.ic_files') },
      { route: 'settings', labelKey: 'nav.settings', icon: $r('app.media.ic_settings') },
    ];
  }

  private railTabs(): NavItem[] {
    const list: NavItem[] = this.tabs();
    list.splice(4, 0, { route: 'security', labelKey: 'nav.security', icon: $r('app.media.ic_security') });
    return list;
  }

  @Builder
  topBar() {
    Row({ space: SPACE_3 }) {
      Image($r('app.media.ownmesh_wordmark')).width(110).height(20).objectFit(ImageFit.Contain)
      Blank()
      if (this.store.previewMode) {
        StatusPill({ text: this.store.t('common.preview'), tone: 'warn' })
      }
    }
    .width('100%')
    .height(48)
    .padding({ left: SPACE_4, right: SPACE_4 })
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  bottomNav() {
    Row() {
      ForEach(this.tabs(), (item: NavItem) => {
        Column({ space: 3 }) {
          Stack({ alignContent: Alignment.Center }) {
            Image(item.icon)
              .width(22)
              .height(22)
              .objectFit(ImageFit.Contain)
              .opacity(this.store.route === item.route ? 1 : 0.72)
              .translate({ y: !this.store.reduceMotion && this.store.route === item.route ? -1.5 : 0 })
              .animation(settle())
          }
          .width(46)
          .height(28)
          .backgroundColor(this.store.route === item.route ? $r('app.color.om_accent_soft') : Color.Transparent)
          .borderRadius(this.store.focusTheme() ? RADIUS_MD : 2)
          .animation(settle())
          Text(this.store.t(item.labelKey))
            .fontSize(FONT_MICRO)
            .fontWeight(this.store.route === item.route ? FontWeight.Medium : FontWeight.Regular)
            .fontColor(this.store.route === item.route ? $r('app.color.om_accent') : $r('app.color.om_ink_secondary'))
            .animation(settle())
            .maxLines(1)
        }
        .layoutWeight(1)
        .height(TAB_ITEM_HEIGHT + 6)
        .accessibilitySelected(this.store.route === item.route)
        .justifyContent(FlexAlign.Center)
        .onClick(() => {
          this.store.navigate(item.route);
        })
      }, (item: NavItem) => item.route)
    }
    .width('100%')
    .backgroundColor($r('app.color.om_surface_canvas'))
    .border({ width: { top: 1 }, color: $r('app.color.om_border_subtle') })
  }

  @Builder
  rail() {
    Scroll() {
      Column({ space: this.store.heightVp < 500 ? 2 : SPACE_3 }) {
        if (this.store.heightVp >= 500) {
          Image($r('app.media.ownmesh_mark')).width(30).height(30).objectFit(ImageFit.Contain).margin({ top: SPACE_3, bottom: SPACE_3 })
        }
        ForEach(this.railTabs(), (item: NavItem) => {
          Column({ space: 3 }) {
            Image(item.icon)
              .width(22)
              .height(22)
              .objectFit(ImageFit.Contain)
              .opacity(this.store.route === item.route ? 1 : 0.72)
              .translate({ y: !this.store.reduceMotion && this.store.route === item.route ? -1.5 : 0 })
              .animation(settle())
            Text(this.store.t(item.labelKey))
              .fontSize(FONT_MICRO)
              .fontWeight(this.store.route === item.route ? FontWeight.Medium : FontWeight.Regular)
              .fontColor(this.store.route === item.route ? $r('app.color.om_accent') : $r('app.color.om_ink_secondary'))
              .animation(settle())
              .maxLines(1)
          }
          .width('100%')
          .constraintSize({ minHeight: 44 })
          .padding({ top: this.store.heightVp < 500 ? 4 : 8, bottom: this.store.heightVp < 500 ? 4 : 8 })
          .backgroundColor(this.store.route === item.route ? $r('app.color.om_accent_soft') : Color.Transparent)
          .borderRadius(this.store.focusTheme() ? RADIUS_MD : 2)
          .animation(settle())
          .accessibilitySelected(this.store.route === item.route)
          .onClick(() => {
            this.store.navigate(item.route);
          })
        }, (item: NavItem) => item.route)
        if (this.store.previewMode) {
          StatusPill({ text: this.store.t('common.preview'), tone: 'warn' })
        }
      }
      .width('100%')
      .padding({ top: SPACE_2, bottom: SPACE_2 })
    }
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .width(this.store.heightVp < 500 ? 68 : 88)
    .height('100%')
    .padding({ left: SPACE_2, right: SPACE_2 })
    .backgroundColor($r('app.color.om_surface_canvas'))
    .border({ width: { right: 1 }, color: $r('app.color.om_border_subtle') })
  }

  @Builder
  pageContent() {
    if (this.store.route === 'devices') {
      DevicesPage({ store: this.store })
    } else if (this.store.route === 'files') {
      FilesPage({ store: this.store })
    } else if (this.store.route === 'settings') {
      SettingsPage({ store: this.store })
    } else if (this.store.route === 'security') {
      SecurityPage({ store: this.store })
    } else {
      OverviewPage({ store: this.store })
    }
  }

  @Builder
  shell() {
    if (this.isImmersiveRemote()) {
      Column() {
        RemotePage({ store: this.store })
      }
      .width('100%')
      .height('100%')
    } else if (this.isWide()) {
      Row() {
        this.rail()
        Column() {
          this.pageContent()
        }
        .layoutWeight(1)
        .height('100%')
      }
      .width('100%')
      .height('100%')
      .alignItems(VerticalAlign.Top)
    } else {
      Column() {
        this.topBar()
        Column() {
          this.pageContent()
        }
        .layoutWeight(1)
        .width('100%')
        this.bottomNav()
      }
      .width('100%')
      .height('100%')
    }
  }

  @Builder
  loadingGate() {
    Column({ space: SPACE_4 }) {
      Image($r('app.media.ownmesh_mark')).width(48).height(48).objectFit(ImageFit.Contain)
      if (!this.store.reduceMotion) {
        LoadingProgress().width(28).height(28).color($r('app.color.om_accent'))
      }
      Text('OwnMesh')
        .fontSize(FONT_SUBHEAD)
        .fontColor($r('app.color.om_ink_secondary'))
    }
    .width('100%')
    .height('100%')
    .justifyContent(FlexAlign.Center)
  }

  build() {
    Stack({ alignContent: Alignment.TopStart }) {
      if (this.store.gate === GATE_ONBOARDING) {
        OnboardingView({ store: this.store })
      } else if (this.store.gate === GATE_SIGNIN) {
        SignInView({ store: this.store })
      } else if (this.store.gate === GATE_SHELL) {
        this.shell()
      } else {
        this.loadingGate()
      }

      if (this.store.sheet === SHEET_DEVICE) {
        DeviceSheet({ store: this.store })
      }
      if (this.store.sheet === SHEET_CREATE) {
        CreateSheet({ store: this.store })
      }
      if (this.store.sheet === SHEET_BUNDLE) {
        BundleSheet({ store: this.store })
      }
      if (this.store.sheet === SHEET_CONFIRM) {
        ConfirmSheet({ store: this.store })
      }
      if (this.store.stepUp !== null) {
        StepUpDialog({ store: this.store })
      }
      if (this.store.toastKey.length > 0) {
        ToastBar({ store: this.store })
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor($r('app.color.om_surface_canvas'))
    .onAreaChange((_oldValue: Area, newValue: Area) => {
      const width = Number(newValue.width);
      const height = Number(newValue.height);
      if (width > 0 && height > 0) {
        this.store.widthVp = width;
        this.store.heightVp = height;
      }
    })
  }
}
