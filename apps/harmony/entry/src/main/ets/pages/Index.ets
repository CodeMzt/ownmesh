// SPDX-License-Identifier: GPL-3.0-or-later
// Application shell: onboarding / sign-in gates, responsive navigation (bottom tab
// bar on compact & medium widths, navigation rail from the expanded breakpoint),
// feature pages, and global overlays (sheets, step-up dialog, toast).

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
import { StatusPill } from '../components/Ui';
import {
  RADIUS_PILL, RADIUS_MD, FONT_CAPTION, FONT_SUBHEAD, FONT_MICRO, FONT_FAMILY_MONO, TAB_ITEM_HEIGHT,
  BREAKPOINT_EXPANDED, GLASS_NAV_BLUR, SPACE_2, SPACE_3, SPACE_4,
} from '../theme/Tokens';
import { APP_VERSION } from '../services/BuildInfo';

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
    return this.store.widthVp >= BREAKPOINT_EXPANDED;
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
    .height(52)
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
          }
          .width(52)
          .height(28)
          .backgroundColor(this.store.route === item.route ? $r('app.color.om_accent_soft') : Color.Transparent)
          .borderRadius(RADIUS_PILL)
          Text(this.store.t(item.labelKey))
            .fontSize(FONT_MICRO)
            .fontWeight(this.store.route === item.route ? FontWeight.Medium : FontWeight.Regular)
            .fontColor(this.store.route === item.route ? $r('app.color.om_accent') : $r('app.color.om_ink_secondary'))
            .maxLines(1)
        }
        .layoutWeight(1)
        .height(TAB_ITEM_HEIGHT + 6)
        .justifyContent(FlexAlign.Center)
        .onClick(() => {
          this.store.navigate(item.route);
        })
      }, (item: NavItem) => item.route)
    }
    .width('100%')
    .backgroundColor($r('app.color.om_glass_nav'))
    .backdropBlur(GLASS_NAV_BLUR)
    .border({ width: { top: 1 }, color: $r('app.color.om_border_subtle') })
  }

  @Builder
  rail() {
    Column({ space: SPACE_3 }) {
      Image($r('app.media.ownmesh_mark')).width(30).height(30).objectFit(ImageFit.Contain).margin({ top: SPACE_3, bottom: SPACE_3 })
      ForEach(this.railTabs(), (item: NavItem) => {
        Column({ space: 3 }) {
          Image(item.icon)
            .width(22)
            .height(22)
            .objectFit(ImageFit.Contain)
            .opacity(this.store.route === item.route ? 1 : 0.72)
          Text(this.store.t(item.labelKey))
            .fontSize(FONT_MICRO)
            .fontWeight(this.store.route === item.route ? FontWeight.Medium : FontWeight.Regular)
            .fontColor(this.store.route === item.route ? $r('app.color.om_accent') : $r('app.color.om_ink_secondary'))
            .maxLines(1)
        }
        .width(72)
        .padding({ top: 8, bottom: 8 })
        .backgroundColor(this.store.route === item.route ? $r('app.color.om_accent_soft') : Color.Transparent)
        .borderRadius(RADIUS_MD)
        .onClick(() => {
          this.store.navigate(item.route);
        })
      }, (item: NavItem) => item.route)
      Blank()
      if (this.store.previewMode) {
        StatusPill({ text: this.store.t('common.preview'), tone: 'warn' })
      }
      Text(APP_VERSION)
        .fontSize(FONT_CAPTION)
        .fontFamily(FONT_FAMILY_MONO)
        .fontColor($r('app.color.om_ink_tertiary'))
        .margin({ bottom: SPACE_3 })
    }
    .width(92)
    .height('100%')
    .padding({ left: SPACE_2, right: SPACE_2 })
    .backgroundColor($r('app.color.om_glass_nav'))
    .backdropBlur(GLASS_NAV_BLUR)
    .border({ width: { right: 1 }, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Center)
  }

  @Builder
  pageContent() {
    if (this.store.route === 'devices') {
      DevicesPage({ store: this.store })
    } else if (this.store.route === 'remote') {
      RemotePage({ store: this.store })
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
    if (this.isWide()) {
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
      LoadingProgress().width(28).height(28).color($r('app.color.om_accent'))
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
      if (width > 0) {
        this.store.setWidth(width);
      }
    })
  }
}
