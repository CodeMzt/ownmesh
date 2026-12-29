// SPDX-License-Identifier: GPL-3.0-or-later
// Entry UIAbility: loads the ArkUI page, forwards foreground/background lifecycle
// to the store (polling pauses and remote ownership is released in background),
// and hands ownmesh://join/v1?... deep links to onboarding for local validation.

import { AbilityConstant, Configuration, ConfigurationConstant, UIAbility, Want } from '@kit.AbilityKit';
import { accessibility } from '@kit.AccessibilityKit';
import { window } from '@kit.ArkUI';
import { appStore } from '../services/AppStore';

export default class EntryAbility extends UIAbility {
  private motionChanged = (reduce: boolean): void => { appStore.reduceMotion = reduce; };

  onCreate(want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    this.onConfigurationUpdate(this.context.config);
    try {
      this.motionChanged(accessibility.isAnimationReduceEnabledSync());
      accessibility.onAnimationReduceStateChange(this.motionChanged);
    } catch (e) {
      // Use still feedback when the platform accessibility service is unavailable.
      this.motionChanged(true);
    }
    this.handleWant(want);
  }

  onConfigurationUpdate(config: Configuration): void {
    if (config.colorMode !== undefined && config.colorMode !== ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET) {
      appStore.darkAppearance = config.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    }
  }

  onDestroy(): void {
    try {
      accessibility.offAnimationReduceStateChange(this.motionChanged);
    } catch (e) {
      // No registration when the service was unavailable.
    }
  }

  onNewWant(want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    this.handleWant(want);
  }

  onForeground(): void {
    appStore.onForeground();
  }

  onBackground(): void {
    appStore.onBackground();
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    try {
      windowStage.loadContent('pages/Index').catch(() => {
        // Load failure leaves the start window; nothing is faked.
      });
    } catch (e) {
      // Window stage unavailable; the ability exits without changing any state.
    }
  }

  private handleWant(want: Want): void {
    const uri: string | undefined = want.uri;
    if (uri === undefined || uri === null || !uri.startsWith('ownmesh://')) {
      return;
    }
    // Kept in AppStorage until Index finishes store initialization.
    AppStorage.setOrCreate('ownmeshDeepLink', uri);
    if (appStore.initialized) {
      AppStorage.setOrCreate('ownmeshDeepLink', '');
      appStore.onDeepLink(uri);
    }
  }
}
