// SPDX-License-Identifier: GPL-3.0-or-later
// Theme mode handling. Colors come from generated resource qualifiers
// (resources/base/element/color.json and resources/dark/element/color.json) mapped
// from contracts/design/tokens.json. Keep the stored light/dark values for Lines/Focus.
// System follows the OS, explicit choices override
// the application color mode so $r('app.color.*') resolves to the right palette.

import { common, ConfigurationConstant } from '@kit.AbilityKit';

export type ThemeMode = 'system' | 'light' | 'dark';

export function themeModeOf(value: string): ThemeMode {
  if (value === 'light' || value === 'dark') {
    return value;
  }
  return 'system';
}

export function applyThemeMode(context: common.UIAbilityContext, mode: ThemeMode): void {
  try {
    const app = context.getApplicationContext();
    if (mode === 'dark') {
      app.setColorMode(ConfigurationConstant.ColorMode.COLOR_MODE_DARK);
    } else if (mode === 'light') {
      app.setColorMode(ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT);
    } else {
      app.setColorMode(ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET);
    }
  } catch (e) {
    // Resource-qualified colors still follow the system when override fails.
  }
}
