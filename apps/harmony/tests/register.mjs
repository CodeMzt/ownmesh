// SPDX-License-Identifier: GPL-3.0-or-later
// Node ESM resolve hook: lets Node run the extensionless relative imports used by
// the ArkTS/TypeScript core modules (e.g. "./sha256" -> "./sha256.ts"). Test-only.
import { registerHooks } from 'node:module';
import { existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, resolve as resolvePath } from 'node:path';

registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (error) {
      if ((specifier.startsWith('./') || specifier.startsWith('../')) && context.parentURL) {
        const base = dirname(fileURLToPath(context.parentURL));
        const candidate = resolvePath(base, specifier + '.ts');
        if (existsSync(candidate)) {
          return { url: pathToFileURL(candidate).href, shortCircuit: true };
        }
      }
      throw error;
    }
  },
});
