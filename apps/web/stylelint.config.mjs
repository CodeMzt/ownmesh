/** Stylelint rules enforcing the OwnMesh design-system contract (06, 08 §6).
 * - Feature CSS must consume generated --om-* tokens; raw hex/rgb colors and px font sizes are rejected.
 * - z-index literals are rejected (use --om-z-* tokens).
 * - Animations/transitions must sit outside prefers-reduced-motion blocks.
 */
export default {
  extends: [],
  plugins: [
    './scripts/stylelint-plugins/no-raw-color.mjs',
    './scripts/stylelint-plugins/no-px-font-size.mjs',
    './scripts/stylelint-plugins/no-literal-z-index.mjs',
    './scripts/stylelint-plugins/no-motion-in-reduced.mjs',
  ],
  ignoreFiles: ['src/styles/tokens.css', 'dist/**', 'node_modules/**'],
  rules: {
    'ownmesh/no-raw-color': true,
    'ownmesh/no-px-font-size': true,
    'ownmesh/no-literal-z-index': true,
    'ownmesh/no-motion-in-reduced-motion': true,
    'color-no-hex': [true, { message: 'Use --om-* tokens instead of raw hex colors (06 §2).' }],
  },
};
