import stylelint from 'stylelint';

const ruleName = 'ownmesh/no-raw-color';
const messages = stylelint.utils.ruleMessages(ruleName, {
  rejected: (prop, value) =>
    `Raw color literal in "${prop}: ${value}" is not allowed in feature CSS; use --om-* tokens (06 §2, 08 §6).`,
});

const COLOR_FN = /(?:^|[\s(,])(?:rgba?|hsla?|oklch|oklab|lab|lch|color-mix)\(/i;
const HEX = /#[0-9a-f]{3,8}\b/i;

const rule = (primary) => (root, result) => {
  if (!primary) return;
  root.walkDecls((decl) => {
    const prop = decl.prop.toLowerCase();
    if (prop === 'content' || prop.startsWith('--')) return;
    const value = decl.value;
    if (value.includes('var(')) return;
    if (HEX.test(value) || COLOR_FN.test(value) || /^(?:white|black|red|green|blue|gray|grey)$/i.test(value.trim())) {
      stylelint.utils.report({ result, ruleName, node: decl, message: messages.rejected(prop, value) });
    }
  });
};

rule.ruleName = ruleName;
rule.messages = messages;
export default stylelint.createPlugin(ruleName, rule);
