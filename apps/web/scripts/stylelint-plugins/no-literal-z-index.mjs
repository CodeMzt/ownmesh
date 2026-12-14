import stylelint from 'stylelint';

const ruleName = 'ownmesh/no-literal-z-index';
const messages = stylelint.utils.ruleMessages(ruleName, {
  rejected: (value) => `Literal z-index "${value}" is not allowed; use var(--om-z-*) tokens.`,
});

const rule = (primary) => (root, result) => {
  if (!primary) return;
  root.walkDecls(/^z-index$/i, (decl) => {
    if (!decl.value.includes('var(--om-z-') && decl.value.trim() !== 'auto') {
      stylelint.utils.report({ result, ruleName, node: decl, message: messages.rejected(decl.value) });
    }
  });
};

rule.ruleName = ruleName;
rule.messages = messages;
export default stylelint.createPlugin(ruleName, rule);
