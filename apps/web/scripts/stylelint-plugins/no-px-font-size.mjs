import stylelint from 'stylelint';

const ruleName = 'ownmesh/no-px-font-size';
const messages = stylelint.utils.ruleMessages(ruleName, {
  rejected: (value) => `Literal px font size "${value}" is not allowed; use var(--om-text-*-size) tokens.`,
});

const rule = (primary) => (root, result) => {
  if (!primary) return;
  root.walkDecls(/^font-size$/i, (decl) => {
    if (/\b\d+(\.\d+)?px\b/i.test(decl.value)) {
      stylelint.utils.report({ result, ruleName, node: decl, message: messages.rejected(decl.value) });
    }
  });
};

rule.ruleName = ruleName;
rule.messages = messages;
export default stylelint.createPlugin(ruleName, rule);
