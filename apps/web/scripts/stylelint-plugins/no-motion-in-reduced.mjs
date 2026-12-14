import stylelint from 'stylelint';

const ruleName = 'ownmesh/no-motion-in-reduced-motion';
const messages = stylelint.utils.ruleMessages(ruleName, {
  rejected: (prop, value) =>
    `Motion declaration "${prop}: ${value}" must not appear inside a prefers-reduced-motion block (06 §6).`,
});

function insideReducedMotion(node) {
  let parent = node.parent;
  while (parent) {
    if (parent.type === 'atrule' && /prefers-reduced-motion/i.test(parent.params) && /reduce/i.test(parent.params)) {
      return true;
    }
    parent = parent.parent;
  }
  return false;
}

const rule = (primary) => (root, result) => {
  if (!primary) return;
  root.walkDecls((decl) => {
    const prop = decl.prop.toLowerCase();
    if (!/^(animation|transition)(-|$)/.test(prop)) return;
    if (!insideReducedMotion(decl)) return;
    const v = decl.value.replace(/!important/gi, '').trim().toLowerCase();
    if (v === 'none' || v.startsWith('0ms') || v.startsWith('0s') || v === 'opacity 1ms linear') return;
    stylelint.utils.report({ result, ruleName, node: decl, message: messages.rejected(prop, decl.value) });
  });
};

rule.ruleName = ruleName;
rule.messages = messages;
export default stylelint.createPlugin(ruleName, rule);
