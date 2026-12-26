'use strict';

// Stand-ins for dom.js on the fake nodes of the unit tests: what it does to
// real ones is covered by the browser tests (web_e2e/redraw.spec.js).
module.exports = {
  // plugins.js writes its source into the plugin frames, so no method shorthand.
  createDOMPatcher: function createDOMPatcher() { return { patch() {}, pressed() { return false; } }; },
  pointerPressed() { return false; },
  setText(node, text) {
    if (node) node.textContent = text == null ? '' : String(text);
  },
  patchChildren(parent, nodes) {
    if (!parent) return;
    parent.childNodes = [];
    nodes.forEach((node) => { if (node) parent.appendChild(node); });
  },
  renderRows(table, body, rows) { this.patchChildren(body, rows); }
};
