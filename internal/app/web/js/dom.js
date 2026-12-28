(function () {
  'use strict';

  const app = window.VeerApp;
  if (!app) return;

  // Redraws in place. A view that is drawn again every few seconds builds its
  // new nodes and hands them to patch(), which changes the nodes on the page
  // only where they differ. A button keeps its focus, its hover and the click
  // that is under way, and selected text stays selected; a browser drops a
  // click whose element is moved or rebuilt between press and release.
  //
  // - Give rows a `patchKey`: a row is then found again wherever it went.
  //   Nodes without one are matched in order, by tag and first class.
  // - Put listeners on the on… properties (onclick, onchange): those go over
  //   to the node that stays. One from addEventListener stays with the node it
  //   was added to.
  // - Only what differs from the last drawing is written, so what other code
  //   or a person changed since (an opened <details>, aria-expanded of a
  //   trigger) is left alone. Fields take the drawn value unless they have
  //   the focus.
  // - The node a person is in (the focus, or else the selected text) is never
  //   moved: the others move around it. A node taken out and put back loses
  //   its selection and its scroll position.
  // - While a button is pressed inside `parent` the drawing waits for the
  //   release.
  //
  // Plugin pages run this same function in their frame (plugins.js), so it
  // uses nothing from outside itself.
  app.createDOMPatcher = function createDOMPatcher() {
    const HANDLERS = ['onclick', 'onchange', 'oninput', 'onkeydown', 'onfocus', 'onblur', 'onmouseenter', 'onmouseleave', 'ontoggle'];
    const drawn = new WeakMap();
    const waiting = new Map();
    let pressed = null;

    function release() {
      if (!pressed) return;
      pressed = null;
      const drawings = Array.from(waiting);
      waiting.clear();
      drawings.forEach((entry) => patch(entry[0], entry[1]));
    }
    document.addEventListener('pointerdown', (event) => {
      release();
      // A list opened by the press takes the release for itself.
      const target = event.target;
      pressed = target && target.closest && target.closest('select') ? null : target;
    }, true);
    // The click comes right after the release, in the same turn: its own
    // handlers draw at once.
    document.addEventListener('pointerup', () => setTimeout(release, 0), true);
    // A checkbox is ticked before its click is told: a drawing from before the
    // click would untick it under its own handler, so it waits for the timer.
    document.addEventListener('click', (event) => {
      const type = event.target && event.target.type;
      if (type !== 'checkbox' && type !== 'radio') release();
    }, true);
    document.addEventListener('pointercancel', release, true);
    document.addEventListener('pointermove', (event) => { if (event.buttons === 0) release(); }, true);
    window.addEventListener('blur', release);

    function kind(node) {
      if (node.nodeType !== 1) return node.nodeName;
      if (node.patchKey != null) return node.nodeName + '#' + node.patchKey;
      return node.nodeName + '.' + (node.classList[0] || '');
    }

    function attributesOf(node) {
      const all = new Map();
      node.getAttributeNames().forEach((name) => all.set(name, node.getAttribute(name)));
      return all;
    }

    function remember(node) {
      if (node.nodeType !== 1 || drawn.has(node)) return;
      drawn.set(node, attributesOf(node));
      Array.from(node.childNodes).forEach(remember);
    }

    function patchNode(node, next) {
      if (node.nodeType !== 1) {
        const value = next.nodeValue;
        if (node.nodeValue === value) return;
        // A text that only grows (a log) keeps what is selected in it.
        if (value.startsWith(node.nodeValue)) node.appendData(value.slice(node.length));
        else node.nodeValue = value;
        return;
      }
      const before = drawn.get(node) || attributesOf(node);
      const after = attributesOf(next);
      before.forEach((value, name) => { if (!after.has(name)) node.removeAttribute(name); });
      after.forEach((value, name) => { if (before.get(name) !== value) node.setAttribute(name, value); });
      drawn.set(node, after);
      HANDLERS.forEach((name) => { if (node[name] !== next[name]) node[name] = next[name]; });
      const tag = node.nodeName;
      const focused = node === document.activeElement;
      const chosen = node.value;
      // The text inside a <textarea> is its value until something is typed.
      if (tag !== 'TEXTAREA' || !focused) patchList(node, Array.from(next.childNodes));
      // Options that change around the choice of a list a person is in leave the choice.
      if (tag === 'SELECT' && focused && node.value !== chosen) node.value = Array.from(node.options).some((option) => option.value === chosen) ? chosen : next.value;
      if (tag === 'INPUT' && node.checked !== next.checked) node.checked = next.checked;
      if ((tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') && !focused && node.value !== next.value) node.value = next.value;
    }

    // Where a person is in the page: in a focused field, or in selected text.
    function personAt(parent) {
      const active = document.activeElement;
      if (active && active !== parent && parent.contains(active)) return active;
      const selection = window.getSelection ? window.getSelection() : null;
      return selection && !selection.isCollapsed && parent.contains(selection.anchorNode) ? selection.anchorNode : null;
    }

    // The nodes that stay where they are while the others move: the longest
    // run that is in order already, with the node a person is in.
    function inOrder(parent, nodes) {
      const places = new Map(Array.from(parent.childNodes).map((node, index) => [node, index]));
      const at = nodes.map((node) => places.has(node) ? places.get(node) : -1);
      const stay = longestRun(nodes, at);
      if (stay.size === places.size) return stay;
      const person = personAt(parent);
      const held = person ? nodes.findIndex((node, index) => at[index] >= 0 && node.contains(person)) : -1;
      if (held < 0 || stay.has(nodes[held])) return stay;
      return longestRun(nodes, at.map((place, index) => (index < held && place > at[held]) || (index > held && place < at[held]) ? -1 : place));
    }

    function longestRun(nodes, at) {
      const ends = [];
      const previous = [];
      at.forEach((place, index) => {
        if (place < 0) return;
        let low = 0;
        let high = ends.length;
        while (low < high) {
          const middle = (low + high) >> 1;
          if (at[ends[middle]] < place) low = middle + 1;
          else high = middle;
        }
        previous[index] = low ? ends[low - 1] : -1;
        ends[low] = index;
      });
      const stay = new Set();
      for (let index = ends.length ? ends[ends.length - 1] : -1; index >= 0; index = previous[index]) stay.add(nodes[index]);
      return stay;
    }

    function patchList(parent, list) {
      const own = new Set(list);
      const free = new Map();
      Array.from(parent.childNodes).forEach((node) => {
        if (own.has(node)) return;
        const name = kind(node);
        if (free.has(name)) free.get(name).push(node);
        else free.set(name, [node]);
      });
      const nodes = list.map((next) => {
        const same = next.parentNode === parent ? null : free.get(kind(next));
        const node = same && same.shift();
        if (!node) {
          remember(next);
          return next;
        }
        patchNode(node, next);
        return node;
      });
      free.forEach((rest) => rest.forEach((node) => parent.removeChild(node)));
      const stay = inOrder(parent, nodes);
      for (let index = nodes.length - 1, after = null; index >= 0; after = nodes[index], index -= 1) {
        if (!stay.has(nodes[index])) parent.insertBefore(nodes[index], after);
      }
    }

    function patch(parent, nodes) {
      const list = Array.from(nodes).filter((node) => node != null);
      if (pressed && parent.contains(pressed)) {
        waiting.set(parent, list);
        return;
      }
      waiting.delete(parent);
      const focused = document.activeElement;
      patchList(parent, list);
      // Moving a node takes its focus.
      if (focused && focused !== document.activeElement && parent.contains(focused)) focused.focus({ preventScroll: true });
    }

    return { patch, pressed: () => pressed !== null };
  };

  const patcher = app.createDOMPatcher();
  app.patchChildren = patcher.patch;
  app.pointerPressed = patcher.pressed;

  // Writes a text only when it changes: the same text written again still
  // replaces the node a person may be selecting.
  app.setText = function setText(node, text) {
    const value = text == null ? '' : String(text);
    if (node && node.textContent !== value) node.textContent = value;
  };

  // The rows of a table, drawn in place. patchbay.js lays the rows of the
  // resource tables out first.
  app.renderRows = function renderRows(table, body, rows) {
    app.patchChildren(body, rows);
  };
})();
