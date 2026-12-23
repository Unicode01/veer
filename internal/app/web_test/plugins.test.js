const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const domStub = require('./dom_stub.js');
const vm = require('node:vm');

function makeNode(tagName, opts = {}) {
  const classes = new Set(String(opts.className || '').split(/\s+/).filter(Boolean));
  const node = {
    tagName: String(tagName || 'div').toUpperCase(),
    className: opts.className || '',
    textContent: opts.text || '',
    title: opts.title || '',
    attributes: {},
    dataset: Object.assign({}, opts.dataset || {}),
    hidden: false,
    style: { setProperty(name, value) { this[name] = String(value); } },
    childNodes: [],
    parentNode: null,
    contentWindow: opts.contentWindow || null,
    classList: {
      add(...names) {
        names.filter(Boolean).forEach((name) => classes.add(String(name)));
        node.className = Array.from(classes).join(' ');
      },
      remove(...names) {
        names.forEach((name) => classes.delete(String(name)));
        node.className = Array.from(classes).join(' ');
      },
      contains(name) {
        return classes.has(String(name));
      },
      toggle(name, force) {
        const enabled = force === undefined ? !classes.has(String(name)) : !!force;
        if (enabled) classes.add(String(name));
        else classes.delete(String(name));
        node.className = Array.from(classes).join(' ');
        return enabled;
      }
    },
    appendChild(child) {
      if (!child) return child;
      if (child.__isFragment) {
        child.childNodes.slice().forEach((grandchild) => node.appendChild(grandchild));
        child.childNodes = [];
        return child;
      }
      child.parentNode = node;
      node.childNodes.push(child);
      return child;
    },
    setAttribute(name, value) {
      node.attributes[String(name)] = value === true ? '' : String(value);
    },
    getAttribute(name) {
      return Object.prototype.hasOwnProperty.call(node.attributes, String(name)) ? node.attributes[String(name)] : null;
    },
    addEventListener() {},
    closest() {
      return makeNode('div');
    }
  };
  if (Array.isArray(opts.children)) opts.children.forEach((child) => node.appendChild(child));
  return node;
}

function appendNodeContent(parent, content) {
  if (content == null || content === false) return;
  if (Array.isArray(content)) {
    content.forEach((item) => appendNodeContent(parent, item));
    return;
  }
  if (typeof content === 'string' || typeof content === 'number') {
    parent.appendChild(makeNode('#text', { text: String(content) }));
    return;
  }
  parent.appendChild(content);
}

function collectText(node) {
  if (!node) return '';
  const parts = [];
  if (node.textContent) parts.push(String(node.textContent));
  (node.childNodes || []).forEach((child) => {
    const text = collectText(child);
    if (text) parts.push(text);
  });
  return parts.join(' ').trim();
}

function collectAttribute(node, name) {
  if (!node) return '';
  const parts = [];
  const value = node.attributes && node.attributes[name];
  if (value) parts.push(String(value));
  (node.childNodes || []).forEach((child) => {
    const text = collectAttribute(child, name);
    if (text) parts.push(text);
  });
  return parts.join('\n').trim();
}

function findNodes(node, predicate, out = []) {
  if (!node) return out;
  if (predicate(node)) out.push(node);
  (node.childNodes || []).forEach((child) => findNodes(child, predicate, out));
  return out;
}

function createHarness() {
  const notifications = [];
  const openedWindows = [];
  const windowListeners = {};
  const elements = {
    pluginsBody: makeNode('tbody'),
    noPlugins: makeNode('p'),
    pluginsCatalogMeta: makeNode('div'),
    pluginsChainMeta: makeNode('div'),
    pluginUIPanel: makeNode('section'),
    pluginUITitle: makeNode('h3'),
    pluginUIMeta: makeNode('p'),
    pluginUIFrame: makeNode('iframe'),
    pluginsPagination: makeNode('div')
  };
  const translations = {
    'plugins.field.after': 'After',
    'plugins.field.attach': 'Attach',
    'plugins.field.before': 'Before',
    'plugins.field.context': 'Context',
    'plugins.field.engine': 'Engine',
    'plugins.field.family': 'Family',
    'plugins.field.hook': 'Hook',
    'plugins.field.interfaces': 'Interfaces',
    'plugins.field.kernelAttachment': 'Kernel attachment',
    'plugins.field.mode': 'Mode',
    'plugins.field.namespace': 'Namespace',
    'plugins.field.netfilterHook': 'Netfilter Hook',
    'plugins.field.packetMetadata': 'Packet metadata',
    'plugins.field.phase': 'Phase',
    'plugins.field.pipeline': 'Pipeline',
    'plugins.field.plugin': 'Plugin',
    'plugins.field.priority': 'Priority',
    'plugins.field.program': 'Program',
    'plugins.field.resolvedOrder': 'Resolved order',
    'plugins.field.slot': 'Slot',
    'plugins.field.stage': 'Stage',
    'plugins.field.status': 'Status',
    'common.actions': 'Actions',
    'common.dash': '-',
    'common.disable': 'Disable',
    'settings.listSeparator': ', ',
    'plugins.disable.title': 'Disable {{name}}?',
    'plugins.disable.message': 'What it set up on the network is taken back at once.',
    'plugins.disable.others': 'These plugins need it and stop with it: {{names}}',
    'common.enable': 'Enable',
    'common.no': 'No',
    'common.noMatches': 'No matches.',
    'common.processing': 'Processing...',
    'common.status': 'Status',
    'common.yes': 'Yes',
    'errors.operationFailed': 'Operation failed: {{message}}',
    'noun.plugin': 'Plugin',
    'plugins.catalog.meta': 'External plugin directory: {{dir}}; external plugin scan: {{enabled}}; external dataplane attach: {{attach}}',
    'plugins.chain.empty': 'TC path: legacy Veer fast path; no external plugins are chained around Veer Core.',
    'plugins.chain.meta': 'TC pipeline: {{chain}}',
    'plugins.chain.slot': 'slot {{slot}}',
    'plugins.chain.forwardPath': 'forward: {{chain}}',
    'plugins.chain.replyPath': 'reply: {{chain}}',
    'plugins.chain.preForward': 'pre_forward[{{chain}}]',
    'plugins.chain.core': 'Veer Core(priority={{priority}})',
    'plugins.chain.postLookup': 'post_lookup[{{chain}}]',
    'plugins.chain.apply': 'Veer apply/redirect',
    'plugins.chain.preReply': 'pre_reply[{{chain}}]',
    'plugins.chain.replyCore': 'Veer Reply Core(priority={{priority}})',
    'plugins.chain.postReply': 'post_reply[{{chain}}]',
    'plugins.chain.replyApply': 'Veer reply rewrite',
    'plugins.empty': 'No plugins matched.',
    'plugins.error': 'Error',
    'plugins.details': 'Details',
    'plugins.open': 'Open',
    'plugins.openFailed': 'Open plugin UI failed: {{message}}',
    'plugins.opening': 'Loading plugin UI...',
    'plugins.popupBlocked': 'The browser blocked the plugin UI popup.',
    'plugins.catalog.title': 'Plugin Catalog',
    'plugins.catalog.dir': 'Dir',
    'plugins.catalog.scan': 'Scan',
    'plugins.catalog.dataplane': 'Dataplane',
    'plugins.catalog.registrationOnly': 'Register only',
    'plugins.catalog.registrationOnlyDetail': '{{engines}} is currently validated and displayed, but not attached as an external plugin hot-path engine.',
    'plugins.catalog.scanOn': 'Enabled',
    'plugins.catalog.scanOff': 'Off',
    'plugins.catalog.hotReload': 'Update monitor',
    'plugins.catalog.hotReloadDetail': 'Plugin update: {{status}}',
    'plugins.catalog.hotReloadIdle': 'Idle',
    'plugins.catalog.hotReloadWatching': 'Watching',
    'plugins.catalog.hotReloadReloaded': 'Applied',
    'plugins.catalog.hotReloadPartial': 'Partial',
    'plugins.catalog.hotReloadError': 'Error',
    'plugins.catalog.hotReloadOff': 'Off',
    'plugins.catalog.updateAvailable': 'Update available',
    'plugins.catalog.lastCheck': 'Checked',
    'plugins.catalog.lastReload': 'Applied',
    'plugins.catalog.fingerprint': 'Fingerprint',
    'plugins.catalog.appliedFingerprint': 'Applied',
    'plugins.catalog.detectedFingerprint': 'Pending',
    'plugins.update.rowDetail': 'Current {{applied}}, on disk {{detected}}: apply it on the host with veer plugin reload {{id}}',
    'plugins.runtime.attachable': 'Attachable',
    'plugins.runtime.attached': 'Attached',
    'plugins.runtime.attachments': 'Attachments',
    'plugins.runtime.builtin': 'Built-in dataplane',
    'plugins.runtime.dataplane': 'Dataplane enabled',
    'plugins.runtime.disabled': 'Disabled',
    'plugins.runtime.error': 'Runtime error',
    'plugins.runtime.invalid': 'Validation failed',
    'plugins.runtime.registered': 'Registered',
    'plugins.source': 'Source',
    'plugins.status.active': 'Loaded',
    'plugins.status.builtin': 'Built-in',
    'plugins.status.disabled': 'Disabled',
    'plugins.status.error': 'Error',
    'plugins.status.pending': 'Pending add',
    'plugins.chain.title': 'TC Pipeline',
    'plugins.chain.legacy': 'legacy Veer',
    'plugins.chain.none': 'No chain',
    'plugins.chain.chained': '{{count}} chained',
    'plugins.chain.preCompact': 'pre x{{count}}',
    'plugins.chain.coreCompact': 'core p{{priority}}',
    'plugins.chain.postCompact': 'post x{{count}}',
    'plugins.chain.applyCompact': 'apply',
    'plugins.chain.preReplyCompact': 'r-pre x{{count}}',
    'plugins.chain.replyCoreCompact': 'r-core p{{priority}}',
    'plugins.chain.postReplyCompact': 'r-post x{{count}}',
    'plugins.chain.replyApplyCompact': 'r-apply',
    'plugins.link.title': 'Plugin Dataplane Chains',
    'plugins.link.desc': 'Shows how this plugin is attached to the Veer pipeline; the current plugin is highlighted.',
    'plugins.link.count': '{{count}} items',
    'plugins.link.interfaceChain': 'Interface Chain',
    'plugins.link.declaredChain': 'Declared Chain',
    'plugins.link.netfilterPlacement': 'Netfilter Placement',
    'plugins.link.unbound': 'unbound',
    'plugins.link.current': 'Current plugin',
    'plugins.link.core': 'Veer Core',
    'plugins.link.apply': 'apply/rewrite',
    'plugins.link.coreCompact': 'core',
    'plugins.link.replyCoreCompact': 'r-core',
    'plugins.link.role': 'Role',
    'plugins.link.direction': 'Direction',
    'plugins.link.type': 'Type',
    'plugins.link.scope': 'Scope',
    'plugins.link.steps': 'Steps',
    'plugins.link.step': '#{{index}}',
    'plugins.link.stepIndex': 'Step',
    'plugins.link.flags': 'Flags',
    'plugins.link.node': 'Node',
    'plugins.ui.assets': 'Static Assets',
    'plugins.ui.emptyTitle': 'No Plugin Selected',
    'plugins.ui.loadedMeta': '{{id}} / {{entry}}',
    'toast.disabled': '{{item}} disabled.',
    'toast.enabled': '{{item}} enabled.'
  };

  const app = {
    ...domStub,
    el: elements,
    __enablePluginTests: true,
    state: {
      locale: 'zh-CN',
      activeRequests: 0,
      plugins: {
        data: [],
        catalog: null,
        sortKey: '',
        sortAsc: true,
        searchQuery: '',
        page: 1,
        pageSize: 10
      }
    },
    t(key, params) {
      let text = Object.prototype.hasOwnProperty.call(translations, key) ? translations[key] : key;
      if (!params) return text;
      return text.replace(/\{\{(\w+)\}\}/g, (_, name) => {
        if (!Object.prototype.hasOwnProperty.call(params, name)) return '';
        return params[name] == null ? '' : String(params[name]);
      });
    },
    createNode(tagName, opts = {}) {
      const node = makeNode(tagName, opts);
      if (opts.attrs) {
        Object.keys(opts.attrs).forEach((key) => {
          const value = opts.attrs[key];
          if (value == null || value === false) return;
          node.setAttribute(key, value === true ? '' : String(value));
        });
      }
      if (opts.dataset) node.dataset = Object.assign({}, opts.dataset);
      return node;
    },
    appendNodeContent,
    createBadgeNode(className, text, title) {
      return makeNode('span', { className: 'badge ' + String(className || ''), text: String(text || ''), title: title || '' });
    },
    createStatusBadgeNode(info, title) {
      return this.createBadgeNode('badge-' + info.badge, info.text, title || '');
    },
    createCell(content, className) {
      const node = makeNode('td', { className: className || '' });
      appendNodeContent(node, content);
      return node;
    },
    emptyCellNode(className) {
      return makeNode('span', { className: className || '', text: '-' });
    },
    clearNode(node) {
      if (node) node.childNodes = [];
    },
    matchesSearch(query, values) {
      const q = String(query || '').toLowerCase();
      return values.some((value) => String(value || '').toLowerCase().includes(q));
    },
    sortByState(list) {
      return list.slice();
    },
    paginateList(st, list) {
      return { items: list.slice(0, st.pageSize || 10) };
    },
    hasActiveFilters(st) {
      return !!(st && st.searchQuery);
    },
    updateSortIndicators() {},
    renderFilterMeta() {},
    renderPagination() {},
    updateEmptyState(node, state) {
      node.textContent = state.message || '';
      node.hidden = false;
    },
    hideEmptyState(node) {
      node.hidden = true;
    },
    toggleTableVisibility(tableId, visible) {
      this.lastTableVisibility = { tableId, visible };
    },
    isAuthenticated() {
      return true;
    },
    async authFetch(url, init) {
      const request = Object.assign({ credentials: 'same-origin' }, init || {});
      request.headers = Object.assign({}, request.headers || {});
      const method = String(request.method || 'GET').toUpperCase();
      if (method !== 'GET' && method !== 'HEAD') request.headers['X-Veer-CSRF'] = 'test-csrf';
      const response = await this.__context.fetch(url, request);
      if (response.status === 401) {
        this.handleUnauthorized(response);
        throw new Error('unauthorized');
      }
      return response;
    },
    handleUnauthorized() {
      this.unauthorizedHandled = true;
    },
    showTokenModal() {
      this.showedTokenModal = true;
    },
    notify(type, message) {
      notifications.push({ type, message });
    }
  };

  const context = vm.createContext({
    window: {
      VeerApp: app,
      addEventListener(type, handler) {
        if (!windowListeners[type]) windowListeners[type] = [];
        windowListeners[type].push(handler);
      },
      setTimeout(fn) {
        if (typeof fn === 'function') fn();
      },
      open() {
        const child = {
          document: { title: '', body: { textContent: '' } },
          location: {
            href: '',
            replace(url) {
              this.href = url;
            }
          },
          closed: false,
          close() {
            this.closed = true;
          }
        };
        openedWindows.push(child);
        return child;
      }
    },
    document: {
      createElement(tagName) {
        return makeNode(tagName);
      },
      createDocumentFragment() {
        return {
          __isFragment: true,
          childNodes: [],
          appendChild(child) {
            this.childNodes.push(child);
            return child;
          }
        };
      },
      querySelectorAll(selector) {
        if (selector === 'iframe[data-plugin-frame="1"]') {
          return [elements.pluginUIFrame].filter((frame) => frame.dataset && frame.dataset.pluginFrame === '1');
        }
        return [];
      }
    },
    fetch: async () => ({ ok: false, status: 404, statusText: 'not found', headers: { get() { return ''; } }, text: async () => '' }),
    Blob: class TestBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.type = opts && opts.type || '';
        app.lastBlob = this;
      }
    },
    URL: {
      createObjectURL() {
        return 'blob:plugin-ui';
      },
      revokeObjectURL(url) {
        app.revokedBlobURL = url;
      }
    },
    btoa(value) {
      return Buffer.from(String(value), 'binary').toString('base64');
    },
    console
  });

  const filePath = path.join(__dirname, '..', 'web', 'js', 'plugins.js');
  vm.runInContext(fs.readFileSync(filePath, 'utf8'), context, { filename: filePath });
  app.__context = context;
  app.__openedWindows = openedWindows;
  app.__notifications = notifications;
  app.__windowListeners = windowListeners;
  return app;
}

function extractVeerPluginHostScript(srcdoc) {
  const match = String(srcdoc || '').match(/<script data-veer-plugin-host>([\s\S]*?)<\/script>/);
  assert.ok(match, 'decorated plugin HTML should include VeerPluginHost script');
  return match[1];
}

function attachPluginHostChildFrame(app) {
  const childListeners = {};
  let timerID = 0;
  const timers = new Map();
  let childWindow;
  const parentWindow = {
    postMessage(message) {
      const handlers = app.__windowListeners.message || [];
      handlers.forEach((handler) => handler({ source: childWindow, data: message }));
    }
  };
  childWindow = {
    parent: parentWindow,
    addEventListener(type, handler) {
      if (!childListeners[type]) childListeners[type] = [];
      childListeners[type].push(handler);
    },
    postMessage(message) {
      const handlers = childListeners.message || [];
      handlers.forEach((handler) => handler({ source: parentWindow, data: message }));
    },
    setTimeout(fn, delay) {
      timerID += 1;
      timers.set(timerID, { fn, delay: delay || 0 });
      return timerID;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    requestAnimationFrame(fn) {
      if (typeof fn === 'function') fn();
      return 1;
    },
    cancelAnimationFrame() {}
  };
  app.el.pluginUIFrame.contentWindow = childWindow;

  const childHead = makeNode('head');
  const childBody = makeNode('body');
  childBody.scrollHeight = 0;
  childBody.offsetHeight = 0;
  const childDocumentElement = makeNode('html');
  childDocumentElement.scrollHeight = 0;
  childDocumentElement.offsetHeight = 0;

  const childDocumentListeners = {};
  // What the browser says about its own tab.
  const browserTab = { hidden: false };
  const childContext = vm.createContext({
    window: childWindow,
    Document: { prototype: { get hidden() { return browserTab.hidden; } } },
    Event: class TestEvent { constructor(type) { this.type = type; } },
    document: {
      dispatchEvent(event) {
        (childDocumentListeners[event.type] || []).forEach((handler) => handler(event));
      },
      head: childHead,
      body: childBody,
      documentElement: childDocumentElement,
      activeElement: childBody,
      addEventListener(type, handler) {
        if (!childDocumentListeners[type]) childDocumentListeners[type] = [];
        childDocumentListeners[type].push(handler);
      },
      createElement(tagName) {
        return makeNode(tagName);
      },
      createTextNode(text) {
        return makeNode('#text', { text: String(text || '') });
      },
      querySelector() {
        return null;
      }
    },
    Node: function TestNode() {},
    // One Blob class for both sides, as a real postMessage keeps a Blob.
    Blob: app.__context.Blob,
    btoa(value) {
      return Buffer.from(String(value), 'binary').toString('base64');
    },
    console
  });
  vm.runInContext(extractVeerPluginHostScript(app.el.pluginUIFrame.srcdoc), childContext, { filename: 'veer-plugin-host.js' });
  app.__child = {
    document: childContext.document,
    Date: vm.runInContext('Date', childContext),
    browserTab,
    fire(type, trusted = true) {
      (childDocumentListeners[type] || []).forEach((handler) => handler({ isTrusted: trusted, target: childContext.document.activeElement }));
    },
    // Runs the timers set for at most this long.
    runTimers(within = Infinity) {
      const due = Array.from(timers.entries()).filter(([, timer]) => timer.delay <= within);
      due.forEach(([id]) => timers.delete(id));
      due.forEach(([, timer]) => timer.fn());
    }
  };
  return childContext.window.VeerPluginHost;
}

test('renderPluginsTable renders builtin and external plugin details', () => {
  const app = createHarness();
  app.state.plugins.catalog = {
    external_plugins_enabled: true,
    directory: 'plugins',
    runtime: { external_dataplane_attach: false, external_dataplane_engines: ['tc', 'xdp'], registration_only_engines: [], core_priority: 1000 },
    hot_reload: {
      enabled: true,
      check_interval_ms: 2000,
      last_check_at: '2026-07-09T01:02:03Z',
      last_check_result: 'unchanged',
      last_reload_at: '2026-07-09T01:03:04Z',
      last_reload_source: 'manual',
      last_reload_result: 'success',
      catalog_fingerprint: 'abcdef1234567890',
      fingerprint_short_hash: 'abcdef123456',
      applied_fingerprint: 'abcdef1234567890',
      applied_fingerprint_short_hash: 'abcdef123456',
      detected_fingerprint: 'abcdef1234567890',
      detected_fingerprint_short_hash: 'abcdef123456'
    }
  };
  app.state.plugins.data = [
    {
      id: 'veer_core',
      status: 'builtin',
      runtime: { mode: 'builtin', attachable: true, attached: true },
      name: 'Veer Core',
      kind: 'pipeline',
      version: 'builtin',
      capabilities: ['kernel_tc'],
      objects: [{ id: 'veer-tc', path: 'builtin:veer-tc' }],
      hooks: [{ id: 'tc-ingress', engine: 'tc', attach: 'ingress', stage: 'forward', priority: 1000, program: 'builtin:veer-tc', mode: 'rewrite' }]
    },
    {
      id: 'packet_observer',
      status: 'active',
      runtime: {
        mode: 'dataplane',
        attachable: true,
        attached: true,
        attachment_count: 1,
        attachments: [{
          hook_id: 'observe-ingress', engine: 'tc', attach: 'ingress', stage: 'pre_forward', interface: 'veer',
          program: 'observer:tc_ingress', priority: 10, before: ['firewall/filter'], after: ['pppoe_client/decap'],
          packet_metadata: [{slot: 0, namespace: 'packet_observer/classification', schema_version: 1, max_bytes: 16, access: 'read_write'}],
          order: 2, chain_slot: 10, status: 'chained'
        }]
      },
      name: 'Packet Observer',
      kind: 'pipeline',
      version: '0.1.0',
      capabilities: ['observe'],
      virtual_interfaces: [{ id: 'vtap0', type: 'logical' }],
      objects: [{ id: 'observer', path: 'observer.o', programs: [{ id: 'tc_ingress', section: 'tc/ingress', type: 'tc' }] }],
      hooks: [{
        id: 'observe-ingress', engine: 'tc', attach: 'ingress', stage: 'forward', priority: 10,
        before: ['firewall/filter'], after: ['pppoe_client/decap'],
        packet_metadata: [{slot: 0, namespace: 'packet_observer/classification', schema_version: 1, max_bytes: 16, access: 'read_write'}],
        program: 'observer.o:tc_ingress', mode: 'observe', interfaces: ['veer']
      }],
      ui: { entry: 'index.html' },
      asset_base_path: '/api/plugins/packet_observer/assets/'
    }
  ];

  app.renderPluginsTable();

  assert.ok(app.el.pluginsBody.childNodes.every((row) => row.childNodes.length === 4));
  const text = collectText(app.el.pluginsBody);
  assert.match(text, /veer/);
  assert.match(text, /packet_observer/);
  assert.match(text, /Loaded/);
  assert.match(text, /Details/);
  assert.match(text, /Open/);
  assert.doesNotMatch(text, /objects=1/);
  const detailLabels = collectAttribute(app.el.pluginsBody, 'aria-label');
  assert.match(detailLabels, /Objects/i);
  assert.match(detailLabels, /Hooks/i);
  assert.match(detailLabels, /before=firewall\/filter/);
  assert.match(detailLabels, /after=pppoe_client\/decap/);
  assert.match(detailLabels, /order=2/);
  assert.match(detailLabels, /metadata=s0:packet_observer\/classification:v1:16B:read_write/);
  assert.match(detailLabels, /chain_slot=10/);
  const detailButtons = app.el.pluginsBody.childNodes
    .flatMap((row) => row.childNodes || [])
    .flatMap((cell) => cell.childNodes || [])
    .flatMap((node) => node.childNodes || [])
    .filter((node) => String(node.className || '').includes('plugin-detail-trigger'));
  assert.equal(detailButtons.length, 2);
  assert.deepEqual(detailButtons.map((node) => node.dataset.pluginId), ['veer_core', 'packet_observer']);
  const toggleButtons = findNodes(app.el.pluginsBody, (node) => String(node.className || '').includes('btn-toggle-plugin'));
  assert.equal(toggleButtons.length, 1);
  assert.equal(toggleButtons[0].dataset.pluginId, 'packet_observer');
  assert.equal(toggleButtons[0].dataset.enabled, '0');
  assert.equal(collectText(toggleButtons[0]), 'Disable');
  assert.match(collectText(app.el.pluginsCatalogMeta), /Plugin Catalog/);
  assert.match(collectText(app.el.pluginsCatalogMeta), /Dir plugins/);
  assert.match(collectText(app.el.pluginsCatalogMeta), /Dataplane No/);
  assert.doesNotMatch(collectText(app.el.pluginsCatalogMeta), /Register only/);
  assert.match(collectText(app.el.pluginsCatalogMeta), /Update monitor Applied/);
  assert.match(collectText(app.el.pluginsCatalogMeta), /Applied abcdef123456/);
  assert.match(app.el.pluginsCatalogMeta.title, /Plugin update: Applied/);
  assert.match(collectText(app.el.pluginsChainMeta), /TC Pipeline/);
  assert.match(collectText(app.el.pluginsChainMeta), /1 chained/);
  assert.match(collectText(app.el.pluginsChainMeta), /pre x1/);
  assert.match(collectText(app.el.pluginsChainMeta), /core p1000/);
  assert.match(collectText(app.el.pluginsChainMeta), /apply/);
  assert.equal(app.el.pluginsChainMeta.title, 'TC pipeline: forward: pre_forward[slot 10 packet_observer.observe-ingress (priority=10)] -> Veer Core(priority=1000) -> Veer apply/redirect');
  assert.deepEqual(app.lastTableVisibility, { tableId: 'pluginsTable', visible: true });
});

// A change on disk is applied on the host (veer plugin reload): the panel
// shows it and offers nothing to apply it with.
test('plugin catalog exposes a pending update without applying it', () => {
  const app = createHarness();
  app.state.plugins.catalog = {
    external_plugins_enabled: true,
    directory: 'plugins',
    runtime: { remote_install_enabled: false },
    hot_reload: {
      enabled: true,
      update_available: true,
      last_check_result: 'update_available',
      applied_fingerprint: 'aaaaaaaaaaaaaaaa',
      applied_fingerprint_short_hash: 'aaaaaaaaaaaa',
      detected_fingerprint: 'bbbbbbbbbbbbbbbb',
      detected_fingerprint_short_hash: 'bbbbbbbbbbbb',
      updates: [{
        plugin_id: 'packet_observer',
        name: 'Packet Observer',
        kind: 'pipeline',
        change: 'modified',
        applied_version: '1.0.0',
        detected_version: '1.1.0'
      }]
    }
  };
  app.state.plugins.data = [{ id: 'packet_observer', name: 'Packet Observer', kind: 'pipeline', version: '1.0.0', status: 'active' }];

  app.renderPluginsTable();

  assert.equal(findNodes(app.el.pluginsBody, (node) => String(node.className || '').includes('plugin-update')).length, 0);
  assert.equal(app.applyPluginUpdate, undefined);
  const version = findNodes(app.el.pluginsBody, (node) => node.textContent === '1.0.0 -> 1.1.0');
  assert.equal(version.length, 1);
  assert.equal(version[0].title, 'Current 1.0.0, on disk 1.1.0: apply it on the host with veer plugin reload packet_observer');
  assert.match(collectText(app.el.pluginsCatalogMeta), /Update monitor Update available/);
  assert.match(collectText(app.el.pluginsCatalogMeta), /Applied aaaaaaaaaaaa/);
  assert.match(collectText(app.el.pluginsCatalogMeta), /Pending bbbbbbbbbbbb/);
});

test('plugin catalog renders a pending addition as a table row', () => {
  const app = createHarness();
  app.state.plugins.catalog = {
    external_plugins_enabled: true,
    directory: 'plugins',
    runtime: { remote_install_enabled: false },
    hot_reload: {
      enabled: true,
      update_available: true,
      updates: [{
        plugin_id: 'new_plugin',
        source: 'new_plugin',
        name: 'New Plugin',
        kind: 'control',
        change: 'added',
        detected_version: '1.0.0'
      }]
    }
  };

  app.renderPluginsTable();

  assert.match(collectText(app.el.pluginsBody), /new_plugin/);
  assert.match(collectText(app.el.pluginsBody), /Pending add/);
  assert.equal(findNodes(app.el.pluginsBody, (node) => String(node.className || '').includes('plugin-update-checkbox')).length, 0);
});

test('every bundled plugin has its place in the sidebar, other plugins follow by page', () => {
  const app = createHarness();
  const root = path.join(__dirname, '..', '..', '..', 'plugins');
  const bundled = fs.readdirSync(root).filter((name) => fs.existsSync(path.join(root, name, 'plugin.json'))).map((name) => {
    const manifest = JSON.parse(fs.readFileSync(path.join(root, name, 'plugin.json'), 'utf8'));
    return { id: manifest.id, name: manifest.name, status: 'active', ui: manifest.control.register.ui, asset_base_path: '/x/' };
  }).filter((plugin) => plugin.ui);
  const other = (id, page) => ({ id, name: id, status: 'active', ui: { entry: 'index.html', page }, asset_base_path: '/x/' });
  app.state.plugins.data = [other('second', 'b'), ...bundled, other('first', 'a')];
  assert.deepEqual(Array.from(app.__pluginPagesForTest(), (page) => page.pluginID), [
    'router_wizard', 'wan_core', 'pppoe_client', 'multiwan', 'lan_core', 'dns_core', 'firewall', 'vpn_core',
    'qos', 'upnp', 'ddns', 'vtolocal', 'packet_observer', 'first', 'second'
  ]);
});

test('reading the plugins notes when, also when it fails', async () => {
  const app = createHarness();
  app.noteListLoad = () => false;
  for (const answer of [async () => ({ plugins: [] }), async () => { throw new Error('unauthorized'); }]) {
    app.state.plugins.readAt = 0;
    app.apiCall = answer;
    await app.loadPlugins();
    assert.ok(Date.now() - app.state.plugins.readAt < 5000, String(app.state.plugins.readAt));
  }
});

test('PLUGIN.md lists exactly the style variables a plugin page gets', () => {
  const app = createHarness();
  app.__context.window.getComputedStyle = () => ({ getPropertyValue: () => 'x' });
  app.__context.document.documentElement = {};
  const given = Object.keys(app.__pluginHostThemeForTest().variables).sort();
  assert.ok(given.length > 40, String(given.length));
  for (const file of ['PLUGIN.md', 'PLUGIN.zh-CN.md']) {
    const text = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'docs', file), 'utf8');
    const rows = text.split(/^#### /m).find((part) => part.split('\n')[0].includes('`--veer-*`')).split('\n').filter((line) => line.startsWith('| `'));
    const listed = new Set(Array.from(rows.join('\n').matchAll(/`(--veer-[a-z0-9-]+)`/g), (match) => match[1]));
    assert.deepEqual(Array.from(listed).sort(), given, file);
  }
});

test('webui.d.ts has every member of the page bridge', () => {
  const app = createHarness();
  const script = extractVeerPluginHostScript(app.__decoratePluginHTMLForTest({ id: 'demo', ui: {} }, '<main></main>'));
  const members = Array.from(new Set(Array.from(script.matchAll(/^\s*host\.([A-Za-z]\w*) = /gm), (match) => match[1])));
  assert.ok(members.includes('patch') && members.length > 20, members.join(' '));
  const types = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'sdk', 'plugin', 'webui.d.ts'), 'utf8');
  const bridge = types.slice(types.indexOf('interface VeerPluginHostBridge {'));
  assert.deepEqual(members.filter((name) => !new RegExp('^    (readonly )?' + name + '\\??[(:<]', 'm').test(bridge)), []);
});

test('plugin page panel creates its refresh control without row state dependencies', () => {
  const app = createHarness();
  const panel = app.__createPluginTabPanelForTest({
    tabID: 'plugin-observe',
    pluginID: 'packet_observer',
    title: 'Observe',
    entry: 'index.html'
  });
  const refresh = findNodes(panel, (node) => String(node.className || '').includes('btn-reload-plugin-page'));
  // One in the header, one in the notice shown when the page's records could not be read.
  assert.equal(refresh.length, 2);
  assert.ok(refresh.every((node) => node.dataset.pluginTab === 'plugin-observe'));
});

test('plugin page ignores a duplicate load while its first request is pending', async () => {
  const app = createHarness();
  const plugin = {
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'index.html', page: 'observe', page_title: 'Observe' }
  };
  app.state.plugins.data = [plugin];
  const panel = app.__createPluginTabPanelForTest({
    tabID: 'plugin-observe',
    pluginID: plugin.id,
    title: 'Observe',
    entry: plugin.ui.entry,
    plugin
  });
  const iframe = findNodes(panel, (node) => String(node.className || '').includes('plugin-page-frame'))[0];
  const refresh = findNodes(panel, (node) => String(node.className || '').includes('btn-reload-plugin-page'))[0];
  panel.querySelector = (selector) => selector.includes('plugin-page-frame') ? iframe : refresh;
  app.__context.document.getElementById = (id) => id === 'tab-plugin-observe' ? panel : null;

  let completeFetch;
  let fetchCalls = 0;
  app.__context.fetch = () => {
    fetchCalls += 1;
    return new Promise((resolve) => {
      completeFetch = () => resolve({
        ok: true,
        status: 200,
        headers: { get(name) { return name === 'Content-Type' ? 'text/html; charset=utf-8' : ''; } },
        text: async () => '<!doctype html><title>Observe</title>'
      });
    });
  };

  const first = app.loadPluginPageForTab('plugin-observe');
  const duplicate = app.loadPluginPageForTab('plugin-observe');

  assert.equal(fetchCalls, 1);
  await duplicate;
  completeFetch();
  await first;
  assert.equal(panel.dataset.loaded, '1');
});

test('togglePluginEnabled updates persisted plugin state and refreshes catalog', async () => {
  const app = createHarness();
  const calls = [];
  let renderCount = 0;
  app.state.pendingRows = {};
  app.isRowPending = function isRowPending(type, id) {
    return !!app.state.pendingRows[type + ':' + id];
  };
  app.setRowPending = function setRowPending(type, id, pending) {
    const key = type + ':' + id;
    if (pending) app.state.pendingRows[key] = true;
    else delete app.state.pendingRows[key];
  };
  app.renderPluginsTable = function renderPluginsTableForToggleTest() {
    renderCount += 1;
  };
  app.apiCall = async function apiCall(method, reqPath, body) {
    calls.push({
      method,
      reqPath,
      body,
      pending: app.isRowPending('plugin', 'packet_observer')
    });
    return { plugin_id: 'packet_observer', enabled: body.enabled };
  };
  app.loadPlugins = async function loadPluginsForToggleTest() {
    calls.push({ method: 'LOAD_PLUGINS' });
  };
  // Disabling asks first, and names what stops with it.
  const questions = [];
  let answer = false;
  app.confirmAction = async function confirmAction(options) {
    questions.push(options);
    return answer;
  };
  const needs = (id, optional) => ({ id, version: '>=1.0.0', ...(optional ? { optional: true } : {}) });
  app.state.plugins.data = [
    { id: 'packet_observer', name: 'Packet Observer', enabled: true, status: 'active' },
    { id: 'direct', name: 'Direct', enabled: true, status: 'active', dependencies: [needs('packet_observer')] },
    { id: 'indirect', enabled: true, status: 'active', dependencies: [needs('direct')] },
    { id: 'can_do_without', name: 'Optional', enabled: true, status: 'active', dependencies: [needs('packet_observer', true)] },
    { id: 'off', name: 'Off', enabled: false, status: 'disabled', dependencies: [needs('packet_observer')] },
    { id: 'broken', name: 'Broken', enabled: true, status: 'error', dependencies: [needs('packet_observer')] },
    { id: 'other', name: 'Other', enabled: true, status: 'active' }
  ];

  await app.togglePluginEnabled('packet_observer', false);
  assert.deepEqual(calls, []);
  assert.equal(renderCount, 0);
  assert.equal(questions.length, 1);
  assert.equal(questions[0].title, 'Disable Packet Observer?');
  assert.equal(questions[0].danger, true);
  assert.match(questions[0].message, /stop with it: Direct, indirect$/);

  await app.togglePluginEnabled('other', false);
  assert.doesNotMatch(questions[1].message, /stop with it/);

  answer = true;
  await app.togglePluginEnabled('packet_observer', false);

  assert.deepEqual(JSON.parse(JSON.stringify(calls[0])), {
    method: 'PUT',
    reqPath: '/api/plugins/packet_observer/state',
    body: { enabled: false },
    pending: true
  });
  assert.deepEqual(calls[1], { method: 'LOAD_PLUGINS' });
  assert.equal(app.isRowPending('plugin', 'packet_observer'), false);
  assert.equal(renderCount, 2);
  assert.deepEqual(app.__notifications, [{ type: 'success', message: 'Plugin disabled.' }]);
});

test('renderPluginsTable applies plugin search filter', () => {
  const app = createHarness();
  app.state.plugins.catalog = { external_plugins_enabled: false, directory: 'plugins' };
  app.state.plugins.searchQuery = 'missing';
  app.state.plugins.data = [{ id: 'veer_core', status: 'builtin', name: 'Veer Core' }];

  app.renderPluginsTable();

  assert.equal(app.el.pluginsBody.childNodes.length, 0);
  assert.equal(app.el.noPlugins.textContent, 'No matches.');
  assert.deepEqual(app.lastTableVisibility, { tableId: 'pluginsTable', visible: false });
});

test('plugin details include compact host and custom metrics', () => {
  const app = createHarness();
  const text = app.__pluginDetailsPlainTextForTest({
    id: 'metric_plugin',
    status: 'active',
    runtime: {
      mode: 'dataplane', attachable: true, attached: true, attachment_count: 1,
      attachments: [{
        hook_id: 'observe', engine: 'tc', attach: 'ingress', stage: 'post_apply', status: 'chained',
        metrics: {total: {packets: 10, bytes: 640, continued_packets: 10, terminal_packets: 0, tail_call_misses: 0}}
      }],
      metrics: [{name: 'sessions', type: 'gauge', value: 2, labels: {wan: 'wan0'}}]
    }
  });

  assert.match(text, /packets=10/);
  assert.match(text, /bytes=640/);
  assert.match(text, /sessions\{wan=wan0\}/);
  assert.match(text, /gauge \| 2/);
});

test('renderPluginsTable places next-core chain entries after Veer Core', () => {
  const app = createHarness();
  app.state.plugins.catalog = { external_plugins_enabled: true, directory: 'plugins', runtime: { external_dataplane_attach: true, core_priority: 1000 } };
  app.state.plugins.data = [
    { id: 'veer_core', status: 'builtin', name: 'Veer Core', runtime: { mode: 'builtin', attachable: true, attached: true } },
    {
      id: 'rule_observer',
      status: 'active',
      runtime: {
        mode: 'dataplane',
        attachable: true,
        attached: true,
        attachment_count: 1,
        attachments: [{ hook_id: 'after-core', engine: 'tc', attach: 'ingress', stage: 'post_lookup', interface: 'veer', program: 'observer:tc_post_lookup', priority: 1010, chain_slot: 18, status: 'chained', context: ['tc_plugin_ctx_v4'] }]
      },
      name: 'Rule Observer'
    }
  ];

  app.renderPluginsTable();

  assert.match(collectText(app.el.pluginsChainMeta), /TC Pipeline/);
  assert.match(collectText(app.el.pluginsChainMeta), /1 chained/);
  assert.match(collectText(app.el.pluginsChainMeta), /post x1/);
  assert.match(collectText(app.el.pluginsChainMeta), /core p1000/);
  assert.match(collectAttribute(app.el.pluginsBody, 'aria-label'), /tc_plugin_ctx_v4/);
  assert.equal(app.el.pluginsChainMeta.title, 'TC pipeline: forward: Veer Core(priority=1000) -> post_lookup[slot 18 rule_observer.after-core (priority=1010)] -> Veer apply/redirect');
});

test('renderPluginsTable renders reply chain separately from forward chain', () => {
  const app = createHarness();
  app.state.plugins.catalog = { external_plugins_enabled: true, directory: 'plugins', runtime: { external_dataplane_attach: true, core_priority: 1000 } };
  app.state.plugins.data = [
    { id: 'veer_core', status: 'builtin', name: 'Veer Core', runtime: { mode: 'builtin', attachable: true, attached: true } },
    {
      id: 'reply_observer',
      status: 'active',
      runtime: {
        mode: 'dataplane',
        attachable: true,
        attached: true,
        attachment_count: 2,
        attachments: [
          { hook_id: 'before-reply', engine: 'tc', attach: 'ingress', stage: 'pre_reply', interface: 'veer', program: 'observer:tc_pre_reply', priority: 990, chain_slot: 29, status: 'chained' },
          { hook_id: 'after-reply', engine: 'tc', attach: 'ingress', stage: 'post_reply', interface: 'veer', program: 'observer:tc_post_reply', priority: 1010, chain_slot: 37, status: 'chained', context: ['tc_plugin_ctx_v4'] }
        ]
      },
      name: 'Reply Observer'
    }
  ];

  app.renderPluginsTable();

  const text = collectText(app.el.pluginsChainMeta);
  assert.match(text, /2 chained/);
  assert.match(text, /r-pre x1/);
  assert.match(text, /r-core p1000/);
  assert.match(text, /r-post x1/);
  assert.match(text, /r-apply/);
  assert.equal(app.el.pluginsChainMeta.title, 'TC pipeline: forward: Veer Core(priority=1000) -> Veer apply/redirect | reply: pre_reply[slot 29 reply_observer.before-reply (priority=990)] -> Veer Reply Core(priority=1000) -> post_reply[slot 37 reply_observer.after-reply (priority=1010)] -> Veer reply rewrite');
});

test('plugin dataplane link rows hide virtual-interface-only control plugins', () => {
  const app = createHarness();
  app.state.plugins.catalog = { external_plugins_enabled: true, directory: 'plugins', runtime: { external_dataplane_attach: true, core_priority: 1000 } };
  const controlOnly = {
    id: 'wan_core',
    name: 'WAN Core',
    kind: 'control',
    virtual_interfaces: [{ id: 'veerwan0', type: 'veth', description: 'local WAN handoff' }]
  };
  const pppoe = {
    id: 'pppoe_client',
    name: 'PPPoE Client',
    kind: 'pipeline',
    hooks: [{ id: 'pppoe-forward', engine: 'tc', attach: 'ingress', stage: 'pre_forward', priority: 20, program: 'pppoe.o:tc_ingress', mode: 'rewrite', interfaces: ['eth1'] }]
  };
  app.state.plugins.data = [controlOnly, pppoe];

  assert.equal(app.__pluginLinkRowsForTest(controlOnly).length, 0);

  const rows = app.__pluginLinkRowsForTest(pppoe);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].kind, 'Declared Chain');
  assert.equal(rows[0].label, 'TC ingress forward');
  assert.equal(rows[0].segments[0].text, 'eth1');
  const current = rows[0].segments.find((segment) => segment.current);
  assert.equal(current.text, 'pppoe_client');
  assert.equal(current.detailTitle, 'pppoe_client.pppoe-forward');
  assert.ok(current.detailRows.some((row) => row.label === 'Priority' && row.value === '20'));
  assert.ok(current.detailRows.some((row) => row.label === 'Interfaces' && row.value === 'eth1'));
  const core = rows[0].segments.find((segment) => segment.core);
  assert.equal(core.text, 'core');
  assert.ok(core.detailRows.some((row) => row.label === 'Priority' && row.value === '1000'));
  assert.ok(rows[0].segments.some((segment) => segment.apply && segment.text === 'apply'));

  const card = app.__createPluginLinkCardForTest({ plugin: pppoe });
  assert.doesNotMatch(collectText(card), /\bDetails\b/);
  const buttons = [];
  const walk = (node) => {
    if (!node) return;
    if (node.tagName === 'BUTTON') buttons.push(node);
    (node.childNodes || []).forEach(walk);
  };
  walk(card);
  assert.deepEqual(buttons.map((button) => button.textContent), ['eth1', 'pppoe_client', 'core', 'apply']);
});

test('plugin dataplane runtime link rows preserve bound hook interfaces', () => {
  const app = createHarness();
  app.state.plugins.catalog = { external_plugins_enabled: true, directory: 'plugins', runtime: { external_dataplane_attach: true, core_priority: 1000 } };
  const pppoe = {
    id: 'pppoe_client',
    name: 'PPPoE Client',
    kind: 'pipeline',
    hooks: [
      { id: 'pppoe-ingress', engine: 'tc', attach: 'ingress', stage: 'forward', priority: 20, interfaces: ['eth1'] },
      { id: 'pppoe-egress', engine: 'tc', attach: 'egress', stage: 'forward', priority: 20, interfaces: ['veerlocal0'] }
    ],
    runtime: {
      mode: 'dataplane',
      attachments: [
        { hook_id: 'pppoe-ingress', engine: 'tc', attach: 'ingress', stage: 'pre_forward', interface: 'veer', priority: 20, chain_slot: 11, status: 'chained' },
        { hook_id: 'pppoe-egress', engine: 'tc', attach: 'egress', stage: 'pre_forward', interface: 'veer', priority: 20, chain_slot: 10, status: 'chained' }
      ]
    }
  };
  app.state.plugins.data = [pppoe];

  const rows = app.__pluginLinkRowsForTest(pppoe);
  assert.equal(rows.length, 2);
  assert.deepEqual(JSON.parse(JSON.stringify(rows.map((row) => row.label).sort())), ['TC egress forward', 'TC ingress forward']);
  assert.deepEqual(JSON.parse(JSON.stringify(rows.map((row) => row.segments[0].text).sort())), ['eth1', 'veerlocal0']);
  assert.ok(rows.every((row) => row.segments.some((segment) => segment.current && segment.text === 'pppoe_client')));
});

test('plugin dataplane link rows render attached xdp hooks', () => {
  const app = createHarness();
  app.state.plugins.catalog = { external_plugins_enabled: true, directory: 'plugins', runtime: { external_dataplane_attach: true, core_priority: 1000 } };
  const xdpOnly = {
    id: 'xdp_probe',
    name: 'XDP Probe',
    kind: 'pipeline',
    hooks: [{ id: 'xdp-ingress', engine: 'xdp', attach: 'ingress', stage: 'forward', priority: 20, program: 'probe:xdp_ingress', mode: 'observe', interfaces: ['eth0'] }],
    runtime: {
      mode: 'dataplane',
      attachable: true,
      attached: true,
      attachments: [
        { hook_id: 'xdp-ingress', engine: 'xdp', attach: 'ingress', stage: 'pre_forward', interface: 'eth0', priority: 20, chain_slot: 8, status: 'chained' }
      ]
    }
  };
  app.state.plugins.data = [xdpOnly];

  const rows = app.__pluginLinkRowsForTest(xdpOnly);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].label, 'XDP ingress forward');
  assert.ok(rows[0].segments.some((segment) => segment.current && segment.text === 'xdp_probe'));
});

test('plugin dataplane link rows render native netfilter placements without Veer core', () => {
  const app = createHarness();
  app.state.plugins.catalog = { external_plugins_enabled: true, directory: 'plugins', runtime: { external_dataplane_attach: true, core_priority: 1000 } };
  const counter = {
    id: 'nf_counter',
    name: 'Netfilter Counter',
    kind: 'pipeline',
    hooks: [{ id: 'count', engine: 'netfilter', family: 'inet', hook: 'forward', phase: 'filter', namespace: 'host', priority: 20, program: 'counter:nf_count' }],
    runtime: {
      mode: 'dataplane',
      attachable: true,
      attached: true,
      attachment_count: 1,
      attachments: [{
        hook_id: 'count', engine: 'netfilter', family: 'ipv4', netfilter_hook: 'forward', phase: 'filter', namespace: 'host',
        attach: 'forward', stage: 'filter', interface: 'host', priority: 20, order: 1, program: 'counter:nf_count',
        filter_handle: 'bpf_link:priority=5', status: 'attached'
      }]
    }
  };
  const dropper = {
    id: 'nf_dropper',
    name: 'Netfilter Dropper',
    kind: 'pipeline',
    runtime: {
      mode: 'dataplane',
      attachable: true,
      attached: true,
      attachment_count: 1,
      attachments: [{
        hook_id: 'drop', engine: 'netfilter', family: 'ipv4', netfilter_hook: 'forward', phase: 'filter', namespace: 'host',
        attach: 'forward', stage: 'filter', interface: 'host', priority: 10, order: 0, program: 'dropper:nf_drop',
        filter_handle: 'bpf_link:priority=4', status: 'attached'
      }]
    }
  };
  app.state.plugins.data = [counter, dropper];

  const rows = app.__pluginLinkRowsForTest(counter);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].kind, 'Netfilter Placement');
  assert.equal(rows[0].label, 'host / ipv4 / forward / filter');
  assert.deepEqual(JSON.parse(JSON.stringify(rows[0].segments.map((segment) => segment.text))), ['nf_dropper', 'nf_counter']);
  assert.equal(rows[0].segments.some((segment) => segment.core || segment.apply), false);
  const current = rows[0].segments.find((segment) => segment.current);
  assert.ok(current.detailRows.some((row) => row.label === 'Family' && row.value === 'ipv4'));
  assert.ok(current.detailRows.some((row) => row.label === 'Netfilter Hook' && row.value === 'forward'));
  assert.ok(current.detailRows.some((row) => row.label === 'Phase' && row.value === 'filter'));
  assert.ok(current.detailRows.some((row) => row.label === 'Namespace' && row.value === 'host'));
  assert.ok(current.detailRows.some((row) => row.label === 'Kernel attachment' && row.value === 'bpf_link:priority=5'));

  app.renderPluginsTable();
  const details = collectAttribute(app.el.pluginsBody, 'aria-label');
  assert.match(details, /family=inet/);
  assert.match(details, /hook=forward/);
  assert.match(details, /phase=filter/);
  assert.match(details, /namespace=host/);
  assert.match(details, /kernel=bpf_link:priority=5/);
  assert.doesNotMatch(details, /tc_prio=20/);
});

test('openPluginUI fetches protected asset and renders inline iframe', async () => {
  const app = createHarness();
  const calls = [];
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'nested/page #1.html' }
  }];
  app.__context.fetch = async function fetch(url, opts) {
    calls.push({ url, credentials: opts.credentials, authorization: opts.headers.Authorization });
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return name === 'Content-Type' ? 'text/plain' : ''; } },
      text: async () => '<!doctype html><script data-plugin-prehead>window.pluginRan = true;</script><head><title>Plugin</title></head>'
    };
  };

  await app.openPluginUI('packet_observer');

  assert.deepEqual(calls, [{
    url: '/api/plugins/packet_observer/assets/nested/page%20%231.html',
    credentials: 'same-origin',
    authorization: undefined
  }]);
  assert.equal(app.__openedWindows.length, 0);
  assert.equal(app.el.pluginUIPanel.hidden, false);
  assert.equal(app.el.pluginUITitle.textContent, 'Packet Observer');
  assert.equal(app.el.pluginUIMeta.textContent, 'packet_observer / nested/page #1.html');
  assert.equal(app.el.pluginUIFrame.src, 'about:blank');
  assert.equal(app.el.pluginUIFrame.getAttribute('sandbox'), 'allow-scripts');
  assert.equal(app.el.pluginUIFrame.getAttribute('referrerpolicy'), 'no-referrer');
  assert.match(app.el.pluginUIFrame.getAttribute('csp'), /connect-src 'none'/);
  assert.match(app.el.pluginUIFrame.getAttribute('csp'), /form-action 'none'/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /http-equiv="Content-Security-Policy"/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /base-uri 'none'/);
  assert.ok(
    String(app.el.pluginUIFrame.srcdoc).indexOf('http-equiv="Content-Security-Policy"') <
      String(app.el.pluginUIFrame.srcdoc).indexOf('data-plugin-prehead'),
    'the host CSP must precede plugin-controlled executable content'
  );
  assert.match(String(app.el.pluginUIFrame.srcdoc), /data-veer-plugin-host/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /VeerPluginHost/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.data/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /list: function \(resource, options\)/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /upsert: function \(resource, key, data, options\)/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /error\.status !== 404/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /limit: options\.limit/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /offset: options\.offset/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.action/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.confirm/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.errorText/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.toastError/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.t = function/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.onLocaleChange/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.recordPicker = function/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.collectionEditor = function/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.plugins = Object\.freeze/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /host\.assets = Object\.freeze/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /max_inflight/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /pendingRPCBytes/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /error_payload/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /runtime_status/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /runtime_error/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /clearTimeout\(pending\.timeout\)/);
  assert.match(String(app.el.pluginUIFrame.srcdoc), /event\.source !== window\.parent/);

  app.closePluginUI();

  assert.equal(app.el.pluginUIPanel.hidden, true);
});

test('plugin host loads bounded same-plugin text json style script and image assets', async () => {
  const app = createHarness();
  const calls = [];
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'index.html' }
  }];
  app.__context.fetch = async function fetch(url, opts) {
    calls.push({ url, credentials: opts.credentials, authorization: opts.headers.Authorization });
    if (url.endsWith('index.html')) {
      return response('text/html; charset=utf-8', '<!doctype html><title>Plugin</title>');
    }
    if (url.endsWith('assets/info.txt')) return response('text/plain; charset=utf-8', 'hello');
    if (url.endsWith('assets/config.json')) return response('application/json', '{"enabled":true}');
    if (url.endsWith('assets/plugin.css')) return response('text/css', '.plugin { color: red; }');
    if (url.endsWith('assets/plugin.js')) return response('text/javascript', 'window.pluginAssetLoaded = true;');
    if (url.endsWith('assets/icon.png')) {
      const bytes = Uint8Array.from([0x89, 0x50, 0x4e, 0x47]);
      return response('image/png', '', bytes.buffer);
    }
    return { ok: false, status: 404, statusText: 'not found', headers: { get() { return ''; } }, text: async () => '' };
  };

  function response(contentType, body, buffer) {
    const length = buffer ? buffer.byteLength : Buffer.byteLength(body);
    return {
      ok: true,
      status: 200,
      headers: {
        get(name) {
          if (String(name).toLowerCase() === 'content-type') return contentType;
          if (String(name).toLowerCase() === 'content-length') return String(length);
          return '';
        }
      },
      text: async () => body,
      arrayBuffer: async () => buffer
    };
  }

  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);

  assert.equal(await host.assets.text('assets/info.txt'), 'hello');
  assert.deepEqual(JSON.parse(JSON.stringify(await host.assets.json('assets/config.json'))), { enabled: true });
  const style = await host.assets.style('assets/plugin.css', { media: 'screen' });
  assert.equal(style.tagName, 'STYLE');
  assert.equal(style.getAttribute('media'), 'screen');
  assert.equal(style.textContent, '.plugin { color: red; }');
  assert.equal(style.parentNode.tagName, 'HEAD');
  const script = await host.assets.script('assets/plugin.js');
  assert.equal(script.tagName, 'SCRIPT');
  assert.match(script.textContent, /window\.pluginAssetLoaded = true/);
  assert.match(script.textContent, /sourceURL=veer-plugin:\/\/packet_observer\/assets\/plugin\.js/);
  assert.equal(script.parentNode.tagName, 'HEAD');
  assert.equal(await host.assets.dataURL('assets/icon.png'), 'data:image/png;base64,iVBORw==');
  assert.ok(calls.every((call) => call.credentials === 'same-origin' && call.authorization === undefined));
});

test('plugin asset bridge rejects traversal mismatched types invalid JSON and oversized files', async () => {
  const app = createHarness();
  let fetchCalls = 0;
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'index.html' }
  }];
  app.__context.fetch = async function fetch(url) {
    fetchCalls += 1;
    if (url.endsWith('index.html')) {
      return {
        ok: true,
        status: 200,
        headers: { get(name) { return String(name).toLowerCase() === 'content-type' ? 'text/html' : ''; } },
        text: async () => '<!doctype html><title>Plugin</title>'
      };
    }
    const isLarge = url.endsWith('large.txt');
    const contentType = url.endsWith('.json') ? 'application/json' : 'text/css';
    return {
      ok: true,
      status: 200,
      headers: {
        get(name) {
          if (String(name).toLowerCase() === 'content-type') return contentType;
          if (String(name).toLowerCase() === 'content-length') return isLarge ? String(1024 * 1024 + 1) : '';
          return '';
        }
      },
      text: async () => isLarge ? '' : '{broken'
    };
  };

  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);
  const afterEntry = fetchCalls;
  await assert.rejects(host.assets.text('../secret.txt'), (error) => error.status === 400);
  assert.equal(fetchCalls, afterEntry);
  await assert.rejects(host.assets.script('assets/not-script.css'), (error) => error.status === 415);
  await assert.rejects(host.assets.json('assets/broken.json'), (error) => error.status === 422);
  await assert.rejects(host.assets.text('assets/large.txt'), (error) => error.status === 413);
});

test('plugin host and parent both enforce RPC queue payload and rate limits', async () => {
  const app = createHarness();
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    actions: [{ id: 'hold' }, { id: 'overflow' }, { id: 'test' }],
    ui: { entry: 'index.html', actions: ['hold', 'overflow', 'test'] }
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return String(name).toLowerCase() === 'content-type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>Plugin</title>'
    };
  };
  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);

  app.apiCall = () => new Promise(() => {});
  const pending = Array.from({ length: host.rpcLimits.max_inflight }, (_, index) => host.action('hold', { index }));
  assert.equal(pending.length, 32);
  await assert.rejects(host.action('overflow'), (error) => error.status === 429);

  const frameWindow = {
    messages: [],
    postMessage(message) {
      this.messages.push(message);
    }
  };
  app.closePluginUI();
  app.el.pluginUIFrame.dataset.pluginFrame = '1';
  app.el.pluginUIFrame.dataset.pluginId = 'packet_observer';
  app.el.pluginUIFrame.contentWindow = frameWindow;
  const handler = app.__windowListeners.message[0];
  let apiCalls = 0;
  app.apiCall = async function apiCall() {
    apiCalls += 1;
    return {};
  };

  handler({
    source: frameWindow,
    data: {
      type: 'veer-plugin-rpc',
      pluginId: 'packet_observer',
      id: 'oversized',
      op: 'action',
      payload: { action: 'test', payload: { value: 'x'.repeat(2 * 1024 * 1024 + 1) } }
    }
  });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(frameWindow.messages.at(-1).status, 413);
  assert.equal(frameWindow.messages.at(-1).error_payload.code, 'plugin_ui_rpc_payload_limit');
  assert.equal(apiCalls, 0);

  for (let index = 0; index <= 120; index++) {
    handler({
      source: frameWindow,
      data: {
        type: 'veer-plugin-rpc',
        pluginId: 'packet_observer',
        id: 'rate-' + index,
        op: 'action',
        payload: { action: 'test', payload: { index } }
      }
    });
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.equal(apiCalls, 120);
  assert.equal(frameWindow.messages.at(-1).status, 429);
  assert.equal(frameWindow.messages.at(-1).error_payload.code, 'plugin_ui_rpc_rate_limit');
});

test('plugin RPC data.list forwards pagination query params', () => {
  const filePath = path.join(__dirname, '..', 'web', 'js', 'plugins.js');
  const source = fs.readFileSync(filePath, 'utf8');
  assert.match(source, /payload\.limit/);
  assert.match(source, /payload\.offset/);
  assert.match(source, /limit=/);
  assert.match(source, /offset=/);
});

test('plugin host delegates bounded confirmations to the visible parent modal', async () => {
  const app = createHarness();
  const confirmations = [];
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'index.html' }
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return String(name).toLowerCase() === 'content-type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>Plugin</title>'
    };
  };
  app.confirmAction = async function confirmAction(options) {
    confirmations.push(options);
    return true;
  };

  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);
  assert.equal(await host.confirm({
    title: 'Delete record?',
    message: 'This cannot be undone.',
    confirmText: 'Delete',
    cancelText: 'Cancel',
    danger: true
  }), true);
  assert.deepEqual(JSON.parse(JSON.stringify(confirmations)), [{
    title: 'Delete record?',
    message: 'This cannot be undone.',
    confirmText: 'Delete',
    cancelText: 'Cancel',
    danger: true
  }]);

  await assert.rejects(
    host.confirm({ message: 'x'.repeat(1001) }),
    (error) => error.status === 400 && error.payload.code === 'plugin_ui_confirm_invalid'
  );
  app.el.pluginUIPanel.hidden = true;
  await assert.rejects(
    host.confirm({ message: 'Hidden prompt' }),
    (error) => error.status === 409 && error.payload.code === 'plugin_ui_confirm_hidden'
  );
});

test('a plugin confirmation waits for the answer, other requests give up after 30 seconds', async () => {
  const app = createHarness();
  app.state.plugins.data = [{
    id: 'sample',
    name: 'Sample',
    asset_base_path: '/api/plugins/sample/assets/',
    resources: [{ id: 'rows', methods: ['list'] }],
    ui: { entry: 'index.html', resources: [{ resource: 'rows', methods: ['list'] }] }
  }];
  app.__context.fetch = pluginUIHTMLFetch();
  let answer;
  app.confirmAction = () => new Promise((resolve) => { answer = resolve; });
  app.apiCall = () => new Promise(() => {});
  await app.openPluginUI('sample');
  const host = attachPluginHostChildFrame(app);

  const confirmed = host.confirm({ message: 'Delete it?' });
  const listed = host.data.list('rows');
  await new Promise((resolve) => setImmediate(resolve));
  app.__child.runTimers(3600 * 1000);
  await assert.rejects(listed, (error) => error.status === 504);
  answer(true);
  assert.equal(await confirmed, true);
});

test('a plugin page is hidden while its panel tab is, and says so when that changes', async () => {
  const app = createHarness();
  app.state.plugins.data = [{ id: 'sample', name: 'Sample', asset_base_path: '/api/plugins/sample/assets/', ui: { entry: 'index.html' } }];
  app.__context.fetch = pluginUIHTMLFetch();
  await app.openPluginUI('sample');
  attachPluginHostChildFrame(app);
  const { document, browserTab } = app.__child;
  const frame = app.el.pluginUIFrame;
  let drawn = true;
  frame.getClientRects = () => (drawn ? [{}] : []);
  const seen = [];
  document.addEventListener('visibilitychange', () => seen.push(document.visibilityState));

  assert.equal(document.visibilityState, 'visible');
  assert.equal(document.hidden, false);
  app.syncPluginVisibility();
  assert.deepEqual(seen, [], 'nothing changed');
  drawn = false;
  app.syncPluginVisibility();
  app.syncPluginVisibility();
  assert.deepEqual(seen, ['hidden']);
  assert.equal(document.hidden, true);
  // Back in the panel, but the browser shows another tab.
  browserTab.hidden = true;
  drawn = true;
  app.syncPluginVisibility();
  assert.deepEqual(seen, ['hidden']);
  assert.equal(document.visibilityState, 'hidden');
  browserTab.hidden = false;
  assert.equal(document.visibilityState, 'visible');

  // A page that finished loading after its tab was left learns it then.
  drawn = false;
  frame.onload();
  assert.deepEqual(seen, ['hidden', 'hidden']);
});

test('what a plugin page reads by itself is a background request, what follows input or a change is not', async () => {
  const app = createHarness();
  app.state.lastActivityAt = 0;
  app.state.plugins.data = [{
    id: 'sample',
    name: 'Sample',
    asset_base_path: '/api/plugins/sample/assets/',
    resources: [{ id: 'rows', methods: ['list', 'update'] }],
    actions: [{ id: 'status', runtime_update: 'runtime_query' }, { id: 'apply', runtime_update: 'runtime_apply' }],
    control: { files: [{ area: 'lists', ui: ['list'] }] },
    ui: { entry: 'index.html', actions: ['status', 'apply'], resources: [{ resource: 'rows', methods: ['list', 'update'] }] }
  }];
  app.__context.fetch = pluginUIHTMLFetch();
  const calls = [];
  app.apiCall = async (method, url, body, options) => {
    calls.push(method + ' ' + url.replace('/api/plugins/sample/', '') + (options && options.background ? ' background' : ''));
    return {};
  };
  await app.openPluginUI('sample');
  const host = attachPluginHostChildFrame(app);
  const child = app.__child;
  let now = 5000000;
  vm.runInContext('Date', app.__context).now = () => now;
  child.Date.now = () => now;
  const ask = async (promise) => { await promise; return calls.pop(); };
  const status = () => ask(host.action('status'));

  assert.equal(await status(), 'POST actions/status', 'the page was just opened');
  now += 11000;
  assert.equal(await status(), 'POST actions/status background');
  assert.equal(await ask(host.data.list('rows')), 'GET resources/rows background');
  assert.equal(await ask(host.files.list('lists')), 'GET files/lists background');

  // A key press covers the requests of the next seconds, and the first one
  // after it whenever that comes. A panel toast between them is none.
  child.fire('keydown');
  assert.equal(await status(), 'POST actions/status');
  now += 9000;
  assert.equal(await status(), 'POST actions/status');
  now += 2000;
  assert.equal(await status(), 'POST actions/status background');
  child.fire('wheel');
  now += 60000;
  await host.notify('Done');
  assert.equal(await status(), 'POST actions/status');
  assert.equal(await status(), 'POST actions/status background');
  child.fire('input', false);
  assert.equal(await status(), 'POST actions/status background', 'an event the page made itself is no input');

  // A change is always activity, and so is what the page reads after it.
  assert.equal(await ask(host.data.update('rows', 'a', {})), 'PUT resources/rows/a');
  assert.equal(await status(), 'POST actions/status');
  now += 11000;
  assert.equal(await status(), 'POST actions/status background');
  assert.equal(await ask(host.action('apply')), 'POST actions/apply');
  now += 11000;
  assert.equal(await status(), 'POST actions/status background');

  // Input the panel saw itself: the answer to a dialog, a header button.
  app.state.lastActivityAt = now;
  assert.equal(await status(), 'POST actions/status');
});

test('host notifications require a visible registered frame and bounded plain text', async () => {
  const app = createHarness();
  app.state.plugins.data = [{ id: 'sample', name: 'Sample', asset_base_path: '/api/plugins/sample/assets/', ui: { entry: 'index.html' } }];
  app.__context.fetch = async () => ({ ok: true, status: 200, headers: { get: () => 'text/html' }, text: async () => '<!doctype html><title>Sample</title>' });
  await app.openPluginUI('sample');
  const host = attachPluginHostChildFrame(app);
  assert.equal(await host.notify('<img src=x onerror=alert(1)>', 1200, 'info'), true);
  assert.deepEqual(app.__notifications, [{ type: 'info', message: 'Sample: <img src=x onerror=alert(1)>' }]);
  assert.equal(await host.notify('too long', 60000), false);
  assert.equal(await host.notify('bad tone', 2000, 'html'), false);
  assert.equal(await host.notify(''), false);
  app.el.pluginUIPanel.hidden = true;
  assert.equal(await host.notify('hidden notification'), false);
  assert.equal(app.__notifications.length, 1);
  assert.throws(() => host.headerActions([{}, {}, {}]), /at most two/);
});

test('plugin host rejects concurrent confirmations instead of replacing the active modal', async () => {
  const app = createHarness();
  let resolveConfirmation;
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'index.html' }
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return String(name).toLowerCase() === 'content-type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>Plugin</title>'
    };
  };
  app.confirmAction = function confirmAction() {
    return new Promise((resolve) => { resolveConfirmation = resolve; });
  };

  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);
  const first = host.confirm({ message: 'First confirmation' });
  await new Promise((resolve) => setImmediate(resolve));
  await assert.rejects(
    host.confirm({ message: 'Second confirmation' }),
    (error) => error.status === 409 && error.payload.code === 'plugin_ui_confirm_busy'
  );
  resolveConfirmation(false);
  assert.equal(await first, false);
});

test('plugin host exposes and executes only explicitly granted UI capabilities', async () => {
  const app = createHarness();
  const calls = [];
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    resources: [
      { id: 'bindings', methods: ['list', 'get', 'create', 'update', 'delete'] },
      { id: 'internal_status', methods: ['list', 'get'] }
    ],
    actions: [{ id: 'apply' }, { id: 'clear_state' }],
    ui: {
      entry: 'index.html',
      resources: [{ resource: 'bindings', methods: ['list'] }],
      actions: ['apply']
    }
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return name === 'Content-Type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>Plugin</title>'
    };
  };
  app.apiCall = async function apiCall(method, reqPath) {
    calls.push({ method, reqPath });
    return { ok: true, records: [] };
  };

  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);
  assert.deepEqual(JSON.parse(JSON.stringify(host.resources)), [{
    id: 'bindings',
    description: '',
    methods: ['list'],
    runtime_update: '',
    max_records: 0,
    max_record_bytes: 0,
    schema_version: 1,
    schema: null,
    schema_digest: ''
  }]);
  assert.deepEqual(JSON.parse(JSON.stringify(host.actions)).map((action) => action.id), ['apply']);

  await host.data.list('bindings');
  await host.action('apply');
  await assert.rejects(host.data.get('bindings', 'default'), (error) => error.status === 403 && error.payload.code === 'plugin_ui_capability_denied');
  await assert.rejects(host.data.list('internal_status'), (error) => error.status === 403 && error.payload.code === 'plugin_ui_capability_denied');
  await assert.rejects(host.action('clear_state'), (error) => error.status === 403 && error.payload.code === 'plugin_ui_capability_denied');
  assert.deepEqual(calls, [
    { method: 'GET', reqPath: '/api/plugins/packet_observer/resources/bindings' },
    { method: 'POST', reqPath: '/api/plugins/packet_observer/actions/apply' }
  ]);
});

test('plugin host cross-plugin resource reads enforce manifest grants', async () => {
  const app = createHarness();
  const calls = [];
  app.state.plugins.data = [{
    id: 'lan_core',
    name: 'LAN Core',
    asset_base_path: '/api/plugins/lan_core/assets/',
    ui: {
      entry: 'index.html',
      resource_access: [{ plugin: 'wan_core', resource: 'status', methods: ['list'] }]
    },
    control: {
      resource_access: [{ plugin: 'wan_core', resource: 'status', methods: ['get', 'list'] }]
    }
  }, {
    id: 'wan_core',
    resources: [{ id: 'status', methods: ['list', 'get'] }]
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return name === 'Content-Type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>LAN Core</title>'
    };
  };
  app.apiCall = async function apiCall(method, reqPath) {
    calls.push({ method, reqPath });
    return { records: [{ key: 'wan-a', data: { phase: 'applied' } }] };
  };

  await app.openPluginUI('lan_core');
  const host = attachPluginHostChildFrame(app);
  const result = await host.plugins.resources.list('wan_core', 'status', { limit: 32, offset: 0 });
  assert.equal(result.records[0].key, 'wan-a');
  assert.deepEqual(calls, [{ method: 'GET', reqPath: '/api/plugins/wan_core/resources/status?limit=32&offset=0' }]);

  app.state.plugins.data[0].control.resource_access[0].methods = ['get'];
  await assert.rejects(
    host.plugins.resources.list('wan_core', 'status', { limit: 32 }),
    /plugin UI cross-plugin resource capability denied/
  );

  await assert.rejects(
    host.plugins.resources.list('pppoe_client', 'sessions', { limit: 32 }),
    /plugin UI cross-plugin resource capability denied/
  );
  assert.equal(calls.length, 1);
});

test('plugin table keeps routine plugin information in four stable columns', () => {
  const cssPath = path.join(__dirname, '..', 'web', 'css', 'tables.css');
  const source = fs.readFileSync(cssPath, 'utf8');
  const widths = new Map();
  const pattern = /#pluginsTable th:nth-child\((\d+)\),\s*#pluginsTable td:nth-child\(\1\)\s*\{\s*width:\s*(\d+)%/g;
  for (const match of source.matchAll(pattern)) {
    const column = Number(match[1]);
    if (!widths.has(column)) widths.set(column, Number(match[2]));
  }

  assert.equal(widths.size, 4);
  assert.equal(widths.get(1), 27);
  assert.equal(widths.get(4), 28);
  assert.equal(Array.from(widths.values()).reduce((sum, width) => sum + width, 0), 100);
});

test('plugin host data.upsert only falls back to create on missing records', async () => {
  const app = createHarness();
  const calls = [];
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    resources: [{ id: 'bindings', methods: ['create', 'update'] }],
    ui: {
      entry: 'index.html',
      resources: [{ resource: 'bindings', methods: ['create', 'update'] }]
    }
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return name === 'Content-Type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>Plugin</title>'
    };
  };

  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);

  app.apiCall = async function apiCall(method, reqPath, body) {
    calls.push({ method, reqPath, body });
    if (method === 'PUT') {
      const error = new Error('record not found');
      error.status = 404;
      error.payload = { error: 'record not found' };
      throw error;
    }
    assert.equal(method, 'POST');
    return { key: 'alpha', data: body.data, enabled: body.enabled !== false };
  };

  const created = await host.data.upsert('bindings', 'alpha', { name: 'alpha' }, { enabled: true });
  assert.equal(created.key, 'alpha');
  assert.deepEqual(calls.map((call) => call.method), ['PUT', 'POST']);
  assert.equal(calls[0].reqPath, '/api/plugins/packet_observer/resources/bindings/alpha');
  assert.equal(calls[1].reqPath, '/api/plugins/packet_observer/resources/bindings');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[1].body)), { data: { name: 'alpha' }, key: 'alpha', enabled: true });

  calls.length = 0;
  app.apiCall = async function apiCall(method, reqPath, body) {
    calls.push({ method, reqPath, body });
    const error = new Error('runtime apply failed');
    error.status = 500;
    error.payload = {
      error: 'runtime apply failed',
      runtime_error: 'runtime apply failed',
      runtime_status: { status: 'error', last_error: 'runtime apply failed' }
    };
    throw error;
  };

  await assert.rejects(
    host.data.upsert('bindings', 'alpha', { name: 'alpha' }, { enabled: true }),
    (error) => {
      assert.equal(error.status, 500);
      assert.equal(error.runtime_error, 'runtime apply failed');
      assert.equal(error.runtime_status.status, 'error');
      return true;
    }
  );
  assert.deepEqual(calls.map((call) => call.method), ['PUT']);
});

test('plugin host exposes locale helper and receives locale broadcasts', async () => {
  const app = createHarness();
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'index.html' }
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return name === 'Content-Type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>Plugin</title>'
    };
  };

  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);
  const messages = {
    'zh-CN': { greeting: '你好 {{name}}' },
    'en-US': { greeting: 'Hello {{name}}' }
  };

  assert.equal(host.locale, 'zh-CN');
  assert.equal(host.t(messages, 'greeting', { name: 'Veer' }), '你好 Veer');

  let changedLocale = '';
  host.onLocaleChange((locale) => {
    changedLocale = locale;
  });
  app.state.locale = 'en-US';
  app.refreshLocalizedUI();

  assert.equal(changedLocale, 'en-US');
  assert.equal(host.locale, 'en-US');
  assert.equal(host.t(messages, 'greeting', { name: 'Veer' }), 'Hello Veer');
});

test('plugin host button state distinguishes busy disabled and danger actions', async () => {
  const app = createHarness();
  app.state.plugins.data = [{
    id: 'packet_observer',
    name: 'Packet Observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'index.html' }
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return name === 'Content-Type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>Plugin</title>'
    };
  };

  await app.openPluginUI('packet_observer');
  const host = attachPluginHostChildFrame(app);
  const button = host.button('Dial', null, true);
  button.getBoundingClientRect = () => ({ width: 84 });

  host.setButtonState(button, { label: 'Disconnecting', busy: true, tone: 'danger', state: 'disconnect' });
  assert.equal(button.textContent, 'Disconnecting');
  assert.equal(button.disabled, true);
  assert.equal(button.dataset.state, 'disconnect');
  assert.equal(button.style.minWidth, '84px');
  assert.match(button.className, /is-busy/);
  assert.match(button.className, /is-danger/);
  assert.equal(button.getAttribute('aria-busy'), 'true');

  host.setButtonState(button, { label: 'Dial', disabled: true, title: 'Unavailable' });
  assert.equal(button.disabled, true);
  assert.equal(button.title, 'Unavailable');
  assert.equal(button.style.minWidth, '');
  assert.doesNotMatch(button.className, /is-busy/);
  assert.doesNotMatch(button.className, /is-danger/);
  assert.equal(button.getAttribute('aria-busy'), 'false');

  host.setButtonState(button, { label: 'Dial' });
  assert.equal(button.disabled, false);
  assert.equal(button.dataset.state, 'ready');
});

test('plugin iframe RPC returns runtime error payload and rejects plugin id mismatch', async () => {
  const app = createHarness();
  app.state.plugins.data = [{
    id: 'packet_observer',
    resources: [{ id: 'bindings', methods: ['update'] }],
    ui: { resources: [{ resource: 'bindings', methods: ['update'] }] }
  }];
  const frameWindow = {
    messages: [],
    postMessage(message, targetOrigin) {
      this.messages.push({ message, targetOrigin });
    }
  };
  app.el.pluginUIFrame.dataset.pluginFrame = '1';
  app.el.pluginUIFrame.dataset.pluginId = 'packet_observer';
  app.el.pluginUIFrame.contentWindow = frameWindow;
  app.apiCall = async function apiCall(method, reqPath, body) {
    assert.equal(method, 'PUT');
    assert.equal(reqPath, '/api/plugins/packet_observer/resources/bindings/alpha');
    assert.equal(JSON.stringify(body), JSON.stringify({ data: { name: 'alpha' } }));
    const error = new Error('attach failed');
    error.status = 500;
    error.payload = {
      error: 'attach failed',
      runtime_error: 'attach failed',
      runtime_status: {
        target_type: 'resource',
        target_id: 'bindings',
        status: 'error',
        last_error: 'attach failed'
      }
    };
    throw error;
  };

  const handlers = app.__windowListeners.message || [];
  assert.equal(handlers.length, 1);
  handlers[0]({
    source: frameWindow,
    data: {
      type: 'veer-plugin-rpc',
      pluginId: 'packet_observer',
      id: 'rpc-1',
      op: 'data.update',
      payload: {
        resource: 'bindings',
        key: 'alpha',
        data: { name: 'alpha' }
      }
    }
  });
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(frameWindow.messages.length, 1);
  const response = frameWindow.messages[0].message;
  assert.equal(frameWindow.messages[0].targetOrigin, '*');
  assert.equal(response.type, 'veer-plugin-rpc-result');
  assert.equal(response.pluginId, 'packet_observer');
  assert.equal(response.id, 'rpc-1');
  assert.equal(response.ok, false);
  assert.equal(response.error, 'attach failed');
  assert.equal(response.status, 500);
  assert.equal(response.error_payload.runtime_error, 'attach failed');
  assert.equal(response.error_payload.runtime_status.status, 'error');

  handlers[0]({
    source: frameWindow,
    data: {
      type: 'veer-plugin-rpc',
      pluginId: 'other_plugin',
      id: 'rpc-2',
      op: 'data.list',
      payload: { resource: 'bindings' }
    }
  });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(frameWindow.messages.length, 1);
});

test('a plugin page saves nothing until its records have been read', async () => {
  const app = createHarness();
  const frameWindow = { messages: [], postMessage(message) { this.messages.push(message); } };
  const notice = { hidden: true };
  const frame = app.el.pluginUIFrame;
  frame.dataset.pluginFrame = '1';
  frame.dataset.pluginId = 'packet_observer';
  frame.contentWindow = frameWindow;
  frame.closest = () => ({ querySelector: (selector) => selector === '.plugin-page-notice' ? notice : null });
  app.state.plugins.data = [{
    id: 'packet_observer',
    ui: { resources: [{ resource: 'bindings', methods: ['list', 'get', 'create', 'update', 'delete'] }, { resource: 'notes', methods: ['create'] }], actions: ['apply', 'stats'] },
    resources: [{ id: 'bindings', methods: ['list', 'get', 'create', 'update', 'delete'] }, { id: 'notes', methods: ['create'] }],
    actions: [{ id: 'apply', runtime_update: 'runtime_apply' }, { id: 'stats', runtime_update: 'runtime_query' }]
  }];
  let answer;
  const writes = [];
  app.apiCall = async function apiCall(method, reqPath) {
    if (method === 'GET') return answer();
    if (!reqPath.endsWith('/stats')) writes.push(method + ' ' + reqPath);
    return {};
  };
  const handler = app.__windowListeners.message[0];
  let serial = 0;
  const send = async (op, payload) => {
    handler({ source: frameWindow, data: { type: 'veer-plugin-rpc', pluginId: 'packet_observer', id: 'rpc-' + (++serial), op, payload } });
    await new Promise((resolve) => setImmediate(resolve));
    return frameWindow.messages.at(-1);
  };
  const fail = (status) => () => { const error = new Error('restarting'); error.status = status; throw error; };
  const update = { resource: 'bindings', key: 'alpha', data: {} };

  // A network error has no status, a daemon that is starting answers 503.
  for (const status of [0, 503]) {
    answer = fail(status);
    assert.equal((await send('data.list', { resource: 'bindings' })).ok, false);
    assert.equal(notice.hidden, false);
    for (const [op, payload] of [['data.update', update], ['data.create', update], ['data.delete', update], ['action', { action: 'apply' }]]) {
      const refused = await send(op, payload);
      assert.equal(refused.ok, false, op);
      assert.equal(refused.error_payload.code, 'plugin_ui_not_loaded', op);
    }
  }
  assert.deepEqual(writes, []);
  // Reading, and a resource the page never asked for, are not held back.
  assert.equal((await send('action', { action: 'stats' })).ok, true);
  assert.equal((await send('data.create', { resource: 'notes', data: {} })).ok, true);

  // "No such record" is an answer: there is nothing to overwrite.
  answer = fail(404);
  await send('data.get', { resource: 'bindings', key: 'alpha' });
  assert.equal(notice.hidden, true);
  assert.equal((await send('data.update', update)).ok, true);
  assert.equal((await send('action', { action: 'apply' })).ok, true);

  // A later refresh that fails leaves what was read in the form.
  answer = fail(503);
  await send('data.list', { resource: 'bindings' });
  assert.equal(notice.hidden, true);
  assert.equal((await send('data.update', update)).ok, true);
  assert.equal(writes.length, 4);
});

test('a plugin page cannot save while its first read is under way', async () => {
  const app = createHarness();
  const frameWindow = { messages: [], postMessage(message) { this.messages.push(message); } };
  app.el.pluginUIFrame.dataset.pluginFrame = '1';
  app.el.pluginUIFrame.dataset.pluginId = 'packet_observer';
  app.el.pluginUIFrame.contentWindow = frameWindow;
  app.state.plugins.data = [{
    id: 'packet_observer',
    ui: { resources: [{ resource: 'bindings', methods: ['list', 'update'] }] },
    resources: [{ id: 'bindings', methods: ['list', 'update'] }]
  }];
  let finish;
  app.apiCall = (method) => method === 'GET' ? new Promise((resolve) => { finish = resolve; }) : Promise.resolve({});
  const handler = app.__windowListeners.message[0];
  const send = async (id, op, payload) => {
    handler({ source: frameWindow, data: { type: 'veer-plugin-rpc', pluginId: 'packet_observer', id, op, payload } });
    await new Promise((resolve) => setImmediate(resolve));
    return frameWindow.messages.at(-1);
  };
  await send('1', 'data.list', { resource: 'bindings' });
  assert.equal((await send('2', 'data.update', { resource: 'bindings', key: 'a', data: {} })).error_payload.code, 'plugin_ui_not_loaded');
  finish({ records: [] });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal((await send('3', 'data.update', { resource: 'bindings', key: 'a', data: {} })).ok, true);
});

test('plugin iframe RPC ignores foreign or malformed messages before API calls', async () => {
  const app = createHarness();
  const frameWindow = { messages: [], postMessage(message) { this.messages.push(message); } };
  const foreignWindow = { messages: [], postMessage(message) { this.messages.push(message); } };
  let apiCalls = 0;
  app.el.pluginUIFrame.dataset.pluginFrame = '1';
  app.el.pluginUIFrame.dataset.pluginId = 'packet_observer';
  app.el.pluginUIFrame.contentWindow = frameWindow;
  app.apiCall = async function apiCall() {
    apiCalls += 1;
    return {};
  };

  const handlers = app.__windowListeners.message || [];
  assert.equal(handlers.length, 1);
  handlers[0]({
    source: foreignWindow,
    data: {
      type: 'veer-plugin-rpc',
      pluginId: 'packet_observer',
      id: 'rpc-foreign',
      op: 'data.list',
      payload: { resource: 'bindings' }
    }
  });
  handlers[0]({
    source: frameWindow,
    data: {
      type: 'veer-plugin-rpc',
      pluginId: 'packet_observer',
      op: 'data.list',
      payload: { resource: 'bindings' }
    }
  });
  handlers[0]({
    source: frameWindow,
    data: {
      type: 'veer-plugin-rpc',
      pluginId: 'packet_observer',
      id: 'x'.repeat(129),
      op: 'data.list',
      payload: { resource: 'bindings' }
    }
  });
  handlers[0]({
    source: frameWindow,
    data: {
      type: 'veer-plugin-rpc',
      pluginId: 'packet_observer',
      id: 'rpc-no-op',
      payload: { resource: 'bindings' }
    }
  });
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(apiCalls, 0);
  assert.equal(frameWindow.messages.length, 0);
  assert.equal(foreignWindow.messages.length, 0);
});

test('openPluginUI handles unauthorized asset response', async () => {
  const app = createHarness();
  app.state.plugins.data = [{
    id: 'packet_observer',
    asset_base_path: '/api/plugins/packet_observer/assets/',
    ui: { entry: 'index.html' }
  }];
  app.__context.fetch = async function fetch() {
    return {
      ok: false,
      status: 401,
      headers: { get() { return ''; } },
      text: async () => ''
    };
  };

  await app.openPluginUI('packet_observer');

  assert.equal(app.unauthorizedHandled, true);
  assert.equal(app.el.pluginUIPanel.hidden, true);
});


test('local plugin mode hides reload selection and keeps plugin controls', async () => {
  const app = createHarness();
  const calls = [];
  app.apiCall = async (...args) => { calls.push(args); return {}; };
  app.state.plugins.catalog = {
    runtime: { remote_install_enabled: false },
    hot_reload: { enabled: true, update_available: true, updates: [{plugin_id: 'demo', change: 'modified'}] }
  };
  app.state.plugins.data = [{id: 'demo', name: 'Demo', status: 'active'}];
  app.state.plugins.selectedUpdateIDs = {demo: true};
  app.renderPluginsTable();
  assert.equal(findNodes(app.el.pluginsBody, (node) => String(node.className || '').includes('plugin-update-checkbox')).length, 0);
  assert.equal(findNodes(app.el.pluginsBody, (node) => String(node.className || '').includes('btn-toggle-plugin')).length, 1);
  assert.equal(app.applyPluginUpdate, undefined);
  assert.deepEqual(calls, []);
});

function pluginUIHTMLFetch() {
  return async function fetch() {
    return {
      ok: true,
      status: 200,
      headers: { get(name) { return String(name).toLowerCase() === 'content-type' ? 'text/html' : ''; } },
      text: async () => '<!doctype html><title>Plugin</title>'
    };
  };
}

test('plugin pages navigate only to allowlisted targets and hand params to the target page', async () => {
  const app = createHarness();
  const firewall = {
    id: 'firewall',
    name: 'Firewall',
    status: 'active',
    asset_base_path: '/api/plugins/firewall/assets/',
    ui: { entry: 'index.html', page: 'firewall' }
  };
  app.state.plugins.data = [
    {
      id: 'steer',
      name: 'Steer',
      status: 'active',
      asset_base_path: '/api/plugins/steer/assets/',
      ui: { entry: 'index.html', page: 'steer', navigate: ['core:egress-nats', 'plugin:firewall', 'plugin:gone'] }
    },
    firewall
  ];
  app.__context.fetch = pluginUIHTMLFetch();
  const tabs = [];
  app.activateTab = (tab) => { tabs.push(tab); app.state.activeTab = tab; };
  const contextDate = vm.runInContext('Date', app.__context);
  let now = 1000000;
  contextDate.now = () => now;

  await app.openPluginUI('steer');
  const host = attachPluginHostChildFrame(app);
  assert.equal(await host.navigate('core:egress-nats'), true);
  assert.deepEqual(tabs, ['egress-nats']);

  await assert.rejects(host.navigate('core:rules'), (error) => error.status === 403 && error.payload.code === 'plugin_ui_capability_denied');
  await assert.rejects(host.navigate('core:egress-nats'), (error) => error.status === 429 && error.payload.code === 'plugin_ui_busy');
  now += 1000;
  await assert.rejects(host.navigate('plugin:other'), (error) => error.status === 403 && error.payload.code === 'plugin_ui_capability_denied');
  await assert.rejects(host.navigate('https://example.com'), (error) => error.status === 400 && error.payload.code === 'plugin_ui_invalid');
  await assert.rejects(host.navigate('plugin:firewall', { params: { 'bad key': 'x' } }), (error) => error.status === 400);
  await assert.rejects(host.navigate('plugin:firewall', { params: { client: 7 } }), (error) => error.status === 400);
  await assert.rejects(host.navigate('plugin:gone'), (error) => error.status === 404 && error.payload.code === 'plugin_ui_navigate_unavailable');

  assert.equal(await host.navigate('plugin:firewall', { params: { client: '192.168.1.20' } }), true);
  assert.deepEqual(tabs, ['egress-nats', 'plugin-firewall']);
  // The target page is not loaded yet: it reads the params once, when it loads.
  const firstLoad = app.__decoratePluginHTMLForTest('<html><head></head><body></body></html>', firewall);
  assert.match(firstLoad, /"navigation":\{"params":\{"client":"192\.168\.1\.20"\}\}/);
  const secondLoad = app.__decoratePluginHTMLForTest('<html><head></head><body></body></html>', firewall);
  assert.match(secondLoad, /"navigation":\{"params":\{\}\}/);

  now += 1000;
  app.el.pluginUIPanel.hidden = true;
  await assert.rejects(host.navigate('core:egress-nats'), (error) => error.status === 409 && error.payload.code === 'plugin_ui_hidden');
});

test('plugin pages report a field, list or popup in use; the panel reads it only for the frame in focus', async () => {
  const app = createHarness();
  app.state.plugins.data = [{ id: 'steer', name: 'Steer', status: 'active', asset_base_path: '/api/plugins/steer/assets/', ui: { entry: 'index.html', page: 'steer' } }];
  app.__context.fetch = pluginUIHTMLFetch();
  await app.openPluginUI('steer');
  attachPluginHostChildFrame(app);
  const frame = app.el.pluginUIFrame;
  const child = app.__child;
  const sent = [];
  const handlers = app.__windowListeners.message;
  app.__windowListeners.message = [(event) => { sent.push(event.data); handlers.forEach((handler) => handler(event)); }];
  const interactions = () => sent.filter((message) => message.type === 'veer-plugin-ui-interaction').map((message) => message.active);

  // A list opened in the page: reported once, on change.
  child.document.activeElement = makeNode('select');
  child.fire('focusin');
  child.fire('focusin');
  child.runTimers();
  assert.deepEqual(interactions(), [true]);
  assert.equal(frame.dataset.interacting, '1');
  app.__context.document.activeElement = frame;
  assert.equal(app.pluginFrameInteracting(), true);
  // The panel's focus elsewhere: the frame's report does not hold it.
  app.__context.document.activeElement = makeNode('button');
  assert.equal(app.pluginFrameInteracting(), false);
  app.__context.document.activeElement = frame;

  // A button or checkbox is not in use; an open menu is.
  child.document.activeElement = makeNode('input');
  child.document.activeElement.type = 'checkbox';
  child.fire('focusout');
  child.runTimers();
  assert.deepEqual(interactions(), [true, false]);
  assert.equal(app.pluginFrameInteracting(), false);
  child.document.querySelector = (selector) => (/\[role="menu"\]:not\(\[hidden\]\)/.test(selector) ? {} : null);
  child.fire('focusin');
  child.runTimers();
  assert.deepEqual(interactions(), [true, false, true]);
  assert.equal(app.pluginFrameInteracting(), true);

  // A reload starts from nothing in use.
  await app.openPluginUI('steer');
  assert.equal(frame.dataset.interacting, '');
  assert.equal(app.pluginFrameInteracting(), false);
});

test('plugin pages receive navigation params through onNavigate and VeerPluginHost.navigation', async () => {
  const app = createHarness();
  app.state.plugins.data = [{ id: 'steer', name: 'Steer', status: 'active', asset_base_path: '/api/plugins/steer/assets/', ui: { entry: 'index.html', page: 'steer' } }];
  app.__context.fetch = pluginUIHTMLFetch();
  await app.openPluginUI('steer');
  const host = attachPluginHostChildFrame(app);
  assert.deepEqual(JSON.parse(JSON.stringify(host.navigation.params)), {});
  const seen = [];
  const unsubscribe = host.onNavigate((params) => seen.push(params));
  app.el.pluginUIFrame.contentWindow.postMessage({ type: 'veer-plugin-navigate', pluginId: 'other', params: { a: 'x' } });
  app.el.pluginUIFrame.contentWindow.postMessage({ type: 'veer-plugin-navigate', pluginId: 'steer', params: { client: '10.0.0.2' } });
  assert.deepEqual(JSON.parse(JSON.stringify(seen)), [{ client: '10.0.0.2' }]);
  assert.equal(host.navigation.params.client, '10.0.0.2');
  unsubscribe();
  app.el.pluginUIFrame.contentWindow.postMessage({ type: 'veer-plugin-navigate', pluginId: 'steer', params: {} });
  assert.equal(seen.length, 1);
});

test('plugin pages see read-only mode through VeerPluginHost.readOnly and onReadOnlyChange', async () => {
  const app = createHarness();
  app.state.readOnly = true;
  app.state.plugins.data = [{ id: 'steer', name: 'Steer', status: 'active', asset_base_path: '/api/plugins/steer/assets/', ui: { entry: 'index.html', page: 'steer' } }];
  app.__context.fetch = pluginUIHTMLFetch();
  await app.openPluginUI('steer');
  const host = attachPluginHostChildFrame(app);
  assert.equal(host.readOnly, true);
  const seen = [];
  const unsubscribe = host.onReadOnlyChange((value) => seen.push(value));
  app.el.pluginUIFrame.contentWindow.postMessage({ type: 'veer-plugin-locale', pluginId: 'other', locale: 'zh-CN', readOnly: false });
  assert.equal(host.readOnly, true);
  app.el.pluginUIFrame.contentWindow.postMessage({ type: 'veer-plugin-locale', pluginId: 'steer', locale: 'zh-CN', readOnly: false });
  app.el.pluginUIFrame.contentWindow.postMessage({ type: 'veer-plugin-locale', pluginId: 'steer', locale: 'zh-CN', readOnly: false });
  assert.equal(host.readOnly, false);
  assert.deepEqual(seen, [false]);
  unsubscribe();
  app.el.pluginUIFrame.contentWindow.postMessage({ type: 'veer-plugin-locale', pluginId: 'steer', locale: 'zh-CN', readOnly: true });
  assert.equal(host.readOnly, true);
  assert.deepEqual(seen, [false]);
});

test('overview widgets show active plugin summaries as text and refresh on their own schedule', async () => {
  const app = createHarness();
  const container = makeNode('div');
  container.hidden = true;
  const translate = app.t;
  app.t = (key, params) => (key === 'overview.pluginWidgetFailed' ? 'Read failed: ' + params.message : translate.call(app, key, params));
  app.__context.document.getElementById = (id) => (id === 'overviewPluginWidgets' ? container : null);
  const tabs = [];
  app.activateTab = (tab) => tabs.push(tab);
  const contextDate = vm.runInContext('Date', app.__context);
  let now = 5000000;
  contextDate.now = () => now;
  const widgets = [
    { id: 'exits', title: 'Exits', source: { resource: 'status', key: 'summary' }, refresh_seconds: 15 },
    { id: 'top', title: 'Top', source: { action: 'summary' }, refresh_seconds: 60 },
    { id: 'bad', title: 'Bad', source: { action: 'apply' } }
  ];
  app.state.plugins.data = [
    {
      id: 'steer',
      name: 'Steer',
      status: 'active',
      asset_base_path: '/api/plugins/steer/assets/',
      ui: { entry: 'index.html', page: 'steer', page_title: 'Steer', dashboard_widgets: widgets },
      actions: [{ id: 'summary', runtime_update: 'runtime_query' }, { id: 'apply', runtime_update: 'runtime_apply' }]
    },
    {
      id: 'idle',
      name: 'Idle',
      status: 'disabled',
      asset_base_path: '/api/plugins/idle/assets/',
      ui: { entry: 'index.html', page: 'idle', dashboard_widgets: [{ id: 'x', source: { resource: 'status', key: 'summary' } }] }
    }
  ];
  const calls = [];
  app.apiCall = async (method, url, body, options) => {
    calls.push(method + ' ' + url);
    assert.equal(options && options.background, true, 'the refresh of the widgets is no activity');
    if (url === '/api/plugins/steer/resources/status/summary') {
      return { key: 'summary', data: { items: [{ label: 'Online', value: '2/3', tone: 'ok' }, { label: '<b>WAN</b>', value: 5, tone: 'weird' }], note: 'all good' } };
    }
    if (url === '/api/plugins/steer/actions/summary') return { status: 'completed', result: { items: [{ label: 'Top', value: '1 GB' }] } };
    throw new Error('unexpected ' + url);
  };

  app.__renderPluginDashboardWidgetsForTest();
  assert.equal(container.hidden, false);
  assert.equal(container.childNodes.length, 3);
  await app.__runPluginWidgetRefreshForTest();
  assert.deepEqual(calls, ['GET /api/plugins/steer/resources/status/summary', 'POST /api/plugins/steer/actions/summary']);
  const [exits, top, bad] = container.childNodes;
  assert.match(collectText(exits), /Steer · Exits/);
  assert.match(collectText(exits), /Online 2\/3/);
  assert.match(collectText(exits), /<b>WAN<\/b> 5/);
  assert.match(collectText(exits), /all good/);
  const items = findNodes(exits, (node) => node.tagName === 'LI');
  assert.equal(items[0].className, 'overview-plugin-widget-item tone-ok');
  assert.equal(items[1].className, 'overview-plugin-widget-item');
  assert.match(collectText(top), /Top 1 GB/);
  assert.match(collectText(bad), /not a runtime query/);

  now += 14000;
  await app.__runPluginWidgetRefreshForTest();
  assert.equal(calls.length, 2, 'nothing is due before refresh_seconds');
  now += 2000;
  await app.__runPluginWidgetRefreshForTest();
  assert.deepEqual(calls.slice(2), ['GET /api/plugins/steer/resources/status/summary']);

  now += 60000;
  app.state.pageVisible = false;
  await app.__runPluginWidgetRefreshForTest();
  assert.equal(calls.length, 3, 'a hidden page does not refresh widgets');

  app.state.plugins.data[0].status = 'error';
  app.__renderPluginDashboardWidgetsForTest();
  assert.equal(container.hidden, true);
  assert.equal(container.childNodes.length, 0);
});

test('plugin file bridge streams a Blob upload with progress and enforces area grants', async () => {
  const app = createHarness();
  app.state.plugins.data = [{
    id: 'vpn_core',
    name: 'VPN',
    asset_base_path: '/api/plugins/vpn_core/assets/',
    control: {
      files: [
        { area: 'cores', max_bytes: 64, max_files: 4, ui: ['list', 'put', 'delete'] },
        { area: 'private', max_bytes: 64, max_files: 4 }
      ]
    },
    ui: { entry: 'index.html' }
  }];
  app.__context.fetch = async function fetch(url) {
    if (url.endsWith('index.html')) {
      return { ok: true, status: 200, headers: { get(name) { return String(name).toLowerCase() === 'content-type' ? 'text/html; charset=utf-8' : ''; } }, text: async () => '<!doctype html><title>VPN</title>' };
    }
    return { ok: false, status: 404, statusText: 'not found', headers: { get() { return ''; } }, text: async () => '', json: async () => ({}) };
  };
  const uploads = [];
  app.authHeaders = (method, extra) => Object.assign({ 'X-Veer-CSRF': 'csrf-token' }, extra || {});
  app.setReadOnly = (value) => { app.readOnlySeen = value; };
  app.__context.XMLHttpRequest = class TestXHR {
    constructor() {
      this.headers = {};
      this.upload = {};
      this.status = 0;
      this.responseText = '';
    }
    open(method, url) {
      this.method = method;
      this.url = url;
    }
    setRequestHeader(key, value) {
      this.headers[key] = value;
    }
    getResponseHeader(key) {
      return key === 'X-Veer-Read-Only' ? '0' : null;
    }
    send(body) {
      uploads.push(this);
      this.body = body;
      this.upload.onprogress({ loaded: 32, total: 64, lengthComputable: true });
      this.upload.onprogress({ loaded: 64, total: 64, lengthComputable: true });
      this.status = 200;
      this.responseText = JSON.stringify({ area: 'cores', name: 'sing-box.tar.gz', bytes: 64, sha256: 'a'.repeat(64) });
      this.onload();
    }
  };
  const apiCalls = [];
  app.apiCall = async function apiCall(method, reqPath) {
    apiCalls.push(method + ' ' + reqPath);
    if (reqPath === '/api/plugins/vpn_core/files') {
      return { areas: [{ area: 'cores', files: [] }, { area: 'private', files: [{ name: 'secret' }] }] };
    }
    return { deleted: true };
  };

  await app.openPluginUI('vpn_core');
  const host = attachPluginHostChildFrame(app);
  assert.deepEqual(JSON.parse(JSON.stringify(host.files.areas.map((area) => area.area))), ['cores'], 'an area without page grants is not offered');

  const progress = [];
  const data = new app.__context.Blob(['core bytes'], { type: 'application/gzip' });
  data.size = 64;
  const info = await host.files.put('cores', 'sing-box.tar.gz', data, { onProgress: (event) => progress.push(event.loaded) });
  assert.equal(info.name, 'sing-box.tar.gz');
  assert.equal(uploads.length, 1);
  assert.equal(uploads[0].method, 'PUT');
  assert.equal(uploads[0].url, '/api/plugins/vpn_core/files/cores/sing-box.tar.gz');
  assert.equal(uploads[0].body, data, 'the Blob itself is the request body (no JSON, no Base64)');
  assert.equal(uploads[0].headers['Content-Type'], 'application/octet-stream');
  assert.equal(uploads[0].headers['X-Veer-CSRF'], 'csrf-token');
  assert.equal(uploads[0].withCredentials, true);
  assert.deepEqual(progress, [32, 64]);
  assert.equal(app.readOnlySeen, false);

  // Listing hides areas the page was not granted.
  const listed = await host.files.list();
  assert.deepEqual(JSON.parse(JSON.stringify(listed.areas.map((area) => area.area))), ['cores']);
  assert.deepEqual(JSON.parse(JSON.stringify(await host.files.remove('cores', 'sing-box.tar.gz'))), { deleted: true });
  assert.ok(apiCalls.includes('DELETE /api/plugins/vpn_core/files/cores/sing-box.tar.gz'), apiCalls.join(', '));

  // Grants, names and sizes are checked before anything is sent.
  await assert.rejects(host.files.put('private', 'x.bin', data), (error) => error.status === 403);
  await assert.rejects(host.files.text('cores', 'sing-box.tar.gz'), (error) => error.status === 403, 'cores grants no get');
  await assert.rejects(host.files.put('cores', '../x', data), (error) => error.status === 400);
  const big = new app.__context.Blob(['x']);
  big.size = 65;
  await assert.rejects(host.files.put('cores', 'big.bin', big), (error) => error.status === 413);
  await assert.rejects(host.files.put('cores', 'x.bin', { not: 'a blob' }), (error) => error.status === 400);
  assert.equal(uploads.length, 1, 'a refused upload reached the network');
});
