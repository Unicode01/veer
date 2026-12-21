const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const domStub = require('./dom_stub.js');
const vm = require('node:vm');

function makeNode(tagName) {
  const classes = new Set();
  const listeners = {};
  const node = {
    tagName: String(tagName || 'div').toUpperCase(),
    className: '',
    textContent: '',
    title: '',
    hidden: false,
    disabled: false,
    checked: false,
    value: '',
    files: [],
    style: {},
    dataset: {},
    attributes: {},
    childNodes: [],
    parentNode: null,
    scrollTop: 0,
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
      child.parentNode = node;
      node.childNodes.push(child);
      return child;
    },
    removeChild(child) {
      const index = node.childNodes.indexOf(child);
      if (index >= 0) node.childNodes.splice(index, 1);
      child.parentNode = null;
      return child;
    },
    setAttribute(name, value) {
      node.attributes[String(name)] = value === true ? '' : String(value);
    },
    getAttribute(name) {
      return Object.prototype.hasOwnProperty.call(node.attributes, name) ? node.attributes[name] : null;
    },
    addEventListener(type, handler) {
      if (!listeners[type]) listeners[type] = [];
      listeners[type].push(handler);
    },
    async dispatch(type, event = {}) {
      const handlers = listeners[type] || [];
      for (const handler of handlers) await handler(Object.assign({ target: node, preventDefault() {} }, event));
    },
    querySelector() {
      return null;
    },
    querySelectorAll() {
      return [];
    },
    focus() {},
    contains(target) {
      return target === node || node.childNodes.some((child) => child.contains && child.contains(target));
    }
  };
  Object.defineProperty(node, 'firstChild', {
    get() {
      return node.childNodes[0] || null;
    }
  });
  return node;
}

function createHarness() {
  const calls = [];
  const notifications = [];
  const confirmations = [];
  const elements = {
    confirmModal: makeNode('div'),
    pluginManagerModal: makeNode('div'),
    pluginManagerTitle: makeNode('h2'),
    pluginManagerMeta: makeNode('p'),
    pluginManagerNav: makeNode('div'),
    pluginManagerBody: makeNode('div'),
    closePluginManagerBtn: makeNode('button'),
    managePluginsAdvancedBtn: makeNode('button')
  };
  let apiHandler = async () => ({});
  let rawHandler = async () => ({ ok: true, status: 201, statusText: 'Created', json: async () => ({}) });
  let confirmResult = true;
  const documentListeners = {};
  const document = {
    activeElement: null,
    createElement: makeNode,
    createTextNode(text) {
      const node = makeNode('#text');
      node.textContent = String(text || '');
      return node;
    },
    addEventListener(type, handler) {
      if (!documentListeners[type]) documentListeners[type] = [];
      documentListeners[type].push(handler);
    }
  };
  const app = {
    ...domStub,
    __enablePluginTests: true,
    el: elements,
    state: {
      locale: 'en-US',
      activeRequests: 0,
      plugins: {
        catalog: { runtime: { remote_install_enabled: false, exec_enabled: true } },
        data: [{
          id: 'demo',
          name: 'Demo',
          version: '1.0.0',
          status: 'active',
          stability: 'stable',
          kind: 'control',
          source: 'plugins/demo',
          runtime: {
            mode: 'control',
            attachment_count: 0,
            control_health: { status: 'healthy', calls: 2, failures: 0 },
            worker_queue: { pending_requests: 0, request_limit: 256 },
            event_bus: { delivered: 1, dropped: 0 }
          }
        }],
        manager: {
          open: false,
          view: '',
          pluginID: '',
          tab: '',
          busy: false,
          stage: null,
          trustKeys: [],
          auditLogs: [],
          history: [],
          logs: null,
          secrets: null
        }
      }
    },
    t(key, params) {
      let text = String(key);
      Object.keys(params || {}).forEach((name) => {
        text = text.replaceAll('{{' + name + '}}', String(params[name] == null ? '' : params[name]));
      });
      return text;
    },
    createNode(tagName, options = {}) {
      const node = makeNode(tagName);
      if (options.className) {
        String(options.className).split(/\s+/).filter(Boolean).forEach((name) => node.classList.add(name));
      }
      if (options.text != null) node.textContent = String(options.text);
      if (options.title) node.title = String(options.title);
      Object.entries(options.attrs || {}).forEach(([name, value]) => {
        if (value == null || value === false) return;
        node.setAttribute(name, value === true ? '' : String(value));
      });
      Object.entries(options.dataset || {}).forEach(([name, value]) => {
        if (value != null) node.dataset[name] = String(value);
      });
      if (options.disabled) node.disabled = true;
      this.appendNodeContent(node, options.children);
      return node;
    },
    appendNodeContent(parent, content) {
      if (content == null || content === false) return;
      if (Array.isArray(content)) {
        content.forEach((item) => this.appendNodeContent(parent, item));
        return;
      }
      if (typeof content === 'string' || typeof content === 'number') {
        parent.appendChild(document.createTextNode(content));
        return;
      }
      parent.appendChild(content);
    },
    clearNode(node) {
      while (node && node.firstChild) node.removeChild(node.firstChild);
    },
    createCell(content) {
      const cell = makeNode('td');
      this.appendNodeContent(cell, content);
      return cell;
    },
    formatBytes(value) {
      return String(Number(value || 0)) + ' B';
    },

    isAuthenticated() {
      return true;
    },
    async authFetch(url, init) {
      const request = Object.assign({ credentials: 'same-origin' }, init || {});
      request.headers = Object.assign({}, request.headers || {});
      const method = String(request.method || 'GET').toUpperCase();
      if (method !== 'GET' && method !== 'HEAD') request.headers['X-Veer-CSRF'] = 'test-csrf';
      const response = await rawHandler(url, request);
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
    renderOverview() {},
    renderPluginsTable() {
      this.renderedPlugins = true;
    },
    async loadPlugins() {
      this.loadedPlugins = true;
    },
    async apiCall(method, requestPath, body) {
      calls.push({ method, path: requestPath, body });
      return apiHandler(method, requestPath, body);
    },
    async confirmAction(options) {
      confirmations.push(options || {});
      return confirmResult;
    },
    notify(type, message) {
      notifications.push({ type, message });
    },
    refreshLocalizedUI() {}
  };

  const context = vm.createContext({
    window: {
      VeerApp: app,
      setTimeout(fn) {
        if (typeof fn === 'function') fn();
      }
    },
    document,
    fetch: (...args) => rawHandler(...args),
    console,
    Intl,
    Date,
    JSON,
    URL,
    encodeURIComponent
  });
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'js', 'plugin_manager.js'), 'utf8');
  vm.runInContext(source, context, { filename: 'plugin_manager.js' });
  app.__calls = calls;
  app.__notifications = notifications;
  app.__confirmations = confirmations;
  app.__setAPIHandler = (handler) => { apiHandler = handler; };
  app.__setRawHandler = (handler) => { rawHandler = handler; };
  app.__setConfirmResult = (value) => { confirmResult = value; };
  app.__documentListeners = documentListeners;
  return app;
}

function descendantText(node) {
  if (!node) return '';
  return [node.textContent, node.title].concat((node.childNodes || []).map(descendantText)).filter(Boolean).join(' ');
}

function findDescendant(node, predicate) {
  if (!node) return null;
  if (predicate(node)) return node;
  for (const child of node.childNodes || []) {
    const found = findDescendant(child, predicate);
    if (found) return found;
  }
  return null;
}

function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

test('audit view filters by plugin and paginates with before_id', async () => {
  const app = createHarness();
  const state = app.state.plugins.manager;
  state.open = true;
  state.view = 'audit';
  state.auditPluginID = 'demo';
  const firstPage = Array.from({ length: 50 }, (_, index) => ({
    id: 100 - index,
    plugin_id: 'demo',
    operation: 'package.stage',
    outcome: 'success',
    details: {},
    created_at: '2026-07-14T00:00:00Z'
  }));
  app.__setAPIHandler(async (_method, requestPath) => {
    if (requestPath.includes('before_id=')) return { logs: [{ id: 49, plugin_id: 'demo', operation: 'older', outcome: 'success', details: {} }] };
    return { logs: firstPage };
  });

  await app.__pluginManagerLoadAuditForTest(false);
  assert.equal(state.auditLogs.length, 50);
  assert.equal(state.auditHasMore, true);
  await app.__pluginManagerLoadAuditForTest(true);
  assert.equal(state.auditLogs.length, 51);
  assert.match(app.__calls[0].path, /plugin_id=demo/);
  assert.match(app.__calls[1].path, /before_id=51/);
});

test('dead-letter manager lists retries and discards durable deliveries', async () => {
  const app = createHarness();
  const state = app.state.plugins.manager;
  state.open = true;
  state.view = 'dead-letters';
  const first = {
    id: 2,
    delivery_id: '1'.repeat(32),
    target_plugin: 'demo',
    source_plugin: 'source',
    topic: 'plugin.source.changed',
    attempts: 2,
    max_attempts: 2,
    status: 'dead',
    last_error: 'handler failed'
  };
  const second = Object.assign({}, first, { id: 1, delivery_id: '2'.repeat(32) });
  let deadLetters = [first, second];
  app.__setAPIHandler(async (method, requestPath, body) => {
    if (method === 'GET' && requestPath === '/api/plugin-event-dead-letters?limit=100') return deadLetters;
    if (method === 'POST' && requestPath === '/api/plugin-event-dead-letters/retry') {
      assert.deepEqual(plain(body), { plugin_id: 'demo', delivery_id: first.delivery_id });
      deadLetters = [second];
      return Object.assign({}, first, { status: 'pending' });
    }
    if (method === 'POST' && requestPath === '/api/plugin-event-dead-letters/discard') {
      assert.deepEqual(plain(body), { plugin_id: 'demo', delivery_id: second.delivery_id });
      deadLetters = [];
      return { discarded: true };
    }
    throw new Error('unexpected request ' + method + ' ' + requestPath);
  });

  await app.__pluginManagerLoadDeadLettersForTest(false);
  const retry = findDescendant(app.el.pluginManagerBody, (node) => node.tagName === 'BUTTON' && node.textContent === 'plugins.deadLetters.retry');
  assert.ok(retry, 'retry button should be rendered');
  await retry.dispatch('click');
  const discard = findDescendant(app.el.pluginManagerBody, (node) => node.tagName === 'BUTTON' && node.textContent === 'plugins.deadLetters.discard');
  assert.ok(discard, 'discard button should be rendered');
  await discard.dispatch('click');
  assert.equal(state.deadLetters.length, 0);
  assert.ok(app.__calls.some((call) => call.path === '/api/plugin-event-dead-letters/retry'));
  assert.ok(app.__calls.some((call) => call.path === '/api/plugin-event-dead-letters/discard'));
});

test('secret status and rotation preserve only public keyring metadata', async () => {
  const app = createHarness();
  const state = app.state.plugins.manager;
  state.open = true;
  state.view = 'secrets';
  app.__setAPIHandler(async (method, requestPath) => {
    if (method === 'GET') {
      assert.equal(requestPath, '/api/plugin-secrets');
      return { available: true, persistent: true, active_key: 'a'.repeat(32), key_count: 1 };
    }
    assert.equal(requestPath, '/api/plugin-secrets');
    return { active_key: 'b'.repeat(32), rotated_at: '2026-07-14T01:00:00Z' };
  });

  await app.__pluginManagerLoadSecretsForTest();
  assert.equal(state.secrets.active_key, 'a'.repeat(32));
  await app.rotatePluginSecrets();
  assert.equal(state.secrets.active_key, 'b'.repeat(32));
  assert.deepEqual(app.__calls.map((call) => [call.method, call.path]), [
    ['GET', '/api/plugin-secrets'],
    ['POST', '/api/plugin-secrets']
  ]);
});

test('history and log loaders use bounded plugin-scoped endpoints', async () => {
  const app = createHarness();
  const state = app.state.plugins.manager;
  state.open = true;
  state.view = 'plugin';
  state.pluginID = 'demo';
  state.tab = 'history';
  app.__setAPIHandler(async (_method, requestPath) => {
    if (requestPath.includes('/history')) return [{ id: 'history', version: '0.9.0' }];
    return { plugin_id: 'demo', logs: [], state: { entries: 0, dropped: 0 } };
  });
  await app.__pluginManagerLoadHistoryForTest('demo');
  assert.equal(state.history.length, 1);
  state.tab = 'logs';
  state.logLevel = 'error';
  await app.__pluginManagerLoadLogsForTest('demo');
  assert.equal(app.__calls[0].path, '/api/plugin-packages/history?plugin_id=demo');
  assert.equal(app.__calls[1].path, '/api/plugins/demo/logs?limit=200&level=error');
});

test('mutating operations lock modal dismissal and authentication closes it forcibly', () => {
  const app = createHarness();
  const state = app.state.plugins.manager;
  app.openPluginManager('secrets');
  state.busy = true;
  app.openPluginManager('secrets');
  state.busy = true;
  assert.equal(app.closePluginManager(), false);
  assert.equal(state.open, true);
  app.showTokenModal();
  assert.equal(state.open, false);
  assert.equal(app.showedTokenModal, true);
});

test('plugin manager ignores escape while a confirmation modal is active', () => {
  const app = createHarness();
  const state = app.state.plugins.manager;
  app.openPluginManager('secrets');
  app.el.confirmModal.classList.add('active');
  const handler = app.__documentListeners.keydown[0];
  assert.equal(typeof handler, 'function');
  handler({key: 'Escape', preventDefault() {}});
  assert.equal(state.open, true);

  app.el.confirmModal.classList.remove('active');
  handler({key: 'Escape', preventDefault() {}});
  assert.equal(state.open, false);
});

test('plugin manager keeps routine navigation separate from advanced operations', async () => {
  const app = createHarness();
  await app.el.managePluginsAdvancedBtn.dispatch('click');

  assert.equal(app.state.plugins.manager.view, 'advanced');
  const navText = descendantText(app.el.pluginManagerNav);
  assert.match(navText, /plugins\.manager\.advanced/);
  assert.doesNotMatch(navText, /plugins\.catalog\.add|plugins\.trust\.title|plugins\.audit\.title|plugins\.secrets\.title/);

  const bodyText = descendantText(app.el.pluginManagerBody);
  assert.doesNotMatch(bodyText, /plugins\.package\.install|plugins\.repository\.title|plugins\.trust\.title/);
  assert.match(bodyText, /plugins\.audit\.title/);
  assert.match(bodyText, /plugins\.deadLetters\.title/);
  assert.match(bodyText, /plugins\.secrets\.title/);
  assert.doesNotMatch(bodyText, /plugins\.admin\.title/);
});

test('plugin manager menu reserves persistent focus styling for keyboard focus', () => {
  const css = fs.readFileSync(path.join(__dirname, '..', 'web', 'css', 'tables.css'), 'utf8');
  assert.match(css, /\.plugin-manager-menu-item:hover,\s*\.plugin-manager-menu-item:focus-visible/);
  assert.doesNotMatch(css, /\.plugin-manager-menu-item:hover,\s*\.plugin-manager-menu-item:focus\s*\{/);
});

test('plugin overview exposes plugin worker health and package probation', async () => {
  const app = createHarness();
  app.state.plugins.data[0].runtime.isolation = {
    enabled: true,
    platform: 'linux/amd64',
    process_count: 2,
    pids: [101, 202],
    restart_count: 3,
    rss_bytes: 4096,
    last_error: 'worker exited'
  };
  app.state.plugins.data[0].runtime.leases = [
    { type: 'net.link.state', key: 'host0/mtu' },
    { type: 'net.route', key: '0.0.0.0/0|host0|100|0' }
  ];
  app.state.plugins.data[0].runtime.operations = {
    total: 4,
    resumable: 2,
    bytes: 8192,
    by_status: { running: 2, completed: 2 }
  };
  const state = app.state.plugins.manager;
  state.open = true;
  state.view = 'plugin';
  state.pluginID = 'demo';
  state.tab = 'overview';
  app.__setAPIHandler(async () => [{
    plugin_id: 'demo', version: '1.0.0', pending: false,
    started_at: '2026-07-14T00:00:00Z', expires_at: '2026-07-14T00:10:00Z',
    previous_history_id: 'history-1', unclean_starts: 0
  }]);
  await app.__pluginManagerLoadOverviewForTest('demo');
  const text = descendantText(app.el.pluginManagerBody);
  assert.ok(findDescendant(app.el.pluginManagerBody, (node) => node.tagName === 'SUMMARY' && node.textContent === 'plugins.manager.technicalDetails'));
  // Removing a plugin is done on the host: no maintenance section.
  assert.ok(!findDescendant(app.el.pluginManagerBody, (node) => node.tagName === 'SUMMARY' && node.textContent === 'plugins.manager.maintenance'));
  assert.match(text, /plugins\.manager\.isolation/);
  assert.match(text, /plugins\.manager\.hostProcesses/);
  assert.match(text, /2 \/ plugins\.manager\.restarts 3/);
  assert.match(text, /PID 101, 202/);
  assert.match(text, /worker exited/);
  assert.match(text, /plugins\.manager\.leases/);
  assert.match(text, /host0\/mtu/);
  assert.match(text, /plugins\.manager\.operations/);
  assert.match(text, /4 \/ plugins\.manager\.resumable 2/);
  assert.match(text, /running: 2/);
  assert.match(text, /plugins\.probation\.title/);
  assert.match(text, /plugins\.probation\.observing/);
  assert.match(text, /history-1/);
});

test('plugin overview exposes atomic probation group members', async () => {
  const app = createHarness();
  const state = app.state.plugins.manager;
  state.open = true;
  state.view = 'plugin';
  state.pluginID = 'demo';
  state.tab = 'overview';
  app.__setAPIHandler(async (method, requestPath) => {
    assert.equal(method, 'GET');
    if (requestPath.startsWith('/api/plugin-packages/probations?')) {
      return [{
        plugin_id: 'demo', version: '2.0.0', pending: false, group_id: 'a'.repeat(32),
        started_at: '2026-07-14T00:00:00Z', expires_at: '2026-07-14T00:10:00Z'
      }];
    }
    assert.equal(requestPath, '/api/plugin-packages/probation-groups?group_id=' + 'a'.repeat(32));
    return [{
      id: 'a'.repeat(32),
      members: [
        { plugin_id: 'demo', version: '2.0.0', operation: 'update' },
        { plugin_id: 'dependency', version: '2.0.0', operation: 'update' }
      ]
    }];
  });
  await app.__pluginManagerLoadOverviewForTest('demo');
  const text = descendantText(app.el.pluginManagerBody);
  assert.match(text, /plugins\.probation\.group/);
  assert.match(text, /plugins\.probation\.groupMeta/);
  assert.match(text, /dependency \/ 2\.0\.0 \/ update/);
});


// Plugins are installed, updated, rolled back and removed on the host
// (veer plugin): the panel inspects and controls them.
test('the panel has no installation controls and keeps inspection', async () => {
  const app = createHarness();
  for (const view of ['install', 'repositories', 'trust']) {
    app.openPluginManager(view);
    assert.equal(app.state.plugins.manager.view, 'advanced');
  }
  app.state.plugins.catalog = { runtime: { remote_install_enabled: true, exec_enabled: true } };
  app.openPluginManager('install');
  assert.equal(app.state.plugins.manager.view, 'advanced');
  assert.doesNotMatch(descendantText(app.el.pluginManagerNav), /plugins.catalog.add/);
  assert.doesNotMatch(descendantText(app.el.pluginManagerBody), /plugins.trust.title/);
  app.openPluginManager('repositories');
  assert.equal(app.state.plugins.manager.view, 'advanced');
  assert.equal(app.__calls.length, 0);
  app.__setAPIHandler(async () => []);
  app.openPluginManager('plugin', { pluginID: 'demo', tab: 'overview' });
  await new Promise((resolve) => setImmediate(resolve));
  assert.match(descendantText(app.el.pluginManagerBody), /demo/);
  assert.doesNotMatch(descendantText(app.el.pluginManagerBody), /plugins.uninstall.action/);
  app.__setAPIHandler(async () => [{ id: 'old', version: '0.9.0' }]);
  app.openPluginManager('plugin', { pluginID: 'demo', tab: 'history' });
  await new Promise((resolve) => setImmediate(resolve));
  assert.match(descendantText(app.el.pluginManagerBody), /0.9.0/);
  assert.doesNotMatch(descendantText(app.el.pluginManagerBody), /plugins.history.rollback/);
  for (const name of ['stagePluginPackage', 'stagePluginPackages', 'applyStagedPluginPackage', 'applyStagedPluginPackages', 'preparePluginRollback', 'uninstallPluginPackage', 'addPluginTrustKey', 'deletePluginTrustKey', 'syncPluginManagerPolicy']) {
    assert.equal(app[name], undefined, name);
  }
  assert.ok(app.__calls.every((call) => !/plugin-packages\/(stage|apply|rollback|uninstall)|plugin-trust|plugin-repositor/.test(call.path)), JSON.stringify(app.__calls));
});
