(function () {
  'use strict';
  const app = window.VeerApp;
  if (!app || !app.el.appRoot) return;
  const node = (tag, options) => app.createNode(tag, options || {});
  const text = (key, params) => app.t(key, params);
  const configs = [
    { tab: 'rules', state: 'rules', stem: 'Rule', form: 'rule', title: 'tab.rules', color: 'blue', render: 'renderRulesTable', idColumn: 1, stats: '/api/rules/stats', statsKey: 'rule_id' },
    { tab: 'sites', state: 'sites', stem: 'Site', form: 'site', title: 'tab.sites', color: 'violet', render: 'renderSitesTable', idColumn: 0, stats: '/api/sites/stats', statsKey: 'site_id' },
    { tab: 'ranges', state: 'ranges', stem: 'Range', form: 'range', title: 'tab.ranges', color: 'green', render: 'renderRangesTable', idColumn: 0, stats: '/api/ranges/stats', statsKey: 'range_id' },
    { tab: 'managed-networks', state: 'managedNetworks', stem: 'ManagedNetwork', form: 'managedNetwork', title: 'tab.managedNetworks', color: 'brown', render: 'renderManagedNetworksTable', idColumn: 0 },
    { tab: 'egress-nats', state: 'egressNATs', stem: 'EgressNAT', form: 'egressNAT', title: 'tab.egressNATs', color: 'slate', render: 'renderEgressNATsTable', idColumn: 0, stats: '/api/egress-nats/stats', statsKey: 'egress_nat_id' },
    { tab: 'ipv6-assignments', state: 'ipv6Assignments', stem: 'IPv6Assignment', form: 'ipv6Assignment', title: 'tab.ipv6Assignments', color: 'rose', render: 'renderIPv6AssignmentsTable', idColumn: 0 }
  ];
  const reservation = { tab: 'managed-networks', state: 'managedNetworkReservations', stem: 'ManagedNetworkReservation', form: 'managedNetworkReservation', title: 'managedNetworkReservation.list.title', color: 'brown' };
  const allForms = configs.concat(reservation);
  let activeDrawer = null;
  let drawerSnapshot = '';
  let drawerReturn = null;
  let commandReturn = null;
  let closingDrawer = false;
  let sidebarOpen = false;
  let commandIndex = 0;
  let commands = [];
  // A plugin page waits for the plugin list: from the address, or (from
  // the start page) with the rules to fall back to.
  let pendingHash = '';
  let pendingStart = false;
  let selectedNetworkID = 0;
  let networkSubview = 'overview';
  const shell = {};

  function wrap(name, after) {
    const original = app[name];
    if (typeof original !== 'function') return;
    app[name] = function () {
      const result = original.apply(app, arguments);
      after.apply(app, arguments);
      return result;
    };
  }

  function tone(item) {
    if (item.enabled === false) return 'off';
    const values = [item.status, item.runtime_status, item.ipv4_runtime_status, item.ipv6_runtime_status].filter(Boolean).map(String);
    if (item.runtime_error || values.some((value) => /error|failed|degraded|conflict/.test(value))) return 'attention';
    if (values.some((value) => /^(running|active|ready|applied|up|ok)$/.test(value))) return 'live';
    return 'pending';
  }

  function routeParts(cfg, item) {
    switch (cfg.state) {
      case 'rules': return [[item.in_interface, item.in_ip, item.in_port], [item.out_interface, item.out_ip, item.out_port]];
      case 'sites': return [[item.listen_interface, item.listen_ip, [Number(item.backend_http_port) > 0 ? 80 : null, Number(item.backend_https_port) > 0 ? 443 : null].filter(Boolean).join(' / ')], ['', item.backend_ip, [item.backend_http_port, item.backend_https_port].filter((port) => Number(port) > 0).join(' / ')]];
      case 'ranges': {
        const start = Number(item.out_start_port) || Number(item.start_port);
        return [[item.in_interface, item.in_ip, item.start_port && item.start_port + '–' + item.end_port], [item.out_interface, item.out_ip, start && start + '–' + (start + Number(item.end_port) - Number(item.start_port))]];
      }
      case 'egressNATs': return [[item.parent_interface, item.child_interface || text('patchbay.allDevices'), ''], [item.out_interface, item.out_source_ip || text('common.auto'), '']];
      case 'ipv6Assignments': return [[item.parent_interface, item.parent_prefix, ''], [item.target_interface, item.assigned_prefix || item.address, '']];
      case 'managedNetworks': return [[item.bridge, item.ipv4_cidr || item.name, ''], [item.uplink_interface || item.ipv6_parent_interface, item.ipv6_parent_prefix || text('patchbay.upstream'), '']];
      default: return [[], []];
    }
  }

  function portLabel(parts) {
    const label = node('span', { className: 'port-label' });
    if (parts[0]) label.appendChild(node('span', { className: 'port-interface', text: parts[0] }));
    // A long IPv6 address breaks between its groups, not inside one.
    const address = String(parts[1] || '—').match(/[^:]*:|[^:]+$/g) || [];
    label.appendChild(node('span', { className: 'port-address', children: address.length > 2 ? address.flatMap((group) => [document.createTextNode(group), node('wbr')]) : [document.createTextNode(parts[1] || '—')] }));
    if (parts[2]) label.appendChild(node('strong', { className: 'port-number', text: ':' + parts[2] }));
    label.title = parts.filter(Boolean).join(' · ');
    return label;
  }

  function routeNode(cfg, item) {
    const labels = routeParts(cfg, item).map(portLabel);
    // A long route, such as one with an IPv6 address, does not fit one line beside the other columns (less still
    // beside a traffic column): it breaks between its labels, one that is a little shorter only on a narrower page.
    const lengths = labels.map((label) => label.textContent.length), length = lengths[0] + lengths[1];
    const wide = length > (cfg.stats ? 54 : 64);
    const long = !!cfg.stats && (Math.max(...lengths) > 30 || (cfg.state === 'rules' && length > 45));
    return node('div', {
      className: 'patch-route route-' + cfg.color + (item.enabled === false ? ' route-off' : '') + (wide ? ' is-wide' : '') + (long ? ' is-long' : ''),
      children: [labels[0], node('span', { className: 'patch-cable', attrs: { 'aria-hidden': 'true' } }), labels[1]]
    });
  }

  // Live traffic is sampled client-side so each row can show a short rate history.
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const TRAFFIC_SLOTS = 30;
  const traffic = {};
  function trafficFor(cfg) {
    if (!traffic[cfg.state]) traffic[cfg.state] = { at: 0, busy: false, ready: false, byId: new Map(), total: [], in: 0, out: 0 };
    return traffic[cfg.state];
  }
  function pushSample(list, value) {
    list.push(value);
    if (list.length > TRAFFIC_SLOTS) list.shift();
  }
  async function sampleTraffic(cfg) {
    if (!cfg || !cfg.stats || !app.isAuthenticated() || document.hidden || !app.hasPart(cfg.tab)) return;
    const store = trafficFor(cfg);
    if (store.busy || Date.now() - store.at < 4000) return;
    store.busy = true;
    store.at = Date.now();
    try {
      // Every row counts in the total: the pages are read to the end.
      const items = [];
      for (let page = 1, total = 1; items.length < total; page++) {
        const query = cfg.state === 'sites' ? '' : '?page=' + page + '&page_size=5000';
        const response = await app.authFetch(cfg.stats + query, { cache: 'no-store' }, { background: true });
        if (!response.ok) return;
        const payload = await response.json();
        const part = Array.isArray(payload) ? payload : (payload && payload.items) || [];
        items.push(...part);
        total = part.length && !Array.isArray(payload) ? Number(payload.total) || 0 : 0;
      }
      await readCounting().catch(() => {});
      const seen = new Set();
      let totalIn = 0;
      let totalOut = 0;
      items.forEach((entry) => {
        const id = Number(entry[cfg.statsKey]);
        const speedIn = Number(entry.speed_in) || 0;
        const speedOut = Number(entry.speed_out) || 0;
        const slot = store.byId.get(id) || { samples: [] };
        slot.rate = speedIn + speedOut;
        pushSample(slot.samples, slot.rate);
        store.byId.set(id, slot);
        seen.add(id);
        totalIn += speedIn;
        totalOut += speedOut;
      });
      store.byId.forEach((_, id) => { if (!seen.has(id)) store.byId.delete(id); });
      store.in = totalIn;
      store.out = totalOut;
      pushSample(store.total, totalIn + totalOut);
      store.ready = true;
      if (configForTab(app.state.activeTab) === cfg) { paintTraffic(cfg); renderKPIs(cfg); }
    } catch (_) {
      /* Traffic is supplementary; the resource list stays authoritative. */
    } finally {
      store.busy = false;
    }
  }

  function sparkline(values, options) {
    const opts = options || {};
    const width = opts.width || 72;
    const height = opts.height || 22;
    const step = width / (TRAFFIC_SLOTS - 1);
    const max = Math.max(1, ...values);
    const points = values.map((value, index) => [width - (values.length - 1 - index) * step, height - 2 - (value / max) * (height - 6)]);
    const svg = document.createElementNS(SVG_NS, 'svg');
    Object.entries({ viewBox: '0 0 ' + width + ' ' + height, width: String(width), height: String(height), 'aria-hidden': 'true', class: 'sparkline' + (opts.live ? ' is-live' : '') }).forEach(([key, value]) => svg.setAttribute(key, value));
    const base = document.createElementNS(SVG_NS, 'path');
    base.setAttribute('d', 'M0 ' + (height - 1.5) + ' H' + width);
    base.setAttribute('class', 'spark-base');
    svg.appendChild(base);
    if (points.length > 1) {
      const line = points.map((point, index) => (index ? 'L' : 'M') + point[0].toFixed(1) + ' ' + point[1].toFixed(1)).join(' ');
      const area = document.createElementNS(SVG_NS, 'path');
      area.setAttribute('d', line + ' L' + width + ' ' + height + ' L' + points[0][0].toFixed(1) + ' ' + height + ' Z');
      area.setAttribute('class', 'spark-area');
      const stroke = document.createElementNS(SVG_NS, 'path');
      stroke.setAttribute('d', line);
      stroke.setAttribute('class', 'spark-line');
      const dot = document.createElementNS(SVG_NS, 'circle');
      const last = points[points.length - 1];
      Object.entries({ cx: last[0].toFixed(1), cy: last[1].toFixed(1), r: '2', class: 'spark-dot' }).forEach(([key, value]) => dot.setAttribute(key, value));
      svg.append(area, stroke, dot);
    }
    return svg;
  }

  // Kernel-forwarded traffic is only counted with the setting on. Without it a
  // busy row has zeros too, so a zero is no figure. The flag is read apart from
  // the diagnostics page's view, and again now and then: a restart changes it.
  const counting = { at: 0, off: false };
  async function readCounting() {
    if (Date.now() - counting.at < 60000) return;
    counting.at = Date.now();
    const response = await app.authFetch('/api/kernel/runtime', { cache: 'no-store' }, { background: true });
    if (response.ok) counting.off = (await response.json()).traffic_stats === false;
  }
  function uncounted(cfg, item) {
    return counting.off && (cfg.state === 'egressNATs' || (cfg.state !== 'sites' && item.effective_engine === 'kernel'));
  }

  function trafficNode(cfg, item) {
    const slot = trafficFor(cfg).byId.get(Number(item.id));
    const flowing = !!(slot && slot.rate > 0 && item.enabled !== false);
    const box = node('div', { className: 'traffic route-' + cfg.color + (flowing ? ' is-flowing' : '') });
    if (item.enabled === false) {
      box.appendChild(node('span', { className: 'traffic-rate is-idle', text: '—' }));
      return box;
    }
    box.appendChild(sparkline(slot ? slot.samples : [], { live: flowing }));
    box.appendChild(node('span', { className: 'traffic-rate mono' + (flowing ? '' : ' is-idle'), text: slot ? (flowing ? app.formatSpeed(slot.rate) : text(uncounted(cfg, item) ? 'patchbay.traffic.uncounted' : 'patchbay.traffic.idle')) : '—', attrs: { title: uncounted(cfg, item) ? text('patchbay.traffic.uncountedHint') : '' } }));
    return box;
  }

  function paintTraffic(cfg) {
    const body = app.$(cfg.state + 'Body');
    if (!body) return;
    const byID = new Map((app.state[cfg.state].data || []).map((item) => [Number(item.id), item]));
    body.querySelectorAll('tr[data-resource-id]').forEach((row) => {
      const item = byID.get(Number(row.dataset.resourceId));
      const cell = row.querySelector('.resource-traffic');
      if (!item || !cell) return;
      const next = trafficNode(cfg, item);
      app.patchChildren(cell, [next]);
      const route = row.querySelector('.resource-route .patch-route');
      if (route) route.classList.toggle('is-flowing', next.classList.contains('is-flowing'));
    });
  }

  // Every KPI is exactly two lines: a label line (with an optional inline detail) and a value.
  function kpiNode(label, value, extra) {
    const opts = extra || {};
    const head = node('div', { className: 'kpi-head', children: [node('span', { className: 'kpi-label', text: label })] });
    if (opts.detail) head.appendChild(node('span', { className: 'kpi-detail mono', text: opts.detail, attrs: { title: opts.detail } }));
    const box = node('div', { className: 'kpi' + (opts.className ? ' ' + opts.className : ''), children: [head, node('strong', { className: 'kpi-value', text: value })] });
    if (opts.chart) box.appendChild(opts.chart);
    return box;
  }

  const emptyHints = { rules: 'noRules', sites: 'noSites', ranges: 'noRanges', managedNetworks: 'noManagedNetworks', egressNATs: 'noEgressNATs', ipv6Assignments: 'noIPv6Assignments' };
  function unread(state) { return app.listUnread(app.$(emptyHints[state])); }

  function renderKPIs(cfg) {
    const rows = app.state[cfg.state].data || [];
    // No figure before the list was read: a zero would say the rules are gone.
    const figure = (value) => unread(cfg.state) ? '—' : value.toLocaleString();
    const count = (key) => rows.filter((item) => tone(item) === key).length;
    const live = count('live');
    const attention = count('attention');
    const paused = count('off');
    const items = [];
    if (cfg.stats) {
      const store = trafficFor(cfg);
      const none = store.ready && !(store.in + store.out > 0) && rows.some((item) => item.enabled !== false && uncounted(cfg, item));
      // "In" is what the clients of a forward send to it, and what the LAN sends out through an Egress NAT.
      const directions = cfg.state === 'egressNATs' ? 'patchbay.kpi.upDown' : 'patchbay.kpi.inOut';
      items.push(kpiNode(text('patchbay.kpi.throughput'), store.ready && !none ? app.formatSpeed(store.in + store.out) : '—', {
        detail: none ? text('patchbay.traffic.uncounted') : store.ready ? text(directions, { in: app.formatSpeed(store.in), out: app.formatSpeed(store.out) }) : '',
        className: 'kpi-hero route-' + cfg.color,
        chart: sparkline(store.total, { width: 160, height: 32, live: store.in + store.out > 0 })
      }));
    } else {
      items.push(kpiNode(text('patchbay.status.total'), figure(rows.length)));
    }
    items.push(kpiNode(text('patchbay.kpi.liveOf'), unread(cfg.state) ? '—' : figure(live) + ' / ' + figure(rows.length)));
    items.push(kpiNode(text('patchbay.kpi.attention'), figure(attention), { className: attention ? 'kpi-alert' : '' }));
    items.push(kpiNode(text('patchbay.kpi.paused'), figure(paused)));
    app.patchChildren(shell.kpis, items);
  }

  function configForTab(tab) { return configs.find((cfg) => cfg.tab === tab); }
  function pageTitle() {
    const cfg = configForTab(app.state.activeTab);
    if (cfg) return text(cfg.title);
    const button = document.getElementById('tab-' + app.state.activeTab + '-button');
    return button ? (button.dataset.pageTitle || button.textContent) : text('tab.rules');
  }
  function groupKey(tab) {
    if (['rules', 'sites', 'ranges'].includes(tab)) return 'patchbay.nav.entry';
    if (['managed-networks', 'egress-nats', 'ipv6-assignments', 'devices'].includes(tab)) return 'patchbay.nav.network';
    return ['diagnostics', 'settings'].includes(tab) ? 'patchbay.nav.runtime' : 'patchbay.nav.extensions';
  }

  function icon(path, size) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', size || '16');
    svg.setAttribute('height', size || '16');
    svg.setAttribute('aria-hidden', 'true');
    const line = document.createElementNS(svg.namespaceURI, 'path');
    Object.entries({ d: path, fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }).forEach(([key, value]) => line.setAttribute(key, value));
    svg.appendChild(line);
    return svg;
  }
  app.icon = icon;

  const ICON_EDIT = 'M4 20h4L19 9l-4-4L4 16v4Z M13.5 6.5l4 4';
  const ICON_REFRESH = 'M20 12a8 8 0 1 1-2.34-5.66 M20 4v4.5h-4.5';
  const ICON_LOCK = 'M7 11h10a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1Z M8.5 11V8a3.5 3.5 0 0 1 7 0v3 M12 14.5v2';

  function iconOnly(button, path, label) {
    button.replaceChildren(icon(path, '16'));
    button.setAttribute('aria-label', label);
    button.title = label;
    button.classList.add('icon-only');
  }

  function closeThemeMenu(restoreFocus) {
    if (!shell.themeMenu || shell.themeMenu.hidden) return;
    shell.themeMenu.hidden = true;
    shell.themeButton.setAttribute('aria-expanded', 'false');
    if (restoreFocus) shell.themeButton.focus();
  }

  function renderSettings() {
    if (!shell.themeButton) return;
    shell.themeButton.title = text('toolbar.theme') + ': ' + text('theme.' + app.state.theme);
    shell.themeButton.setAttribute('aria-label', shell.themeButton.title);
    shell.themeLabel.textContent = text('toolbar.theme');
    shell.themeMenu.setAttribute('aria-label', text('toolbar.theme'));
    shell.themeMenu.querySelectorAll('button').forEach((button) => {
      button.textContent = text('theme.' + button.dataset.theme);
      button.setAttribute('aria-checked', String(button.dataset.theme === app.state.theme));
    });
    shell.localeButton.textContent = app.state.locale === 'en-US' ? '中文' : 'EN';
    shell.localeButton.title = app.state.locale === 'en-US' ? '切换为简体中文' : 'Switch to English';
    shell.localeButton.setAttribute('aria-label', shell.localeButton.title);
    shell.readOnlyBadge.setAttribute('aria-label', text('readonly.badge'));
    shell.readOnlyBadge.title = text('readonly.title');
    renderReadOnly();
    if (app.el.refreshNowBtn) iconOnly(app.el.refreshNowBtn, ICON_REFRESH, text('common.refresh'));
  }

  function renderReadOnly() {
    if (shell.readOnlyBadge) shell.readOnlyBadge.hidden = app.state.readOnly !== true;
  }
  app.renderReadOnly = renderReadOnly;

  function buildSettings(actions) {
    actions.className = 'sidebar-settings';
    actions.querySelectorAll('.toolbar-field').forEach((label) => { label.hidden = true; });
    shell.themeLabel = node('span');
    // Light and dark: a circle with its left half filled.
    const themeIcon = icon('M12 3a9 9 0 1 1 0 18a9 9 0 1 1 0-18Z');
    const themeHalf = document.createElementNS(themeIcon.namespaceURI, 'path');
    themeHalf.setAttribute('d', 'M12 3a9 9 0 0 0 0 18Z');
    themeHalf.setAttribute('fill', 'currentColor');
    themeIcon.appendChild(themeHalf);
    shell.themeButton = node('button', { className: 'sidebar-tool', attrs: { type: 'button', id: 'themeMenuButton', 'aria-haspopup': 'menu', 'aria-controls': 'themeMenu', 'aria-expanded': 'false' }, children: [themeIcon, shell.themeLabel] });
    shell.themeMenu = node('div', { className: 'theme-menu', attrs: { id: 'themeMenu', role: 'menu', hidden: '' } });
    ['system', 'light', 'dark'].forEach((theme) => {
      const button = node('button', { attrs: { type: 'button', role: 'menuitemradio', tabindex: '-1' }, dataset: { theme } });
      button.addEventListener('click', () => { app.setTheme(theme); closeThemeMenu(true); });
      shell.themeMenu.appendChild(button);
    });
    const openThemeMenu = () => {
      shell.themeMenu.hidden = false;
      shell.themeButton.setAttribute('aria-expanded', 'true');
      shell.themeMenu.querySelector('[aria-checked="true"]').focus();
    };
    shell.themeButton.addEventListener('click', () => { if (shell.themeMenu.hidden) openThemeMenu(); else closeThemeMenu(true); });
    shell.themeButton.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); openThemeMenu(); }
    });
    shell.themeMenu.addEventListener('keydown', (event) => {
      const buttons = Array.from(shell.themeMenu.children);
      const index = buttons.indexOf(document.activeElement);
      if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
        event.preventDefault();
        const next = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 : (index + (event.key === 'ArrowDown' ? 1 : -1) + buttons.length) % buttons.length;
        buttons[next].focus();
      }
      if (event.key === 'Escape' || event.key === 'Tab') {
        event.preventDefault();
        event.stopPropagation();
        closeThemeMenu(true);
        if (event.key === 'Tab' && !event.shiftKey) shell.localeButton.focus();
      }
    });
    shell.localeButton = node('button', { className: 'sidebar-tool locale-tool', attrs: { type: 'button', id: 'localeToggle' } });
    shell.localeButton.addEventListener('click', () => { closeThemeMenu(false); app.setLocale(app.state.locale === 'en-US' ? 'zh-CN' : 'en-US'); });
    // Footer: theme and language on one row, then who is signed in with the
    // sign-out button beside the name.
    const logout = actions.querySelector('#logoutBtn');
    logout.className = 'sidebar-tool sidebar-logout';
    logout.addEventListener('click', () => closeThemeMenu(false));
    // Read-only mode: a lock at the end of the row, drawn like the tools
    // beside it; nothing otherwise.
    shell.readOnlyBadge = node('span', { className: 'sidebar-readonly', attrs: { id: 'readOnlyBadge', role: 'img', hidden: '' }, children: [icon(ICON_LOCK, '16')] });
    const tools = node('div', { className: 'sidebar-tools', children: [shell.themeButton, shell.localeButton, shell.readOnlyBadge] });
    const account = node('div', { className: 'sidebar-account', children: [actions.querySelector('#sessionIdentity'), logout] });
    actions.append(shell.themeMenu, tools, account);
    document.addEventListener('pointerdown', (event) => { if (!actions.contains(event.target)) closeThemeMenu(false); });
    document.addEventListener('focusin', (event) => { if (!actions.contains(event.target)) closeThemeMenu(false); });
    renderSettings();
  }

  function buildShell() {
    const root = app.el.appRoot;
    root.classList.add('patchbay');
    const oldHeader = root.querySelector('header');
    const tabs = root.querySelector('.tabs');
    const actions = oldHeader.querySelector('.header-actions');
    const brand = oldHeader.querySelector('.header-title');
    brand.className = 'sidebar-brand';
    brand.insertBefore(icon('M3 6h7l4 12h7 M19 18a2 2 0 1 0 4 0 2 2 0 1 0-4 0', '24'), brand.firstChild);
    brand.appendChild(app.$('masterVersion'));
    shell.host = node('div', { className: 'host-card', children: [
      node('strong', { className: 'mono', text: window.location.hostname || 'Veer', attrs: { id: 'hostName' } }),
      node('dl', { children: [
        node('dt', { text: text('patchbay.hostSystem'), dataset: { i18n: 'patchbay.hostSystem' } }), node('dd', { attrs: { id: 'hostPlatform' } }),
        node('dt', { text: text('patchbay.hostKernel'), dataset: { i18n: 'patchbay.hostKernel' } }), node('dd', { attrs: { id: 'hostKernel' } }),
        node('dt', { text: text('patchbay.hostUptime'), dataset: { i18n: 'patchbay.hostUptime' } }), node('dd', { attrs: { id: 'hostUptime' } })
      ] })
    ] });
    shell.sidebar = node('aside', { className: 'sidebar', attrs: { id: 'mainSidebar' }, children: [brand, shell.host] });
    const nav = node('nav', { attrs: { 'aria-label': text('patchbay.navigation') }, dataset: { i18nAriaLabel: 'patchbay.navigation' }, children: [tabs] });
    tabs.setAttribute('aria-orientation', 'vertical');
    shell.sidebar.appendChild(nav);
    buildSettings(actions);
    shell.sidebar.appendChild(actions);
    root.prepend(shell.sidebar);
    shell.main = node('main', { className: 'workspace', attrs: { id: 'mainContent' } });
    const mobile = node('button', { className: 'icon-button mobile-menu', text: '☰', attrs: { type: 'button', id: 'sidebarToggle', 'aria-controls': 'mainSidebar', 'aria-expanded': 'false', 'aria-label': text('patchbay.navigation') }, dataset: { i18nAriaLabel: 'patchbay.navigation' } });
    mobile.addEventListener('click', () => setSidebar(!sidebarOpen));
    shell.breadcrumb = node('div', { className: 'breadcrumb' });
    shell.commandButton = node('button', { className: 'command-trigger', attrs: { id: 'openCommandPalette', type: 'button' }, children: [node('span', { text: text('patchbay.search'), dataset: { i18n: 'patchbay.search' } }), node('kbd', { text: 'Ctrl K' })] });
    shell.commandButton.addEventListener('click', openCommand);
    app.el.refreshNowBtn.removeAttribute('data-i18n');
    app.el.refreshNowBtn.className = 'topbar-refresh';
    const sync = node('div', { className: 'topbar-sync', children: [app.el.lastSyncLabel, app.el.refreshNowBtn] });
    const topbar = node('div', { className: 'topbar', children: [mobile, shell.breadcrumb, node('div', { className: 'topbar-actions', children: [shell.commandButton, sync] })] });
    shell.main.appendChild(topbar);
    shell.content = node('div', { className: 'page-content' });
    shell.heading = node('div', { className: 'page-heading', children: [node('div', { children: [
      node('p', { className: 'page-eyebrow', attrs: { id: 'pageEyebrow' } }),
      node('h1', { attrs: { id: 'pageTitle' } }),
      node('p', { className: 'page-description', attrs: { id: 'pageDescription' } })
    ] })] });
    shell.create = node('button', { className: 'primary-button', attrs: { id: 'createResourceBtn', type: 'button' } });
    shell.create.addEventListener('click', () => startCreate(configForTab(app.state.activeTab)));
    // Page-level actions sit in the header; managed networks add their runtime tools beside "create".
    shell.networkTools = node('div', { className: 'page-heading-tools', children: ['managedNetworkRuntimeStatusBtn', 'repairManagedNetworkRuntimeBtn', 'reloadManagedNetworkRuntimeBtn'].map((id) => app.$(id)).filter(Boolean) });
    // The devices page's cleanup (docs/DEVICES.md 9.5) likewise.
    shell.deviceTools = app.$('devicesTools') || node('div');
    // One action each: the plugin manager, and the counts Diagnostics reads only on request.
    shell.pluginTools = app.$('pluginsTools') || node('div');
    shell.diagnosticsTools = app.$('diagnosticsTools') || node('div');
    [shell.deviceTools, shell.pluginTools, shell.diagnosticsTools].forEach((tools) => tools.classList.add('page-heading-tools'));
    shell.heading.appendChild(node('div', { className: 'page-heading-actions', children: [shell.networkTools, shell.deviceTools, shell.pluginTools, shell.diagnosticsTools, shell.create] }));
    shell.content.appendChild(shell.heading);
    Array.from(root.children).forEach((child) => {
      if (child === shell.sidebar || child === oldHeader) return;
      shell.content.appendChild(child);
    });
    oldHeader.remove();
    shell.main.appendChild(shell.content);
    root.appendChild(shell.main);
    shell.navBackdrop = node('button', { className: 'sidebar-backdrop', attrs: { type: 'button', hidden: '', 'aria-label': text('common.close') }, dataset: { i18nAriaLabel: 'common.close' } });
    shell.navBackdrop.addEventListener('click', () => setSidebar(false));
    root.appendChild(shell.navBackdrop);
    const overview = app.el.overviewPanel;
    Array.from(overview.children).forEach((child) => { child.hidden = true; });
    shell.kpis = node('div', { className: 'kpi-strip' });
    overview.appendChild(shell.kpis);
    [['rules', 'entry'], ['managed-networks', 'network'], ['plugins', 'extensions'], ['diagnostics', 'runtime']].forEach(([tab, group]) => {
      const label = node('p', { className: 'nav-group nav-group-' + group, text: text('patchbay.nav.' + group), dataset: { i18n: 'patchbay.nav.' + group } });
      tabs.insertBefore(label, app.$('tab-' + tab + '-button'));
    });
  }

  // Closing the phone sidebar closes the theme menu in it. A call that finds
  // the sidebar closed (every tab change does it) leaves the menu and focus
  // alone: on a wide screen the menu stays open until a click or focus
  // elsewhere.
  function setSidebar(open) {
    const wasOpen = sidebarOpen;
    if (!open && wasOpen) closeThemeMenu(false);
    sidebarOpen = !!open;
    shell.sidebar.classList.toggle('is-open', sidebarOpen);
    shell.navBackdrop.hidden = !sidebarOpen;
    app.$('sidebarToggle').setAttribute('aria-expanded', String(sidebarOpen));
    syncInert();
    if (sidebarOpen) (shell.sidebar.querySelector('.tab.active') || shell.sidebar.querySelector('button')).focus();
    else if (wasOpen && document.activeElement && shell.sidebar.contains(document.activeElement) && window.innerWidth < 860) app.$('sidebarToggle').focus();
  }

  function syncInert() {
    const modal = !!activeDrawer || !!(shell.command && !shell.command.hidden);
    shell.main.inert = modal || sidebarOpen;
    shell.sidebar.inert = modal || (window.innerWidth < 860 && !sidebarOpen);
    document.body.classList.toggle('overlay-open', modal || sidebarOpen);
  }

  // The sidebar badge: a resource's rows, the plugins, and the devices the
  // router knows (devices.js keeps their count).
  function navCount(id, resource) {
    if (resource) return unread(resource.state) ? null : (app.state[resource.state].data || []).length;
    if (id === 'plugins') return app.listUnread(app.el.noPlugins) ? null : (app.state.plugins.data || []).length;
    if (id === 'devices') {
      const devices = app.state.devices;
      return devices && Number.isFinite(devices.count) ? devices.count : null;
    }
    return null;
  }

  // Every refresh comes through here, also between the press and the release
  // of a click: the browser drops a click whose element was moved or rebuilt
  // in between, so only what differs is written.
  function setNavContent(button, title, count, failed) {
    app.patchChildren(button, [
      node('span', { className: 'nav-label', text: title }),
      // A plugin that failed has no page, so this is all the sidebar shows of it.
      failed.length ? node('span', { className: 'nav-alert', text: text('patchbay.nav.failed', { count: failed.length }), title: failed.map((plugin) => plugin.name || plugin.id).join(', ') }) : null,
      count === null ? null : node('span', { className: 'nav-count', text: Number(count).toLocaleString() })
    ]);
  }

  // A sidebar taller than its window shows the entry of the current page when
  // a page opens, and when the plugins' pages come in above it; `place` counts
  // the entries down to it. Any other refresh leaves the sidebar where it is.
  function showCurrentEntry(tab, place) {
    const opened = shell.navTab !== tab, pushed = place > shell.navPlace;
    if (!opened) shell.navPlace = place;
    if (!opened && !pushed) return;
    const nav = shell.sidebar.querySelector('nav'), button = app.$('tab-' + tab + '-button');
    const view = nav.getBoundingClientRect(), box = button && button.getBoundingClientRect();
    // Behind the sign-in form nothing has a size yet.
    if (!view.height || !box) return;
    shell.navTab = tab;
    shell.navPlace = place;
    // Nothing moves away under the pointer: a second click would open the next page.
    if ((box.top >= view.top && box.bottom <= view.bottom) || (opened ? button : nav).matches(':hover')) return;
    // With the entry next to it, so that the list is seen to go on.
    nav.scrollTop += box.top < view.top ? box.top - view.top - box.height : box.bottom - view.bottom + box.height;
  }

  function renderNav() {
    const tab = app.state.activeTab || 'rules';
    const buttons = document.querySelectorAll('.tabs .tab');
    const failed = (app.state.plugins.data || []).filter((plugin) => plugin.status === 'error');
    buttons.forEach((button) => {
      const id = button.dataset.tab;
      const resource = configForTab(id);
      button.setAttribute('aria-current', id === tab ? 'page' : 'false');
      // A plugin page's tab has its title from plugins.js.
      if (!id.startsWith('plugin-')) button.dataset.pageTitle = text(resource ? resource.title : 'tab.' + id);
      if (resource) button.dataset.resourceColor = resource.color;
      if (id.startsWith('plugin-')) {
        const plugin = (app.state.plugins.data || []).find((item) => item.id === button.title);
        button.dataset.pluginStatus = plugin ? plugin.status : '';
      }
      setNavContent(button, button.dataset.pageTitle, navCount(id, resource), id === 'plugins' ? failed : []);
    });
    showCurrentEntry(tab, Array.from(buttons).filter((button) => !button.hidden).findIndex((button) => button.dataset.tab === tab));
  }
  app.renderNavCounts = function renderNavCounts() { if (shell.heading) renderNav(); };

  function renderShell() {
    if (!shell.heading) return;
    const tab = app.state.activeTab || 'rules';
    const cfg = configForTab(tab);
    const title = pageTitle();
    // A managed network's detail view is its own page: its name is the title and the list KPIs step aside.
    const network = tab === 'managed-networks' && selectedNetworkID ? (app.state.managedNetworks.data || []).find((entry) => Number(entry.id) === selectedNetworkID) : null;
    const crumbs = [node('span', { text: text(groupKey(tab)) }), node('span', { className: 'breadcrumb-separator', text: '/' })];
    if (network) crumbs.push(node('span', { text: title }), node('span', { className: 'breadcrumb-separator', text: '/' }));
    crumbs.push(node('strong', { text: network ? network.name || network.bridge || '#' + network.id : title }));
    app.patchChildren(shell.breadcrumb, crumbs);
    app.setText(app.$('pageTitle'), network ? network.name || network.bridge || '#' + network.id : title);
    app.documentTitlePage = app.$('pageTitle').textContent;
    if (typeof app.updateDocumentTitle === 'function') app.updateDocumentTitle();
    app.setText(app.$('pageEyebrow'), network ? title : text(groupKey(tab)));
    app.setText(app.$('pageDescription'), network ? [network.bridge, network.ipv4_cidr, network.ipv6_parent_prefix].filter(Boolean).join(' · ') : text('patchbay.desc.' + (cfg ? cfg.state : ['diagnostics', 'devices', 'settings'].includes(tab) ? tab : 'plugins')));
    app.$('pageDescription').classList.toggle('mono', !!network);
    shell.kpis.hidden = !!network;
    shell.heading.className = 'page-heading' + (cfg ? ' resource-' + cfg.color : '');
    shell.heading.hidden = tab.startsWith('plugin-');
    shell.create.hidden = !cfg || (tab === 'managed-networks' && selectedNetworkID > 0);
    shell.networkTools.hidden = tab !== 'managed-networks' || selectedNetworkID > 0;
    shell.deviceTools.hidden = tab !== 'devices';
    shell.pluginTools.hidden = tab !== 'plugins';
    shell.diagnosticsTools.hidden = tab !== 'diagnostics';
    if (cfg) app.setText(shell.create, text('patchbay.create.' + cfg.state));
    renderNav();
    if (cfg) {
      renderKPIs(cfg);
      sampleTraffic(cfg);
    }
    const caps = app.state.kernelRuntime && app.state.kernelRuntime.data && app.state.kernelRuntime.data.kernel_capabilities;
    const host = app.hostSummary || caps || {};
    const platform = [host.os, host.arch].filter(Boolean).join(' / ');
    shell.host.classList.toggle('is-unread', !app.hostAnswered || app.hostReached === false);
    app.setText(app.$('hostName'), host.name || window.location.hostname || 'Veer');
    app.$('hostName').title = app.$('hostName').textContent;
    app.setText(app.$('hostPlatform'), platform || '—');
    app.setText(app.$('hostKernel'), host.kernel_release || '—');
    app.$('hostKernel').title = host.kernel_release || '';
    app.setText(app.$('hostUptime'), Number.isFinite(host.uptime_seconds) ? text('patchbay.uptimeValue', { days: Math.floor(host.uptime_seconds / 86400), hours: Math.floor(host.uptime_seconds % 86400 / 3600) }) : '—');
    if (activeDrawer) updatePreview(activeDrawer);
  }

  function serializeForm(cfg) {
    return JSON.stringify(Array.from(cfg.element.elements).filter((el) => el.id && !/^(submit|button)$/.test(el.type)).map((el) => [el.id, el.type === 'checkbox' ? el.checked : el.value]));
  }

  function buildDrawers() {
    shell.drawerTitle = node('h2', { attrs: { id: 'resourceDrawerTitle' } });
    const close = node('button', { className: 'icon-button', text: '×', attrs: { type: 'button', 'aria-label': text('common.close'), id: 'closeResourceDrawer' }, dataset: { i18nAriaLabel: 'common.close' } });
    close.addEventListener('click', requestCloseDrawer);
    shell.drawerPanel = node('div', { className: 'resource-drawer-panel', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'resourceDrawerTitle', tabindex: '-1' }, children: [node('div', { className: 'drawer-heading', children: [shell.drawerTitle, close] })] });
    shell.drawerBody = node('div', { className: 'drawer-body' });
    shell.drawerPanel.appendChild(shell.drawerBody);
    shell.drawer = node('div', { className: 'resource-drawer', attrs: { id: 'resourceDrawer', hidden: '' }, children: [shell.drawerPanel] });
    document.body.appendChild(shell.drawer);
    shell.drawer.addEventListener('click', (event) => { if (event.target === shell.drawer) requestCloseDrawer(); });
    allForms.forEach((cfg) => {
      cfg.element = app.$(cfg.form + 'Form');
      if (!cfg.element) return;
      cfg.section = cfg.element.closest('section');
      cfg.section.hidden = true;
      cfg.section.classList.add('drawer-form');
      cfg.preview = node('div', { className: 'drawer-preview', attrs: { 'aria-label': text('patchbay.preview') }, dataset: { i18nAriaLabel: 'patchbay.preview' } });
      cfg.section.insertBefore(cfg.preview, cfg.element);
      shell.drawerBody.appendChild(cfg.section);
      cfg.footer = node('div', { className: 'drawer-footer', attrs: { hidden: '' } });
      const submit = app.$(cfg.form + 'SubmitBtn');
      const cancel = app.$(cfg.form + 'CancelBtn');
      submit.classList.add('primary-button');
      submit.setAttribute('form', cfg.element.id);
      cancel.classList.add('drawer-cancel');
      cancel.addEventListener('click', (event) => { event.preventDefault(); event.stopImmediatePropagation(); requestCloseDrawer(); }, true);
      cfg.footer.append(cancel, submit);
      // The footer lives at the end of the scrolling body and sticks to the bottom, so a short form keeps its buttons close.
      shell.drawerBody.appendChild(cfg.footer);
      cfg.element.querySelectorAll('.form-actions').forEach((el) => el.closest('.form-row').remove());
      organizeEditor(cfg);
      cfg.element.querySelectorAll('.form-group').forEach((group) => {
        const label = group.querySelector('label');
        const field = group.querySelector('input:not([type="hidden"]),select,textarea');
        if (label && field && field.id && !label.contains(field)) label.htmlFor = field.id;
        if (field && /(?:IP|Port|Interface|Prefix|Address|Picker|MAC)/i.test(field.id)) field.classList.add('mono');
      });
      cfg.element.addEventListener('input', () => updatePreview(cfg));
      cfg.element.addEventListener('change', () => updatePreview(cfg));
      cfg.element.addEventListener('toggle', () => balanceEditorRows(cfg), true);
      cfg.element.addEventListener('invalid', (event) => {
        const details = event.target.closest('details');
        if (details) details.open = true;
      }, true);
      cfg.element.addEventListener('focusout', (event) => {
        const field = event.target;
        if (field.validity && !field.validity.valid && field.value) app.setFieldError(field, field.validationMessage);
      });
      ['Edit', 'Clone'].forEach((mode) => wrap('enter' + cfg.stem + mode + 'Mode', () => openDrawer(cfg)));
      wrap('exit' + cfg.stem + 'EditMode', () => { if (activeDrawer === cfg) closeDrawer(); });
      wrap('sync' + cfg.stem + 'FormState', () => {
        if (activeDrawer === cfg) shell.drawerTitle.textContent = app.$(cfg.form + 'FormTitle').textContent;
      });
    });
  }

  function organizeEditor(cfg) {
    const fields = {
      rule: [['inInterfacePicker', 'inIP', 'inPort'], ['outInterfacePicker', 'outIP', 'outPort'], ['ruleOutSourceIP', 'ruleTransparent']],
      site: [['siteListenIfacePicker', 'siteListenIP', 'siteQUIC'], ['siteBackendIP', 'siteBackendHTTP', 'siteBackendHTTPS'], ['siteBackendSourceIP', 'siteTransparent']],
      range: [['rangeInInterfacePicker', 'rangeInIP', 'rangeStartPort', 'rangeEndPort'], ['rangeOutInterfacePicker', 'rangeOutIP', 'rangeOutStartPort'], ['rangeOutSourceIP', 'rangeTransparent']]
    }[cfg.form];
    if (fields) fields.forEach((ids, index) => {
      const container = node(index === 2 ? 'details' : 'fieldset', { className: index === 2 ? 'advanced-options editor-group' : 'editor-group' });
      container.appendChild(node(index === 2 ? 'summary' : 'legend', { text: text('patchbay.editor.' + ['entry', 'target', 'advanced'][index]), dataset: { i18n: 'patchbay.editor.' + ['entry', 'target', 'advanced'][index] } }));
      const grid = node('div', { className: 'form-row' });
      ids.forEach((id) => { const input = app.$(id); const group = input && input.closest('.form-group'); if (group && cfg.element.contains(group)) grid.appendChild(group); });
      container.appendChild(grid);
      if (grid.children.length) cfg.element.appendChild(container);
      if (index === 2) {
        const warning = app.$(cfg.form + 'TransparentWarning');
        if (warning) container.appendChild(warning);
      }
    });
    cfg.element.querySelectorAll('.form-row').forEach((row) => { if (!row.children.length) row.remove(); });
    const select = app.$(cfg.form === 'rule' ? 'protocol' : cfg.form === 'range' ? 'rangeProtocol' : '');
    if (select) {
      select.hidden = true;
      const segmented = node('div', { className: 'segmented-control', attrs: { role: 'group', 'aria-label': text('form.protocol') }, dataset: { i18nAriaLabel: 'form.protocol' } });
      Array.from(select.options).forEach((option) => {
        const button = node('button', { text: option.textContent, attrs: { type: 'button', 'aria-pressed': String(select.value === option.value) }, dataset: { value: option.value } });
        button.addEventListener('click', () => { select.value = option.value; select.dispatchEvent(new Event('change', { bubbles: true })); updatePreview(cfg); });
        segmented.appendChild(button);
      });
      select.after(segmented);
      cfg.protocolControl = { select, segmented };
    }
  }

  function openDrawer(cfg, field) {
    if (!cfg || !cfg.element) return;
    if (activeDrawer && activeDrawer !== cfg) return;
    if (!activeDrawer) drawerReturn = document.activeElement;
    activeDrawer = cfg;
    setSidebar(false);
    cfg.section.hidden = false;
    cfg.footer.hidden = false;
    shell.drawer.hidden = false;
    shell.drawerTitle.textContent = app.$(cfg.form + 'FormTitle').textContent;
    shell.drawerPanel.dataset.color = cfg.color;
    updatePreview(cfg);
    drawerSnapshot = serializeForm(cfg);
    shell.drawerBody.scrollTop = 0;
    syncInert();
    requestAnimationFrame(() => {
      if (activeDrawer !== cfg) return;
      const target = field || cfg.element.querySelector('input:not([type="hidden"]):not(:disabled),select:not(:disabled),textarea:not(:disabled)');
      (target || shell.drawerPanel).focus();
    });
  }

  function closeDrawer() {
    if (!activeDrawer) return;
    activeDrawer.section.hidden = true;
    activeDrawer.footer.hidden = true;
    activeDrawer = null;
    shell.drawer.hidden = true;
    app.closeDropdowns();
    syncInert();
    const target = drawerReturn && drawerReturn.isConnected && !drawerReturn.closest('[hidden]') ? drawerReturn : shell.create;
    if (target && !target.hidden) target.focus();
    drawerReturn = null;
  }

  async function requestCloseDrawer() {
    if (!activeDrawer) return true;
    if (closingDrawer || app.state.pendingForms[activeDrawer.form]) return false;
    closingDrawer = true;
    const cfg = activeDrawer;
    try {
      if (serializeForm(cfg) !== drawerSnapshot && !await app.confirmAction({ title: text('patchbay.discard.title'), message: text('patchbay.discard.message'), confirmText: text('patchbay.discard.action'), cancelText: text('patchbay.keepEditing') })) return false;
      app['exit' + cfg.stem + 'EditMode']();
      return true;
    } finally { closingDrawer = false; }
  }

  function startCreate(cfg) {
    if (!cfg || activeDrawer) return;
    app['exit' + cfg.stem + 'EditMode']();
    if (cfg === reservation && selectedNetworkID) app.el.managedNetworkReservationManagedNetworkId.value = String(selectedNetworkID);
    openDrawer(cfg);
  }

  // In two-column editor rows, an odd last visible field takes the full row instead of sitting alone at half width.
  function balanceEditorRows(cfg) {
    if (!cfg.element) return;
    cfg.element.querySelectorAll('.form-row').forEach((row) => {
      const visible = Array.from(row.children).filter((child) => { child.classList.remove('is-full-row'); return child.getClientRects().length > 0; });
      if (getComputedStyle(row).gridTemplateColumns.split(' ').length !== 2) return;
      const spanning = visible.filter((child) => getComputedStyle(child).gridColumnStart === '1' && getComputedStyle(child).gridColumnEnd === '-1').length;
      if ((visible.length - spanning) % 2 === 1) visible.filter((child) => getComputedStyle(child).gridColumnEnd !== '-1').pop().classList.add('is-full-row');
    });
  }

  function updatePreview(cfg) {
    if (!cfg.preview) return;
    balanceEditorRows(cfg);
    if (cfg.protocolControl) cfg.protocolControl.segmented.querySelectorAll('button').forEach((button) => button.setAttribute('aria-pressed', String(button.dataset.value === cfg.protocolControl.select.value)));
    const build = app['build' + cfg.stem + 'FromForm'];
    let draft = {};
    if (typeof build === 'function') {
      try { draft = build(); } catch (_) { /* An incomplete draft has no endpoint yet. */ }
    }
    if (cfg.state === 'managedNetworkReservations') {
      cfg.preview.replaceChildren(node('p', { className: 'mono', text: [draft.mac_address || '—', '→', draft.ipv4_address || '—'].join(' ') }));
      return;
    }
    cfg.preview.replaceChildren(routeNode(cfg, draft), node('p', { className: 'field-hint', text: text('patchbay.previewHint') }));
  }

  // The header of a resource table is built once; each drawing then writes
  // its texts and the sort order.
  const tableHeaders = {};
  function buildTableHeader(cfg, table) {
    const select = cfg.state === 'rules' ? app.$('rulesSelectAll') : null;
    const cells = [];
    if (select) cells.push(node('th', { className: 'cell-select', children: [select] }));
    const sortKeys = { status: 'status', name: cfg.state === 'sites' ? 'domain' : cfg.state === 'managedNetworks' ? 'name' : cfg.state === 'egressNATs' ? 'parent_interface' : 'remark', route: cfg.state === 'sites' ? 'listen_ip' : ['managedNetworks', 'egressNATs', 'ipv6Assignments'].includes(cfg.state) ? 'id' : 'in_ip', protocol: 'protocol' };
    const columns = ['status', 'name', 'route'].concat(cfg.stats ? ['traffic'] : [], ['protocol', 'actions']).map((key) => {
      const th = node('th', { className: 'resource-' + key, attrs: { scope: 'col' } });
      const sort = sortKeys[key];
      let button = null;
      if (sort) {
        button = node('button', { className: 'column-sort', attrs: { type: 'button' }, dataset: { column: key } });
        button.addEventListener('click', () => { app.toggleSort(app.state[cfg.state], sort); app[cfg.render](); button.focus(); });
        th.appendChild(button);
      }
      cells.push(th);
      return { key, sort, th, button };
    });
    table.classList.add('resource-table');
    table.dataset.resource = cfg.state;
    table.querySelector('thead tr').replaceChildren(...cells);
    return columns;
  }

  function renderTableHeader(cfg, table) {
    const state = app.state[cfg.state];
    tableHeaders[cfg.state] = tableHeaders[cfg.state] || buildTableHeader(cfg, table);
    tableHeaders[cfg.state].forEach(({ key, sort, th, button }) => {
      const order = sort && state.sortKey === sort ? (state.sortAsc ? 'ascending' : 'descending') : 'none';
      app.setText(button || th, text('patchbay.column.' + key) + (order === 'none' ? '' : order === 'ascending' ? ' ↑' : ' ↓'));
      if (sort) th.setAttribute('aria-sort', order);
    });
  }

  // Lays out the rows a table was given, before they go into the page.
  function decorateRows(cfg, rows) {
    const byID = new Map((app.state[cfg.state].data || []).map((item) => [Number(item.id), item]));
    rows.forEach((row) => {
      const cells = Array.from(row.children);
      const item = byID.get(Number(cells[cfg.idColumn] && cells[cfg.idColumn].textContent));
      if (!item) return;
      const state = tone(item);
      row.classList.add('resource-row');
      row.classList.toggle('is-paused', item.enabled === false);
      row.dataset.tone = state;
      row.dataset.resourceId = String(item.id);
      const status = cells[cells.length - 2];
      status.className = 'resource-status';
      status.dataset.label = text('patchbay.column.status');
      // A network says what the figures above count it as, not only that it is switched on.
      const networkStatus = { live: ['badge-running', 'status.running'], attention: ['badge-error', 'status.error'] }[state];
      if (cfg.state === 'managedNetworks' && networkStatus) status.replaceChildren(app.createBadgeNode(networkStatus[0], text(networkStatus[1])));
      // Name cell: a fixed first line (name, id, tag) and at most one second line, the runtime
      // reason when there is one, otherwise a single line of detail tags. Rows never exceed two lines.
      const label = item.remark || item.name || item.domain || '';
      const title = cfg.state === 'managedNetworks'
        ? node('button', { className: 'network-detail-link mono', text: item.name || item.bridge || '#' + item.id, attrs: { type: 'button', title: item.name || item.bridge || '#' + item.id }, on: { click: () => openNetworkDetail(item.id) } })
        : node('strong', { className: 'mono', text: label || '#' + item.id, attrs: { title: label || '#' + item.id } });
      const firstLine = node('div', { className: 'resource-name-line', children: [title] });
      if (label) firstLine.appendChild(node('span', { className: 'resource-id mono', text: '#' + item.id }));
      if (item.tag && typeof app.createTagBadgeNode === 'function') firstLine.appendChild(app.createTagBadgeNode(cfg.state, item.tag, app.state[cfg.state].filterTag === item.tag));
      const name = node('div', { className: 'resource-name-content', children: [firstLine] });
      const reason = app.translateRuntimeReason(item.runtime_error) || item.runtime_detail || item.ipv4_runtime_detail || item.ipv6_runtime_detail || item.fallback_reason || item.kernel_reason;
      const meta = [item.domain && item.remark ? item.domain : '', cfg.state !== 'egressNATs' && (item.out_source_ip || item.backend_source_ip) ? text('form.outSourceIP') + ' ' + (item.out_source_ip || item.backend_source_ip) : '', item.transparent ? text('form.transparent') : '', item.nat_type ? app.formatEgressNATNatType(item.nat_type) : '', item.quic ? 'HTTP/3' : ''];
      if (cfg.state === 'managedNetworks') {
        // Tags come from the network itself; the CIDR is already in the route, so it is not repeated.
        const children = Array.isArray(item.child_interfaces) ? item.child_interfaces.length : Number(item.child_interface_count) || 0;
        meta.push(text('managedNetwork.list.targets') + ' ' + children);
        if (item.ipv4_enabled !== false && item.ipv4_cidr) meta.push('DHCPv4');
        if (item.ipv6_enabled !== false) meta.push('IPv6 ' + (item.ipv6_assignment_mode === 'prefix_64' ? '/64' : '/128'));
        if (item.auto_egress_nat !== false && item.generated_egress_nat) meta.push(text('managedNetwork.form.autoEgressNAT'));
        if (item.remark) meta.push(item.remark);
      }
      const tags = meta.filter((value) => value && value !== '-' && value !== '—');
      if (reason) {
        name.appendChild(node('span', { className: 'resource-reason' + (item.runtime_error ? ' is-error' : state === 'attention' ? ' is-warning' : ''), text: reason, attrs: { title: [reason].concat(tags).join('\n') } }));
      } else if (tags.length) {
        name.appendChild(node('div', { className: 'resource-meta', attrs: { title: tags.join('\n') }, children: tags.map((value) => node('span', { className: 'resource-meta-tag', text: value })) }));
      }
      const actions = cells[cells.length - 1];
      actions.classList.add('resource-actions');
      actions.dataset.label = text('common.actions');
      const edit = actions.querySelector('button[class*="btn-edit"]');
      if (edit) {
        edit.classList.add('mini-btn', 'quick-edit');
        iconOnly(edit, ICON_EDIT, text('common.edit'));
        actions.prepend(edit);
      }
      actions.replaceChildren(node('div', { className: 'row-actions', children: Array.from(actions.childNodes) }));
      const output = [];
      if (cfg.state === 'rules') output.push(cells[0]);
      const route = routeNode(cfg, item);
      output.push(status, app.createCell(name, 'resource-name'), app.createCell(route, 'resource-route'));
      if (cfg.stats) {
        const flow = trafficNode(cfg, item);
        route.classList.toggle('is-flowing', flow.classList.contains('is-flowing'));
        output.push(app.createCell(flow, 'resource-traffic'));
      }
      const protocol = item.protocol ? String(item.protocol).toUpperCase()
        : cfg.state === 'sites' ? (item.quic ? 'HTTP · H3' : 'HTTP · TLS')
          : cfg.state === 'ipv6Assignments' ? 'IPv6'
            : [item.ipv4_enabled !== false && 'IPv4', item.ipv6_enabled !== false && 'IPv6'].filter(Boolean).join(' / ');
      output.push(app.createCell(protocol, 'resource-protocol'), actions);
      row.replaceChildren(...output);
    });
  }

  // On a phone a row is a card without the table's header: each cell brings its column's name.
  function labelCells(body, rows) {
    const table = body && body.closest('table');
    const heads = table && table.tHead ? Array.from(table.tHead.rows[0].cells) : [];
    rows.forEach((row) => Array.from(row.children).forEach((cell, index) => {
      const label = heads[index] ? heads[index].textContent.trim() : '';
      if (label) cell.dataset.label = label;
    }));
  }

  function decorateTable(cfg) {
    const table = app.$(cfg.state + 'Table');
    if (!table) return;
    renderTableHeader(cfg, table);
    renderChips(cfg);
    if (cfg.state === 'managedNetworks' && selectedNetworkID) renderNetworkDetail();
    renderShell();
  }

  function buildNetworkDetail() {
    const panel = app.$('tab-managed-networks');
    shell.networkList = app.$('managedNetworksTable').closest('section');
    shell.leaseList = app.$('managedNetworkReservationsTable').closest('section');
    shell.deviceList = app.$('managedNetworkReservationCandidatesTable').closest('section');
    const back = node('button', { className: 'mini-btn', text: text('patchbay.network.back'), dataset: { i18n: 'patchbay.network.back' }, attrs: { type: 'button' } });
    back.addEventListener('click', () => { selectedNetworkID = 0; shell.networkDetail.hidden = true; shell.networkList.hidden = false; shell.create.hidden = false; shell.networkTools.hidden = false; renderShell(); shell.networkList.querySelector('.network-detail-link')?.focus(); });
    shell.networkTitle = node('h2', { className: 'mono' });
    shell.networkTabs = node('div', { className: 'network-subtabs', attrs: { role: 'tablist', 'aria-label': text('patchbay.networkDetails') }, dataset: { i18nAriaLabel: 'patchbay.networkDetails' } });
    shell.networkOverview = node('div', { className: 'network-overview', attrs: { role: 'tabpanel', id: 'networkDetail-overview' } });
    shell.leaseList.id = 'networkDetail-leases';
    shell.deviceList.id = 'networkDetail-devices';
    shell.leaseList.setAttribute('role', 'tabpanel');
    shell.deviceList.setAttribute('role', 'tabpanel');
    const add = node('button', { className: 'mini-btn', text: text('managedNetworkReservation.form.title.add'), dataset: { i18n: 'managedNetworkReservation.form.title.add' }, attrs: { type: 'button', id: 'addNetworkReservationBtn' } });
    add.addEventListener('click', () => startCreate(reservation));
    shell.leaseList.querySelector('.table-toolbar').appendChild(add);
    shell.networkDetail = node('div', { className: 'network-detail', attrs: { hidden: '' }, children: [back, shell.networkTitle, shell.networkTabs, shell.networkOverview, shell.leaseList, shell.deviceList] });
    panel.appendChild(shell.networkDetail);
  }
  function openNetworkDetail(id) {
    selectedNetworkID = Number(id);
    networkSubview = 'overview';
    app.state.managedNetworkReservations.page = 1;
    app.state.managedNetworkReservationCandidates.page = 1;
    shell.networkList.hidden = true;
    shell.networkDetail.hidden = false;
    shell.create.hidden = true;
    shell.networkTools.hidden = true;
    renderNetworkDetail();
    app.renderManagedNetworkReservationsTable();
    app.renderManagedNetworkReservationCandidatesTable();
    renderShell();
    shell.networkTabs.querySelector('button').focus();
  }
  function renderNetworkDetail() {
    const item = (app.state.managedNetworks.data || []).find((entry) => Number(entry.id) === selectedNetworkID);
    if (!item) { selectedNetworkID = 0; shell.networkDetail.hidden = true; shell.networkList.hidden = false; renderShell(); return; }
    app.setText(shell.networkTitle, item.name || item.bridge || '#' + item.id);
    const show = (key) => { networkSubview = key; renderNetworkDetail(); app.$('networkDetail-tab-' + key).focus(); };
    app.patchChildren(shell.networkTabs, ['overview', 'leases', 'devices'].map((key, index, keys) => node('button', {
      text: text('patchbay.network.' + key),
      attrs: { type: 'button', role: 'tab', id: 'networkDetail-tab-' + key, 'aria-controls': 'networkDetail-' + key, 'aria-selected': String(networkSubview === key), tabindex: networkSubview === key ? '0' : '-1' },
      on: {
        click: () => show(key),
        keydown: (event) => {
          if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
          event.preventDefault();
          show(keys[(index + (event.key === 'ArrowRight' ? 1 : 2)) % 3]);
        }
      }
    })));
    [shell.networkOverview, shell.leaseList, shell.deviceList].forEach((panel, index) => { const key = ['overview', 'leases', 'devices'][index]; panel.hidden = networkSubview !== key; panel.setAttribute('aria-labelledby', 'networkDetail-tab-' + key); });
    const fields = [['form.remark', item.remark], ['managedNetwork.form.bridge', item.bridge], ['patchbay.network.ipv4', item.ipv4_cidr], ['patchbay.network.ipv6', item.ipv6_parent_prefix], ['patchbay.network.devices', (item.child_interfaces || []).join(', ')]];
    const list = node('dl', { className: 'network-facts' });
    fields.forEach(([key, value]) => { if (value) list.append(node('dt', { text: text(key) }), node('dd', { className: 'mono', text: value })); });
    app.patchChildren(shell.networkOverview, [routeNode(configs[3], item), list]);
  }

  function renderChips(cfg) {
    const panel = app.$('tab-' + cfg.tab);
    const toolbar = panel && panel.querySelector('.table-toolbar');
    if (!toolbar) return;
    let chips = toolbar.querySelector('.status-chips');
    if (!chips) { chips = node('div', { className: 'status-chips', attrs: { 'aria-label': text('patchbay.filterStatus') }, dataset: { i18nAriaLabel: 'patchbay.filterStatus' } }); toolbar.appendChild(chips); }
    const state = app.state[cfg.state];
    const rows = state.data || [];
    app.patchChildren(chips, ['all', 'live', 'attention', 'off'].map((key) => {
      const count = key === 'all' ? rows.length : rows.filter((item) => tone(item) === key).length;
      return node('button', {
        className: 'status-chip',
        attrs: { type: 'button', 'aria-pressed': String((state.statusFilter || 'all') === key) },
        children: [node('span', { text: text('patchbay.status.' + key) }), node('span', { className: 'mono', text: unread(cfg.state) ? '—' : String(count) })],
        on: { click: () => { state.statusFilter = key; state.page = 1; app[cfg.render](); } }
      });
    }));
  }

  function tabFromHash() {
    const value = window.location.hash.slice(1);
    if (!/^[a-z0-9_-]*$/.test(value)) return '';
    return value === 'diag' ? 'diagnostics' : value;
  }
  function writeHash(tab, replace) {
    const hash = '#' + (tab === 'diagnostics' ? 'diag' : tab);
    if (window.location.hash !== hash) window.history[replace ? 'replaceState' : 'pushState'](null, '', hash);
  }

  function buildCommands() {
    shell.commandInput = node('input', { attrs: { type: 'search', id: 'commandSearch', autocomplete: 'off', role: 'combobox', 'aria-controls': 'commandResults', 'aria-expanded': 'true', 'aria-autocomplete': 'list', placeholder: text('patchbay.commandPlaceholder'), 'aria-label': text('patchbay.search') }, dataset: { i18nPlaceholder: 'patchbay.commandPlaceholder', i18nAriaLabel: 'patchbay.search' } });
    shell.commandList = node('div', { className: 'command-results', attrs: { id: 'commandResults', role: 'listbox' } });
    const panel = node('div', { className: 'command-panel', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-label': text('patchbay.search') }, dataset: { i18nAriaLabel: 'patchbay.search' }, children: [shell.commandInput, shell.commandList, node('p', { className: 'command-help', text: text('patchbay.commandHelp'), dataset: { i18n: 'patchbay.commandHelp' } })] });
    shell.command = node('div', { className: 'command-overlay', attrs: { id: 'commandPalette', hidden: '' }, children: [panel] });
    document.body.appendChild(shell.command);
    shell.command.addEventListener('click', (event) => { if (event.target === shell.command) closeCommand(); });
    shell.commandInput.addEventListener('input', () => renderCommands());
    shell.commandInput.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        commandIndex = Math.max(0, Math.min(commands.length - 1, commandIndex + (event.key === 'ArrowDown' ? 1 : -1)));
        updateCommandSelection();
      } else if (event.key === 'Enter' && commands[commandIndex]) { event.preventDefault(); executeCommand(commands[commandIndex]); }
    });
  }
  function renderCommands() {
    const query = shell.commandInput.value.trim().toLowerCase();
    commands = [];
    document.querySelectorAll('.tabs .tab:not([hidden])').forEach((button) => {
      const title = button.dataset.pageTitle || button.textContent;
      commands.push({ title, detail: text('patchbay.goToPage'), run: () => app.activateTab(button.dataset.tab) });
    });
    configs.filter((cfg) => app.hasPart(cfg.tab)).forEach((cfg) => {
      commands.push({ title: text('patchbay.create.' + cfg.state), detail: text(cfg.title), run: () => { app.activateTab(cfg.tab); startCreate(cfg); } });
      (app.state[cfg.state].data || []).forEach((item) => {
        const title = item.remark || item.name || item.domain || '#' + item.id;
        const detail = [text(cfg.title), ...routeParts(cfg, item).flat().filter(Boolean)].join(' · ');
        commands.push({ title, detail, run: () => { app.activateTab(cfg.tab); app['enter' + cfg.stem + 'EditMode'](item); } });
      });
    });
    commands.push({ title: text('patchbay.toggleTheme'), detail: '', run: () => app.applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark') });
    commands = commands.filter((command) => !query || (command.title + ' ' + command.detail).toLowerCase().includes(query)).slice(0, 40);
    commandIndex = 0;
    shell.commandList.replaceChildren(...commands.map((command, index) => {
      const button = node('button', { className: 'command-result', attrs: { type: 'button', role: 'option', id: 'command-result-' + index, tabindex: '-1' }, children: [node('strong', { text: command.title }), node('span', { className: 'mono', text: command.detail })] });
      button.addEventListener('click', () => executeCommand(command));
      return button;
    }));
    if (!commands.length) shell.commandList.appendChild(node('p', { className: 'command-empty', text: text('common.noMatches') }));
    updateCommandSelection();
  }
  function updateCommandSelection() {
    Array.from(shell.commandList.querySelectorAll('[role="option"]')).forEach((option, index) => {
      option.setAttribute('aria-selected', String(index === commandIndex));
      if (index === commandIndex) { shell.commandInput.setAttribute('aria-activedescendant', option.id); option.scrollIntoView({ block: 'nearest' }); }
    });
    if (!commands.length) shell.commandInput.removeAttribute('aria-activedescendant');
  }
  function executeCommand(command) { closeCommand(); command.run(); }
  function openCommand() {
    if (activeDrawer || document.querySelector('.modal.active')) return;
    commandReturn = document.activeElement;
    setSidebar(false);
    shell.command.hidden = false;
    shell.commandInput.value = '';
    renderCommands();
    syncInert();
    shell.commandInput.focus();
  }
  function closeCommand() {
    shell.command.hidden = true;
    syncInert();
    if (commandReturn && commandReturn.isConnected) commandReturn.focus();
  }

  function trapFocus(event, container) {
    const focusable = Array.from(container.querySelectorAll('button:not(:disabled), input:not(:disabled):not([type="hidden"]), select:not(:disabled), textarea:not(:disabled), a[href], summary, [tabindex="0"]')).filter((el) => el.getClientRects().length && !el.closest('[inert]'));
    if (!focusable.length) { event.preventDefault(); return; }
    const first = focusable[0], last = focusable[focusable.length - 1];
    if (event.shiftKey && (document.activeElement === first || !container.contains(document.activeElement))) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && (document.activeElement === last || !container.contains(document.activeElement))) { event.preventDefault(); first.focus(); }
  }

  buildShell();
  buildDrawers();
  buildNetworkDetail();
  buildCommands();
  app.filterManagedNetworkDetailRows = (rows) => selectedNetworkID ? rows.filter((item) => Number(item.managed_network_id) === selectedNetworkID) : rows;
  const originalSort = app.sortByState;
  app.sortByState = function (list, state, getValue) {
    const filtered = configs.some((cfg) => app.state[cfg.state] === state) && state.statusFilter && state.statusFilter !== 'all'
      ? list.filter((item) => tone(item) === state.statusFilter) : list;
    return originalSort(filtered, state, getValue);
  };
  const originalHasFilters = app.hasActiveFilters;
  app.hasActiveFilters = (state) => originalHasFilters(state) || !!(state && state.statusFilter && state.statusFilter !== 'all');
  wrap('resetTableView', (key) => { if (app.state[key]) app.state[key].statusFilter = 'all'; });
  configs.forEach((cfg) => wrap(cfg.render, () => decorateTable(cfg)));
  const originalRows = app.renderRows;
  app.renderRows = function (table, body, rows) {
    const cfg = configs.find((entry) => entry.state === table);
    if (cfg) decorateRows(cfg, rows);
    else labelCells(body, rows);
    originalRows(table, body, rows);
  };
  wrap('renderOverview', renderShell);
  wrap('renderRulesToolbar', () => {
    const selected = app.getRuleSelection().size;
    app.el.batchDeleteRulesBtn.hidden = selected === 0;
    app.el.rulesSearchInput.hidden = selected > 0;
    const toolbar = app.el.rulesSearchInput.closest('.table-toolbar');
    toolbar.classList.toggle('has-selection', selected > 0);
    let cancel = toolbar.querySelector('.cancel-selection');
    if (!cancel) {
      cancel = node('button', { className: 'mini-btn cancel-selection', attrs: { type: 'button' } });
      cancel.addEventListener('click', () => { app.clearRuleSelection(); app.renderRulesTable(); });
      toolbar.appendChild(cancel);
    }
    app.setText(cancel, text('patchbay.clearSelection'));
    cancel.hidden = selected === 0;
  });
  wrap('refreshLocalizedUI', () => {
    renderSettings();
    if (typeof app.renderManagedNetworkRuntimeStatusButton === 'function' && app.state.managedNetworkRuntimeReloadStatus) app.renderManagedNetworkRuntimeStatusButton();
    renderShell();
    if (selectedNetworkID) renderNetworkDetail();
  });
  wrap('applyTheme', renderSettings);
  const originalActivate = app.activateTab;
  app.activateTab = function (target, options) {
    if (!/^[a-z0-9_-]+$/.test(target || '')) return;
    if (activeDrawer && target !== app.state.activeTab) {
      requestCloseDrawer().then((closed) => { if (closed) app.activateTab(target, options); else writeHash(app.state.activeTab, true); });
      return;
    }
    originalActivate(target, options);
    if (app.state.activeTab !== target || !app.$('tab-' + target)) return;
    setSidebar(false);
    // A page someone opened meanwhile wins over the one that was waited for.
    if (!options || options.persist !== false) pendingHash = '';
    if (!pendingHash || pendingHash === target) { pendingHash = ''; writeHash(target, options && options.persist === false); }
    renderShell();
  };
  const originalFocus = app.focusSection;
  app.focusSection = function (tab, heading, field) {
    const cfg = allForms.find((entry) => heading === app.$(entry.form + 'FormTitle'));
    if (!cfg) return originalFocus(tab, heading, field);
    app.activateTab(tab);
    openDrawer(cfg, field);
  };
  wrap('renderPluginsTable', () => {
    if (app.state.plugins.catalog) app.clearStoppedPluginFailures(app.state.plugins.data);
    const group = document.querySelector('.nav-group-runtime');
    // A new page's tab goes above this group; the others are there already.
    document.querySelectorAll('.plugin-page-tab').forEach((button) => {
      const misplaced = group && group.parentNode === button.parentNode && (group.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING);
      if (misplaced) group.parentNode.insertBefore(button, group);
    });
    if (pendingHash && app.$('tab-' + pendingHash)) app.activateTab(pendingHash, { persist: false, remember: !pendingStart });
    else if (pendingHash && app.state.plugins.catalog) { pendingHash = ''; app.activateTab(pendingStart ? 'rules' : 'plugins', { persist: false }); }
    renderShell();
    if (app.state.activeTab === 'settings') app.renderSettings();
  });
  wrap('showTokenModal', () => { closeDrawer(); if (shell.command) closeCommand(); closeThemeMenu(false); setSidebar(false); });
  window.addEventListener('hashchange', () => {
    const tab = tabFromHash();
    if (tab && app.$('tab-' + tab)) app.activateTab(tab, { persist: false, remember: true });
    else { pendingHash = ''; app.activateTab('rules', { persist: false }); }
  });
  window.addEventListener('resize', () => {
    if (window.innerWidth >= 860 && sidebarOpen) setSidebar(false);
    else syncInert();
  });
  window.addEventListener('beforeunload', (event) => {
    if (activeDrawer && serializeForm(activeDrawer) !== drawerSnapshot) { event.preventDefault(); event.returnValue = ''; }
  });
  document.addEventListener('keydown', (event) => {
    if (event.isComposing || event.defaultPrevented) return;
    const modal = document.querySelector('.modal.active');
    if (modal) return;
    if (event.key === 'Escape') {
      if (!shell.command.hidden) { event.preventDefault(); closeCommand(); }
      else if (activeDrawer) { event.preventDefault(); requestCloseDrawer(); }
      else if (sidebarOpen) { event.preventDefault(); setSidebar(false); }
      return;
    }
    if (event.key === 'Tab') {
      if (!shell.command.hidden) trapFocus(event, shell.command);
      else if (activeDrawer) trapFocus(event, shell.drawerPanel);
      else if (sidebarOpen) trapFocus(event, shell.sidebar);
      return;
    }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); if (shell.command.hidden) openCommand(); else closeCommand(); return; }
    if (event.ctrlKey || event.metaKey || event.altKey || activeDrawer || !shell.command.hidden || /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName) || event.target.isContentEditable) return;
    const cfg = configForTab(app.state.activeTab);
    if (cfg && event.key.toLowerCase() === 'n') { event.preventDefault(); startCreate(cfg); }
    if (event.key === '/') {
      const input = app.$('tab-' + app.state.activeTab).querySelector('input[type="search"]');
      if (input) { event.preventDefault(); input.focus(); }
    }
  });
  const requested = tabFromHash();
  if (requested && (configForTab(requested) || ['diagnostics', 'plugins', 'devices', 'settings'].includes(requested))) {
    app.state.activeTab = requested;
    app.rememberTab(requested);
  } else if (requested.startsWith('plugin-')) { pendingHash = requested; app.state.activeTab = 'plugins'; }
  else if (app.state.activeTab.startsWith('plugin-')) { pendingHash = app.state.activeTab; pendingStart = true; app.state.activeTab = 'plugins'; }
  else if (!app.$('tab-' + app.state.activeTab)) app.state.activeTab = 'rules';
  app.patchbay = { configs, tone, routeParts, openDrawer, requestCloseDrawer, activeDrawer: () => activeDrawer };
})();
