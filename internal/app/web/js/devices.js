(function () {
  const app = window.VeerApp;
  if (!app) return;

  // docs/DEVICES.md 7.3: two lists closer than this keep the last rates.
  const MIN_RATE_INTERVAL_MS = 1000;
  // docs/DEVICES.md 8.3: limits in Mbit/s on the page, kbit/s in the API
  // (at most 10,000,000 kbit/s).
  const LIMIT_MAX_MBIT = 10000;
  // docs/DEVICES.md 8.4: the networks with reservations are read again
  // after this.
  const RESERVATION_NETWORKS_TTL_MS = 60000;
  const IPV4_PATTERN = /^\d{1,3}(\.\d{1,3}){3}$/;
  // docs/DEVICES.md 9.5: the offline days the page offers for the automatic
  // cleanup (0 is off); a value set through the API joins the list.
  const AUTO_CLEANUP_DAYS = [0, 7, 14, 30, 60, 90, 180, 365];

  function emptyRates() {
    return { at: 0, samples: new Map(), rates: new Map() };
  }

  // Rates from two consecutive lists, by MAC, in bytes per second. The
  // divisor is the daemon's sample time (sampled_at_ms), not the browser's
  // receive time. A counter that went down gives no rate this time; the
  // first sample of a device gives none either, nor does a sample from
  // before the last one (the router's clock was set back).
  app.nextDeviceRates = function nextDeviceRates(previous, list) {
    const prev = previous && previous.samples instanceof Map ? previous : emptyRates();
    const at = Number(list && list.sampled_at_ms) || 0;
    if (!at) return emptyRates();
    if (prev.at && Math.abs(at - prev.at) < MIN_RATE_INTERVAL_MS) return prev;
    const samples = new Map();
    const rates = new Map();
    const seconds = prev.at ? (at - prev.at) / 1000 : 0;
    ((list && list.devices) || []).forEach((device) => {
      if (!device || !device.mac) return;
      const up = Number(device.upload_bytes) || 0;
      const down = Number(device.download_bytes) || 0;
      samples.set(device.mac, { up, down });
      const last = prev.samples.get(device.mac);
      if (!last || seconds <= 0) return;
      rates.set(device.mac, {
        up: up >= last.up ? (up - last.up) / seconds : null,
        down: down >= last.down ? (down - last.down) / seconds : null
      });
    });
    return { at, samples, rates };
  };

  // The name given on this page (docs/DEVICES.md 10), else the host name of
  // its lease, else its reservation's remark.
  app.deviceDisplayName = function deviceDisplayName(device) {
    if (!device) return '';
    return String(device.name || device.hostname || (device.reservation && device.reservation.remark) || '');
  };

  // A limit field as kbit/s: empty or 0 is no limit. Returns { kbps } or
  // { error } with an i18n key.
  app.parseDeviceLimitMbit = function parseDeviceLimitMbit(text) {
    const value = String(text == null ? '' : text).trim();
    if (!value) return { kbps: 0 };
    if (!/^\d+(\.\d+)?$/.test(value)) return { error: 'devices.limit.invalid' };
    const mbit = Number(value);
    const kbps = Math.round(mbit * 1000);
    if (mbit > LIMIT_MAX_MBIT || (mbit > 0 && kbps === 0)) return { error: 'devices.limit.range' };
    return { kbps };
  };

  // kbit/s as Mbit/s, at most three decimals: 10000 -> "10", 1500 -> "1.5".
  app.formatDeviceMbit = function formatDeviceMbit(kbps) {
    return String(Number(((Number(kbps) || 0) / 1000).toFixed(3)));
  };

  // The networks that take DHCPv4 reservations (docs/DEVICES.md 8.4), as
  // { bridge, name, managedNetworkID } for a core managed network and
  // { bridge, name, plugin, lan } for a LAN whose DHCPv4 a plugin runs.
  app.managedReservationNetworks = function managedReservationNetworks(networks) {
    return (Array.isArray(networks) ? networks : [])
      .filter((network) => network && network.bridge && network.enabled !== false && network.ipv4_enabled !== false)
      .map((network) => ({ bridge: network.bridge, name: network.name || network.bridge, managedNetworkID: network.id }));
  };

  // The running plugins whose lan.adapter service takes reservations. An
  // older LAN plugin has the service without the action.
  app.reservationPlugins = function reservationPlugins(plugins) {
    return (Array.isArray(plugins) ? plugins : [])
      .filter((plugin) => plugin && plugin.status === 'active' && (plugin.services || []).some((service) =>
        service && service.id === 'lan.adapter' && (service.actions || []).includes('set_reservation') && (service.resources || []).includes('dhcpv4_plans')))
      .map((plugin) => plugin.id);
  };

  app.pluginReservationNetworks = function pluginReservationNetworks(plugin, records) {
    return (Array.isArray(records) ? records : [])
      .filter((record) => record && record.key && record.enabled !== false && record.data && record.data.enabled === true && record.data.bridge)
      .map((record) => ({ bridge: record.data.bridge, name: record.key, plugin, lan: record.key }));
  };

  // The one a device sits on, by its lease's bridge or the interface it is
  // seen on.
  app.deviceReservationNetwork = function deviceReservationNetwork(device, networks) {
    if (!device) return null;
    const names = [device.lease && device.lease.interface, device.interface].filter(Boolean);
    if (!names.length) return null;
    return (networks || []).find((network) => network && names.includes(network.bridge)) || null;
  };

  // The address "固定 IP" offers: the lease's, else the first IPv4 address.
  app.deviceReservationAddress = function deviceReservationAddress(device) {
    if (!device) return '';
    if (device.lease && device.lease.address) return device.lease.address;
    return (device.addresses || []).find((address) => IPV4_PATTERN.test(address)) || '';
  };

  // The row's actions (docs/DEVICES.md 8.3, 9.5, 10): a name for any device;
  // limit, block or unblock and clear while the table is on; reserve on a
  // network that takes it; delete when the daemon says the record may go.
  app.deviceActions = function deviceActions(device, context) {
    const ctx = context || {};
    const actions = [];
    if (!device) return actions;
    actions.push('rename');
    if (ctx.enabled) {
      actions.push('limit', device.blocked ? 'unblock' : 'block');
      if (device.blocked || Number(device.upload_kbps) > 0 || Number(device.download_kbps) > 0) actions.push('clear');
    }
    if (!device.reservation && app.deviceReservationNetwork(device, ctx.networks) && app.deviceReservationAddress(device)) actions.push('reserve');
    if (device.removable === true) actions.push('remove');
    return actions;
  };

  // The automatic cleanup's choices: { value, label } by days, the current
  // value among them.
  app.deviceAutoCleanupOptions = function deviceAutoCleanupOptions(current) {
    const days = AUTO_CLEANUP_DAYS.slice();
    const value = Number(current);
    if (Number.isInteger(value) && value >= 0 && !days.includes(value)) days.push(value);
    return days.sort((a, b) => a - b).map((n) => ({
      value: String(n),
      label: n ? app.t('devices.autoCleanup.days', { count: n.toLocaleString() }) : app.t('devices.autoCleanup.off')
    }));
  };

  // The policy badge next to online/offline: { kind, limits } or null.
  app.devicePolicyState = function devicePolicyState(device) {
    if (!device) return null;
    if (device.blocked) return { kind: 'blocked' };
    const limits = [];
    if (Number(device.upload_kbps) > 0) limits.push('↑' + app.formatDeviceMbit(device.upload_kbps));
    if (Number(device.download_kbps) > 0) limits.push('↓' + app.formatDeviceMbit(device.download_kbps));
    return limits.length ? { kind: 'limited', limits: limits.join(' ') } : null;
  };

  // Counters, rates and connections exist only for devices the terminal
  // table holds, and only while it is on.
  function counted(device) {
    return !!(app.state.devices.enabled && device && Array.isArray(device.sources) && device.sources.includes('table'));
  }

  function rateOf(device) {
    if (!counted(device)) return null;
    return app.state.devices.rates.rates.get(device.mac) || null;
  }

  // IPv4 before IPv6, both by number, and none at the end. The table compares
  // runs of decimal digits, so the groups of an IPv6 address are written out
  // as such.
  function addressSortValue(address) {
    if (!address) return '￿';
    if (!address.includes(':')) return '4 ' + address;
    const [head, tail] = address.split('::').map((part) => (part ? part.split(':') : []));
    const groups = tail ? head.concat(Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), tail) : head;
    return '6 ' + groups.map((group) => parseInt(group, 16)).join(':');
  }

  app.getDeviceSortValue = function getDeviceSortValue(device, key) {
    const rate = rateOf(device);
    switch (key) {
      case 'name': return app.deviceDisplayName(device) || '￿';
      case 'address': return addressSortValue((device.addresses || [])[0]);
      case 'interface': return [device.interface || '', device.port || ''].join(' ');
      case 'up': return rate && rate.up != null ? rate.up : -1;
      case 'down': return rate && rate.down != null ? rate.down : -1;
      case 'total': return counted(device) ? (Number(device.upload_bytes) || 0) + (Number(device.download_bytes) || 0) : -1;
      case 'connections': return counted(device) && device.connections != null ? Number(device.connections) : -1;
      case 'online': return device.online ? 1 : 0;
      default: return '';
    }
  };

  function dash() {
    return app.emptyCellNode();
  }

  function rateNode(value) {
    if (value == null) return dash();
    return app.createNode('span', { className: 'mono', text: app.formatSpeed(value) });
  }

  function nameCell(device) {
    const name = app.deviceDisplayName(device);
    const cell = app.createNode('td', { className: 'device-cell' });
    // What the device calls itself stays in sight behind the name it was given.
    const title = device.hostname && device.hostname !== name ? name + '\n' + device.hostname : name;
    cell.appendChild(name
      ? app.createNode('span', { className: 'device-name', text: name, title })
      : app.createNode('span', { className: 'device-name cell-empty', text: app.t('devices.unnamed') }));
    cell.appendChild(app.createNode('span', { className: 'device-sub mono', text: device.mac }));
    return cell;
  }

  function addressCell(device) {
    const addresses = (device.addresses || []).filter(Boolean);
    if (!addresses.length) return app.createCell(dash(), 'device-addresses');
    const cell = app.createNode('td', { className: 'mono device-addresses', title: addresses.join('\n') });
    cell.appendChild(app.createNode('span', { text: addresses[0] }));
    if (addresses.length > 1) cell.appendChild(app.createNode('span', { className: 'device-more', text: '+' + (addresses.length - 1) }));
    return cell;
  }

  function interfaceCell(device) {
    const parts = [device.interface, device.port].filter(Boolean);
    return app.createCell(parts.length ? app.createNode('span', { className: 'mono', text: parts.join(' · '), title: parts.join(' · ') }) : dash(), 'device-interface');
  }

  function totalCell(device) {
    if (!counted(device)) return app.createCell(dash(), 'device-total');
    const cell = app.createNode('td', { className: 'mono device-total' });
    // Equally wide figures in a monospace cell keep the two arrows under each other.
    const totals = [device.upload_bytes, device.download_bytes].map((bytes) => app.formatBytes(Number(bytes) || 0));
    const width = Math.max(...totals.map((total) => total.length));
    totals.forEach((total, i) => cell.appendChild(app.createNode('span', { text: (i ? '↓ ' : '↑ ') + total.padStart(width, '\u00a0') })));
    return cell;
  }

  // A time in microseconds as milliseconds with two or three digits.
  app.formatDeviceLatency = function formatDeviceLatency(us) {
    const ms = Number(us) / 1000;
    return ms < 10 ? String(Math.round(ms * 10) / 10) : String(Math.round(ms));
  };

  // The live connections, and how long the last TCP connections took to
  // open while the dataplane times them.
  function connectionsCell(device) {
    if (!counted(device) || device.connections == null) return app.createCell(dash(), 'device-connections');
    const cell = app.createNode('td', { className: 'device-connections' });
    cell.appendChild(app.createNode('span', { className: 'mono', text: Number(device.connections).toLocaleString() }));
    const latency = device.tcp_latency;
    if (latency && Number(latency.samples) > 0) {
      const title = [app.t('devices.latency.title', {
        count: Number(latency.samples).toLocaleString(),
        median: app.formatDeviceLatency(latency.median_us),
        p90: app.formatDeviceLatency(latency.p90_us)
      })];
      if (Number(latency.late) > 0) title.push(app.t('devices.latency.late', { count: Number(latency.late).toLocaleString() }));
      cell.appendChild(app.createNode('span', { className: 'device-sub', text: app.t('devices.latency', { ms: app.formatDeviceLatency(latency.median_us) }), title: title.join(' ') }));
    }
    return cell;
  }

  function deviceLabel(device) {
    return app.deviceDisplayName(device) || device.mac;
  }

  // For a decision about one device: it may have taken the name of another.
  app.deviceIdentity = function deviceIdentity(device) {
    const name = app.deviceDisplayName(device);
    return name && name !== device.mac ? `${name} (${device.mac})` : device.mac;
  };

  function statusCell(device) {
    const wrap = app.createNode('span', { className: 'device-status' });
    wrap.appendChild(app.createBadgeNode(device.online ? 'badge-running' : 'badge-stopped', app.t(device.online ? 'devices.status.online' : 'devices.status.offline')));
    const policy = app.state.devices.enabled ? app.devicePolicyState(device) : null;
    if (policy && policy.kind === 'blocked') wrap.appendChild(app.createBadgeNode('badge-error', app.t('devices.policy.blocked')));
    else if (policy) wrap.appendChild(app.createBadgeNode('badge-warning', app.t('devices.policy.limited', { limits: policy.limits })));
    return app.createCell(wrap, 'device-state');
  }

  function actionsCell(device) {
    const st = app.state.devices;
    const actions = app.deviceActions(device, { enabled: !!st.enabled, networks: st.reservationNetworks });
    if (!actions.length) return app.createCell('', 'cell-actions');
    const pending = app.isRowPending('device', device.mac);
    const readOnly = app.state.readOnly === true;
    const dropdown = app.createActionDropdown(actions.map((action) => ({
      className: 'btn-device-action',
      text: app.t('devices.action.' + action),
      danger: action === 'block' || action === 'remove',
      dataset: { deviceAction: action, mac: device.mac },
      disabled: pending
    })), pending || readOnly);
    if (readOnly) {
      dropdown.title = app.t('devices.readOnly');
      const trigger = dropdown.querySelector('.action-dropdown-trigger');
      if (trigger) trigger.title = app.t('devices.readOnly');
    }
    return app.createCell(dropdown, 'cell-actions');
  }

  function kpi(label, value) {
    return app.createNode('div', {
      className: 'kpi',
      children: [
        app.createNode('div', { className: 'kpi-head', children: [app.createNode('span', { className: 'kpi-label', text: label })] }),
        app.createNode('strong', { className: 'kpi-value', text: value })
      ]
    });
  }

  function renderKPIs() {
    const box = app.el.devicesKpis;
    if (!box) return;
    const st = app.state.devices;
    const list = st.data || [];
    const online = list.filter((device) => device.online).length;
    let up = null;
    let down = null;
    let connections = null;
    if (st.enabled) {
      list.forEach((device) => {
        const rate = rateOf(device);
        if (rate && rate.up != null) up = (up || 0) + rate.up;
        if (rate && rate.down != null) down = (down || 0) + rate.down;
        if (counted(device) && device.connections != null) connections = (connections || 0) + Number(device.connections);
      });
    }
    const none = '—';
    app.patchChildren(box, [
      kpi(app.t('devices.kpi.online'), app.listUnread(app.el.noDevices) ? none : online.toLocaleString() + ' / ' + list.length.toLocaleString()),
      kpi(app.t('devices.kpi.upload'), up == null ? none : app.formatSpeed(up)),
      kpi(app.t('devices.kpi.download'), down == null ? none : app.formatSpeed(down)),
      kpi(app.t('devices.kpi.connections'), connections == null ? none : connections.toLocaleString())
    ]);
  }

  // The page's cleanup tools (docs/DEVICES.md 9.5): the automatic cleanup's
  // setting once a list said it, and "clean up offline" only while there
  // is something to clean; both off in read-only mode.
  function renderCleanupTools() {
    const el = app.el;
    const st = app.state.devices;
    const cleanup = st.cleanup;
    const readOnly = app.state.readOnly === true;
    const reason = readOnly ? app.t('devices.readOnly') : '';
    if (el.devicesAutoCleanupSetting) {
      el.devicesAutoCleanupSetting.hidden = !cleanup;
      const select = el.devicesAutoCleanup;
      // While a save runs the select keeps the pick; it stays enabled and
      // focused (a change meanwhile is ignored and put back after).
      if (cleanup && select && st.savingCleanup !== true) {
        const options = app.deviceAutoCleanupOptions(cleanup.auto_cleanup_days);
        const key = options.map((o) => o.value + ':' + o.label).join('|');
        if (select.dataset.options !== key) {
          select.replaceChildren(...options.map((o) => app.createNode('option', { text: o.label, attrs: { value: o.value } })));
          select.dataset.options = key;
        }
        select.value = String(cleanup.auto_cleanup_days);
      }
      if (select) {
        select.disabled = readOnly;
        if (readOnly) select.title = reason;
        else select.removeAttribute('title');
      }
    }
    const button = el.cleanOfflineDevicesBtn;
    if (button) {
      button.hidden = !cleanup || !(Number(cleanup.removable) > 0);
      button.disabled = readOnly || st.cleaning === true;
      if (readOnly) button.title = reason;
      else button.removeAttribute('title');
    }
  }

  app.renderDevicesTable = function renderDevicesTable() {
    const el = app.el;
    const st = app.state.devices;
    if (!st || !el.devicesBody) return;
    renderCleanupTools();
    // Closed once, the notice stays away until the page reloads.
    if (el.devicesNotice) el.devicesNotice.hidden = st.enabled !== false || st.noticeClosed === true;
    renderKPIs();

    let filtered = (st.data || []).slice();
    if (st.searchQuery) {
      filtered = filtered.filter((device) => app.matchesSearch(st.searchQuery, [
        app.deviceDisplayName(device),
        device.hostname,
        device.mac,
        device.interface,
        device.port
      ].concat(device.addresses || [])));
    }
    filtered = app.sortByState(filtered, st, app.getDeviceSortValue);
    const page = app.paginateList(st, filtered).items;

    app.updateSortIndicators('devicesTable', st);
    el.devicesBody.closest('table').classList.toggle('is-uncounted', st.enabled === false);
    app.renderFilterMeta('devices', filtered.length, (st.data || []).length);
    app.renderPagination('devices', filtered.length);

    if (!filtered.length) {
      app.updateEmptyState(el.noDevices, {
        message: (st.data || []).length && app.hasActiveFilters(st) ? app.t('common.noMatches') : app.t('devices.list.empty'),
        filtered: app.hasActiveFilters(st)
      });
      app.renderRows('devices', el.devicesBody, []);
      app.toggleTableVisibility('devicesTable', false);
      return;
    }
    app.hideEmptyState(el.noDevices);
    app.toggleTableVisibility('devicesTable', true);

    const rows = page.map((device) => {
      const rate = rateOf(device);
      const row = app.createNode('tr', { attrs: { 'data-mac': device.mac } });
      row.patchKey = device.mac;
      row.appendChild(nameCell(device));
      row.appendChild(addressCell(device));
      row.appendChild(interfaceCell(device));
      row.appendChild(app.createCell(rateNode(rate ? rate.up : null), 'device-rate'));
      row.appendChild(app.createCell(rateNode(rate ? rate.down : null), 'device-rate'));
      row.appendChild(totalCell(device));
      row.appendChild(connectionsCell(device));
      row.appendChild(statusCell(device));
      row.appendChild(actionsCell(device));
      return row;
    });
    app.renderRows('devices', el.devicesBody, rows);
  };

  // docs/DEVICES.md 8.4: which bridges take reservations, and from whom.
  async function refreshReservationNetworks() {
    const st = app.state.devices;
    const now = Date.now();
    if (st.reservationNetworksAt && now - st.reservationNetworksAt < RESERVATION_NETWORKS_TTL_MS) return;
    st.reservationNetworksAt = now;
    const results = await Promise.all([loadManagedReservationNetworks(), loadPluginReservationNetworks()].map((source) => source.catch((e) => {
      // One source that fails leaves the other's networks; both are read
      // again with the next list.
      st.reservationNetworksAt = 0;
      if (e.message !== 'unauthorized') console.error('load the networks with reservations:', e);
      return [];
    })));
    st.reservationNetworks = results.flat();
  }

  async function loadManagedReservationNetworks() {
    if (!app.hasPart('managed-networks')) return [];
    return app.managedReservationNetworks(await app.apiCall('GET', '/api/managed-networks'));
  }

  // The plugin list is read anew: the one the panel has may be hours old,
  // and a plugin turned off since then answers no request.
  async function loadPluginReservationNetworks() {
    const inSameRefresh = app.keepPollRequestContext();
    const catalog = await app.apiCall('GET', '/api/plugins');
    const plugins = catalog && catalog.plugins;
    app.clearStoppedPluginFailures(plugins);
    const lists = await inSameRefresh(() => Promise.all(app.reservationPlugins(plugins).map(async (id) => {
      const page = await app.apiCall('GET', '/api/plugins/' + encodeURIComponent(id) + '/resources/dhcpv4_plans?limit=100');
      return app.pluginReservationNetworks(id, page && page.records);
    })));
    return lists.flat();
  }

  let listRequests = 0;
  let listShown = 0;

  app.loadDevices = async function loadDevices() {
    const st = app.state.devices;
    const request = ++listRequests;
    try {
      const [list] = await Promise.all([app.apiCall('GET', '/api/devices?connections=1'), refreshReservationNetworks()]);
      // A late answer to an older request: keep the newer list.
      if (request < listShown) return;
      listShown = request;
      st.data = Array.isArray(list && list.devices) ? list.devices : [];
      app.noteListLoad(app.el.noDevices);
      st.enabled = !!(list && list.enabled);
      st.cleanup = list && list.cleanup && typeof list.cleanup === 'object' ? list.cleanup : null;
      st.rates = app.nextDeviceRates(st.rates, list);
      setDeviceCount(st.data.length);
      app.markDataFresh();
      app.renderDevicesTable();
    } catch (e) {
      if (e.message !== 'unauthorized') console.error('load devices:', e);
      if (app.noteListLoad(app.el.noDevices, e)) app.renderDevicesTable();
    }
  };

  function setDeviceCount(count) {
    app.state.devices.count = count;
    if (typeof app.renderNavCounts === 'function') app.renderNavCounts();
  }

  // The sidebar badge on a full refresh: the list without the connection
  // scan (docs/DEVICES.md 7.5); on the devices page the page's own load.
  app.loadDeviceCount = async function loadDeviceCount() {
    if (app.state.activeTab === 'devices') return app.loadDevices();
    try {
      const list = await app.apiCall('GET', '/api/devices');
      setDeviceCount(Array.isArray(list && list.devices) ? list.devices.length : 0);
    } catch (e) {
      if (e.message !== 'unauthorized') console.error('load device count:', e);
    }
  };

  // ---- actions (docs/DEVICES.md 8) ----

  function findDevice(mac) {
    return (app.state.devices.data || []).find((device) => device.mac === mac) || null;
  }

  function errorMessage(e, action) {
    return app.getValidationIssueMessage(e.payload, [action]) || app.translateValidationMessage(e.message);
  }

  // Runs one write for a row: the row's menu is off meanwhile, the list is
  // read again after. Returns { value } on success, null after an error
  // (shown as a toast unless onError takes it).
  async function runRowAction(device, task, onError) {
    app.setRowPending('device', device.mac, true);
    app.renderDevicesTable();
    try {
      return { value: await task() };
    } catch (e) {
      if (e.message === 'unauthorized') return null;
      if (typeof onError === 'function') onError(e);
      else app.notify('error', app.t('errors.saveFailed', { message: errorMessage(e, 'update') }));
      return null;
    } finally {
      app.setRowPending('device', device.mac, false);
      await app.loadDevices();
    }
  }

  // The API replaces the whole policy: the fields not changed keep their
  // values.
  function putPolicy(device, changes, onError) {
    const policy = Object.assign({
      upload_kbps: Number(device.upload_kbps) || 0,
      download_kbps: Number(device.download_kbps) || 0,
      blocked: !!device.blocked
    }, changes);
    return runRowAction(device, () => app.apiCall('PUT', '/api/devices/' + device.mac + '/policy', policy), onError);
  }

  async function blockDevice(device) {
    const ok = await app.confirmAction({
      title: app.t('devices.block.title'),
      message: app.t('devices.block.message', { name: app.deviceIdentity(device) }),
      confirmText: app.t('devices.action.block'),
      danger: true
    });
    if (!ok) return;
    const done = await putPolicy(device, { blocked: true });
    if (!done) return;
    const evicted = done.value && done.value.evicted;
    app.notify('success', evicted == null
      ? app.t('devices.toast.blocked', { name: deviceLabel(device) })
      : app.t('devices.toast.blockedEvicted', { name: deviceLabel(device), count: Number(evicted).toLocaleString() }));
  }

  async function unblockDevice(device) {
    if (await putPolicy(device, { blocked: false })) app.notify('success', app.t('devices.toast.unblocked', { name: deviceLabel(device) }));
  }

  async function clearDevicePolicy(device) {
    const done = await runRowAction(device, () => app.apiCall('DELETE', '/api/devices/' + device.mac + '/policy'));
    if (done) app.notify('success', app.t('devices.toast.cleared', { name: deviceLabel(device) }));
  }

  // docs/DEVICES.md 9.5: only a record the daemon marks removable.
  async function removeDevice(device) {
    const ok = await app.confirmAction({
      title: app.t('devices.remove.title'),
      message: app.t(device.lease ? 'devices.remove.messageLease' : 'devices.remove.message', { name: app.deviceIdentity(device) }),
      confirmText: app.t('devices.action.remove'),
      danger: true
    });
    if (!ok) return;
    const done = await runRowAction(device, () => app.apiCall('DELETE', '/api/devices/' + device.mac),
      (e) => app.notify('error', app.t('errors.deleteFailed', { message: errorMessage(e, 'delete') })));
    if (done) app.notify('success', app.t('devices.toast.removed', { name: deviceLabel(device) }));
  }

  // docs/DEVICES.md 9.3: the confirmation names the count of the last list.
  async function cleanOfflineDevices() {
    const st = app.state.devices;
    const count = st.cleanup ? Number(st.cleanup.removable) || 0 : 0;
    if (!count || app.state.readOnly === true || st.cleaning === true) return;
    const leased = (st.data || []).filter((device) => device.removable === true && device.lease).length;
    const ok = await app.confirmAction({
      title: app.t('devices.cleanup.title'),
      message: app.t(leased ? 'devices.cleanup.messageLease' : 'devices.cleanup.message', { count: count.toLocaleString(), leased: leased.toLocaleString() }),
      confirmText: app.t('devices.cleanup.confirm'),
      danger: true
    });
    if (!ok) return;
    st.cleaning = true;
    renderCleanupTools();
    try {
      const result = await app.apiCall('POST', '/api/devices/cleanup', {});
      app.notify('success', app.t('devices.toast.cleaned', { count: (Number(result && result.count) || 0).toLocaleString() }));
    } catch (e) {
      if (e.message !== 'unauthorized') app.notify('error', app.t('errors.deleteFailed', { message: errorMessage(e, 'delete') }));
    } finally {
      st.cleaning = false;
      await app.loadDevices();
    }
  }

  // docs/DEVICES.md 9.5: saved as soon as it changes; a failure puts the
  // stored value back.
  async function saveAutoCleanup() {
    const st = app.state.devices;
    const select = app.el.devicesAutoCleanup;
    const days = Number(select.value);
    if (st.savingCleanup === true) return;
    if (!st.cleanup || app.state.readOnly === true || days === Number(st.cleanup.auto_cleanup_days)) {
      renderCleanupTools();
      return;
    }
    st.savingCleanup = true;
    renderCleanupTools();
    try {
      const result = await app.apiCall('PUT', '/api/devices/settings', { auto_cleanup_days: days });
      const saved = Number(result && result.auto_cleanup_days);
      st.cleanup = Object.assign({}, st.cleanup, { auto_cleanup_days: Number.isInteger(saved) ? saved : days });
      app.notify('success', days ? app.t('devices.toast.autoCleanup', { count: days.toLocaleString() }) : app.t('devices.toast.autoCleanupOff'));
    } catch (e) {
      if (e.message !== 'unauthorized') app.notify('error', app.t('errors.saveFailed', { message: errorMessage(e, 'update') }));
    } finally {
      st.savingCleanup = false;
      renderCleanupTools();
    }
  }

  async function reserveDevice(device) {
    const network = app.deviceReservationNetwork(device, app.state.devices.reservationNetworks);
    const address = app.deviceReservationAddress(device);
    if (!network || !address) return;
    const ok = await app.confirmAction({
      title: app.t('devices.reserve.title'),
      message: app.t(network.plugin ? 'devices.reserve.messageLan' : 'devices.reserve.message', { address, name: app.deviceIdentity(device), network: network.name }),
      confirmText: app.t('devices.action.reserve')
    });
    if (!ok) return;
    const reservation = { mac_address: device.mac, ipv4_address: address, remark: device.hostname || '' };
    const done = await runRowAction(device, () => (network.plugin
      ? app.apiCall('POST', '/api/plugins/' + encodeURIComponent(network.plugin) + '/actions/set_reservation', { payload: Object.assign({ lan_id: network.lan }, reservation) })
      : app.apiCall('POST', '/api/managed-network-reservations', Object.assign({ managed_network_id: network.managedNetworkID }, reservation))
    ), (e) => app.notify('error', app.t('errors.saveFailed', { message: errorMessage(e, 'create') })));
    if (done) app.notify('success', app.t('toast.created', { item: app.t('noun.managedNetworkReservation') }));
  }

  // The page's small dialogs work alike: the focus goes to the first field
  // and back to where it was, an error stays in the dialog, and a save that
  // ends after its dialog was closed is told in a notification.
  //   fields       the inputs, in the order of the Tab key
  //   describe     the line under the title, fill puts the values in
  //   read         { value } or { error, field }
  //   save         writes; saved and failed are the notifications' texts
  function createDeviceDialog(id, options) {
    const part = (name) => app.$(id + name);
    const modal = part('Modal');
    if (!modal) return { open() {} };
    const form = part('Form');
    const error = part('Error');
    const cancel = part('CancelBtn');
    const submit = part('SubmitBtn');
    // An object of its own for each opening, so that a save knows whether its
    // dialog is still the one on the page.
    let current = null;

    function showError(message) {
      error.textContent = message;
      error.hidden = !message;
    }

    function open(device) {
      current = { mac: device.mac, focusReturn: document.activeElement };
      part('Target').textContent = options.describe(device);
      options.fill(device);
      showError('');
      submit.disabled = false;
      modal.classList.add('active');
      modal.setAttribute('aria-hidden', 'false');
      options.fields[0].focus();
    }

    function close() {
      if (!current) return;
      const focusReturn = current.focusReturn;
      current = null;
      modal.classList.remove('active');
      modal.setAttribute('aria-hidden', 'true');
      if (focusReturn && typeof focusReturn.focus === 'function') focusReturn.focus();
    }

    async function save() {
      const dialog = current;
      if (!dialog || app.state.readOnly === true) return close();
      const device = findDevice(dialog.mac);
      if (!device) return showError(app.t('devices.gone'));
      if (app.isRowPending('device', device.mac)) return undefined;
      const input = options.read();
      if (input.error) {
        showError(input.error);
        input.field.focus();
        return undefined;
      }
      // A button turned off loses the focus to the page, and the dialog its keys.
      if (document.activeElement === submit) form.focus();
      submit.disabled = true;
      const done = await options.save(device, input.value, (e) => {
        const message = errorMessage(e, 'update');
        if (current === dialog) showError(app.t('errors.saveFailed', { message }));
        else app.notify('error', options.failed(device, message));
      });
      if (current === dialog) {
        submit.disabled = false;
        if (done) close();
        else if (document.activeElement === form) submit.focus();
      }
      if (done) app.notify('success', options.saved(device, input.value));
      return undefined;
    }

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      save();
    });
    form.addEventListener('input', () => showError(''));
    cancel.addEventListener('click', close);
    modal.addEventListener('click', (e) => {
      if (e.target === modal) close();
    });
    modal.addEventListener('keydown', (e) => {
      // These keys belong to an input method while it has a word open.
      if (e.isComposing) return;
      if (e.key === 'Escape') {
        e.stopPropagation();
        close();
      }
      // A repeat comes from the press that opened the dialog.
      if (e.key === 'Enter' && e.repeat) e.preventDefault();
      if (e.key !== 'Tab') return;
      const items = options.fields.concat(cancel, submit).filter((item) => !item.disabled);
      const [first, last] = e.shiftKey ? [items[items.length - 1], items[0]] : [items[0], items[items.length - 1]];
      if (document.activeElement !== last && items.includes(document.activeElement)) return;
      e.preventDefault();
      first.focus();
    });
    return { open };
  }

  function runDeviceAction(button) {
    // First of all, so that a dialog finds the focus on the menu's button.
    app.closeDropdowns();
    const device = findDevice(button.dataset.mac);
    if (!device || app.state.readOnly === true || app.isRowPending('device', device.mac)) return;
    switch (button.dataset.deviceAction) {
      case 'rename': return nameDialog.open(device);
      case 'limit': return limitDialog.open(device);
      case 'block': return blockDevice(device);
      case 'unblock': return unblockDevice(device);
      case 'clear': return clearDevicePolicy(device);
      case 'reserve': return reserveDevice(device);
      case 'remove': return removeDevice(device);
      default: return undefined;
    }
  }

  // By address until a header is clicked: rows keep their places while the
  // rates change, and offline devices, which have no address, come last.
  app.state.devices = Object.assign({ data: [], defaultSort: 'address', sortKey: 'address', sortAsc: true, page: 1, pageSize: 25, searchQuery: '', enabled: null, count: null, rates: emptyRates(), reservationNetworks: [], reservationNetworksAt: 0, cleanup: null }, app.state.devices || {});
  Object.assign(app.el, {
    devicesBody: app.$('devicesBody'),
    devicesKpis: app.$('devicesKpis'),
    devicesNotice: app.$('devicesNotice'),
    devicesNoticeClose: app.$('devicesNoticeClose'),
    devicesAutoCleanupSetting: app.$('devicesAutoCleanupSetting'),
    devicesAutoCleanup: app.$('devicesAutoCleanup'),
    cleanOfflineDevicesBtn: app.$('cleanOfflineDevicesBtn'),
    devicesSearchInput: app.$('devicesSearchInput'),
    devicesFilterMeta: app.$('devicesFilterMeta'),
    clearDevicesFilter: app.$('clearDevicesFilter'),
    devicesPagination: app.$('devicesPagination'),
    noDevices: app.$('noDevices'),
    deviceLimitUpload: app.$('deviceLimitUpload'),
    deviceLimitDownload: app.$('deviceLimitDownload'),
    deviceNameInput: app.$('deviceNameInput')
  });
  if (app.el.devicesNoticeClose) {
    app.el.devicesNoticeClose.addEventListener('click', () => {
      app.state.devices.noticeClosed = true;
      app.el.devicesNotice.hidden = true;
    });
  }
  if (app.el.devicesAutoCleanup) app.el.devicesAutoCleanup.addEventListener('change', saveAutoCleanup);
  if (app.el.cleanOfflineDevicesBtn) app.el.cleanOfflineDevicesBtn.addEventListener('click', cleanOfflineDevices);
  if (app.el.devicesBody) {
    app.el.devicesBody.addEventListener('click', (e) => {
      const button = e.target.closest('.btn-device-action');
      if (button && !button.disabled) runDeviceAction(button);
    });
  }
  const limitDialog = createDeviceDialog('deviceLimit', {
    fields: [app.el.deviceLimitUpload, app.el.deviceLimitDownload],
    describe: app.deviceIdentity,
    fill(device) {
      app.el.deviceLimitUpload.value = Number(device.upload_kbps) > 0 ? app.formatDeviceMbit(device.upload_kbps) : '';
      app.el.deviceLimitDownload.value = Number(device.download_kbps) > 0 ? app.formatDeviceMbit(device.download_kbps) : '';
    },
    read() {
      const up = app.parseDeviceLimitMbit(app.el.deviceLimitUpload.value);
      const down = app.parseDeviceLimitMbit(app.el.deviceLimitDownload.value);
      if (up.error) return { error: app.t(up.error), field: app.el.deviceLimitUpload };
      if (down.error) return { error: app.t(down.error), field: app.el.deviceLimitDownload };
      return { value: { upload_kbps: up.kbps, download_kbps: down.kbps } };
    },
    save: putPolicy,
    saved: (device) => app.t('devices.toast.limited', { name: deviceLabel(device) }),
    failed: (device, message) => app.t('devices.toast.limitFailed', { name: deviceLabel(device), message })
  });
  // docs/DEVICES.md 10: an empty name takes the given one back.
  const nameDialog = createDeviceDialog('deviceName', {
    fields: [app.el.deviceNameInput],
    describe: (device) => [device.mac, (device.addresses || [])[0]].filter(Boolean).join(' · '),
    fill(device) {
      const own = app.deviceDisplayName(Object.assign({}, device, { name: '' }));
      app.el.deviceNameInput.value = device.name || '';
      app.el.deviceNameInput.placeholder = own || app.t('devices.unnamed');
    },
    read: () => ({ value: app.el.deviceNameInput.value.trim() }),
    save: (device, name, onError) => runRowAction(device, () => app.apiCall('PUT', '/api/devices/' + device.mac + '/name', { name }), onError),
    saved: (device, name) => (name ? app.t('devices.toast.named', { mac: device.mac, name }) : app.t('devices.toast.unnamed', { mac: device.mac })),
    failed: (device, message) => app.t('devices.toast.nameFailed', { name: deviceLabel(device), message })
  });
  if (app.paginationConfig) {
    app.paginationConfig.devices = { container: app.el.devicesPagination, pageSizes: [25, 50, 100], render: () => app.renderDevicesTable() };
    app.restorePageSize('devices');
  }
  if (app.el.clearDevicesFilter) {
    app.el.clearDevicesFilter.addEventListener('click', () => {
      app.resetTableView('devices');
      app.renderDevicesTable();
    });
  }
  app.refreshLocalizedUI = (function wrapRefreshLocalizedUI(original) {
    return function refreshLocalizedUIWithDevices() {
      if (typeof original === 'function') original();
      app.renderDevicesTable();
    };
  })(app.refreshLocalizedUI);
})();
