(function () {
  const app = window.VeerApp;
  if (!app) return;

  // docs/DEVICES.md 7.3: two lists closer than this keep the last rates.
  const MIN_RATE_INTERVAL_MS = 1000;

  function emptyRates() {
    return { at: 0, samples: new Map(), rates: new Map() };
  }

  // Rates from two consecutive lists, by MAC, in bytes per second. The
  // divisor is the daemon's sample time (sampled_at_ms), not the browser's
  // receive time. A counter that went down gives no rate this time; the
  // first sample of a device gives none either.
  app.nextDeviceRates = function nextDeviceRates(previous, list) {
    const prev = previous && previous.samples instanceof Map ? previous : emptyRates();
    const at = Number(list && list.sampled_at_ms) || 0;
    if (!at) return emptyRates();
    if (prev.at && at < prev.at + MIN_RATE_INTERVAL_MS) return prev;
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

  app.deviceDisplayName = function deviceDisplayName(device) {
    if (!device) return '';
    return String(device.hostname || (device.reservation && device.reservation.remark) || '');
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

  function rateSum(device) {
    const rate = rateOf(device);
    if (!rate || (rate.up == null && rate.down == null)) return -1;
    return (rate.up || 0) + (rate.down || 0);
  }

  app.getDeviceSortValue = function getDeviceSortValue(device, key) {
    const rate = rateOf(device);
    switch (key) {
      case 'name': return app.deviceDisplayName(device) || '￿';
      case 'address': return (device.addresses || [])[0] || '￿';
      case 'interface': return [device.interface || '', device.port || ''].join(' ');
      case 'up': return rate && rate.up != null ? rate.up : -1;
      case 'down': return rate && rate.down != null ? rate.down : -1;
      case 'total': return counted(device) ? (Number(device.upload_bytes) || 0) + (Number(device.download_bytes) || 0) : -1;
      case 'connections': return counted(device) && device.connections != null ? Number(device.connections) : -1;
      case 'online': return device.online ? 1 : 0;
      default: return '';
    }
  };

  // With no sort picked: fastest first, then online, then by name and MAC.
  function defaultOrder(list) {
    return list.slice().sort((a, b) =>
      (rateSum(b) - rateSum(a)) ||
      ((b.online ? 1 : 0) - (a.online ? 1 : 0)) ||
      app.compareValues(app.deviceDisplayName(a) || '￿', app.deviceDisplayName(b) || '￿') ||
      app.compareValues(a.mac, b.mac));
  }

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
    cell.appendChild(name
      ? app.createNode('span', { className: 'device-name', text: name, title: name })
      : app.createNode('span', { className: 'device-name cell-empty', text: app.t('common.dash') }));
    cell.appendChild(app.createNode('span', { className: 'device-sub mono', text: device.mac }));
    return cell;
  }

  function addressCell(device) {
    const addresses = (device.addresses || []).filter(Boolean);
    if (!addresses.length) return app.createCell(dash());
    const cell = app.createNode('td', { className: 'mono device-addresses', title: addresses.join('\n') });
    cell.appendChild(app.createNode('span', { text: addresses[0] }));
    if (addresses.length > 1) cell.appendChild(app.createNode('span', { className: 'device-more', text: '+' + (addresses.length - 1) }));
    return cell;
  }

  function interfaceCell(device) {
    const parts = [device.interface, device.port].filter(Boolean);
    return app.createCell(parts.length ? app.createNode('span', { className: 'mono', text: parts.join(' · ') }) : dash());
  }

  function totalCell(device) {
    if (!counted(device)) return app.createCell(dash());
    const cell = app.createNode('td', { className: 'mono device-total' });
    cell.appendChild(app.createNode('span', { text: '↑ ' + app.formatBytes(Number(device.upload_bytes) || 0) }));
    cell.appendChild(app.createNode('span', { text: '↓ ' + app.formatBytes(Number(device.download_bytes) || 0) }));
    return cell;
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
    const none = app.t('common.dash');
    box.replaceChildren(
      kpi(app.t('devices.kpi.online'), online.toLocaleString() + ' / ' + list.length.toLocaleString()),
      kpi(app.t('devices.kpi.upload'), up == null ? none : app.formatSpeed(up)),
      kpi(app.t('devices.kpi.download'), down == null ? none : app.formatSpeed(down)),
      kpi(app.t('devices.kpi.connections'), connections == null ? none : connections.toLocaleString())
    );
  }

  app.renderDevicesTable = function renderDevicesTable() {
    const el = app.el;
    const st = app.state.devices;
    if (!st || !el.devicesBody) return;
    if (el.devicesNotice) el.devicesNotice.hidden = st.enabled !== false;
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
    filtered = st.sortKey ? app.sortByState(filtered, st, app.getDeviceSortValue) : defaultOrder(filtered);
    const page = app.paginateList(st, filtered).items;

    app.clearNode(el.devicesBody);
    app.updateSortIndicators('devicesTable', st);
    app.renderFilterMeta('devices', filtered.length, (st.data || []).length);
    app.renderPagination('devices', filtered.length);

    if (!filtered.length) {
      app.updateEmptyState(el.noDevices, {
        message: (st.data || []).length && app.hasActiveFilters(st) ? app.t('common.noMatches') : app.t('devices.list.empty'),
        filtered: app.hasActiveFilters(st)
      });
      app.toggleTableVisibility('devicesTable', false);
      return;
    }
    app.hideEmptyState(el.noDevices);
    app.toggleTableVisibility('devicesTable', true);

    const fragment = document.createDocumentFragment();
    page.forEach((device) => {
      const rate = rateOf(device);
      const row = app.createNode('tr', { attrs: { 'data-mac': device.mac } });
      row.appendChild(nameCell(device));
      row.appendChild(addressCell(device));
      row.appendChild(interfaceCell(device));
      row.appendChild(app.createCell(rateNode(rate ? rate.up : null), 'device-rate'));
      row.appendChild(app.createCell(rateNode(rate ? rate.down : null), 'device-rate'));
      row.appendChild(totalCell(device));
      row.appendChild(app.createCell(counted(device) && device.connections != null
        ? app.createNode('span', { className: 'mono', text: Number(device.connections).toLocaleString() })
        : dash(), 'device-connections'));
      row.appendChild(app.createCell(app.createBadgeNode(device.online ? 'badge-running' : 'badge-stopped', app.t(device.online ? 'devices.status.online' : 'devices.status.offline'))));
      fragment.appendChild(row);
    });
    el.devicesBody.appendChild(fragment);
  };

  app.loadDevices = async function loadDevices() {
    const st = app.state.devices;
    try {
      const list = await app.apiCall('GET', '/api/devices?connections=1');
      const at = Number(list && list.sampled_at_ms) || 0;
      // A late answer to an older request: keep the newer list.
      if (at && st.rates.at && at < st.rates.at) return;
      st.data = Array.isArray(list && list.devices) ? list.devices : [];
      st.enabled = !!(list && list.enabled);
      st.rates = app.nextDeviceRates(st.rates, list);
      app.markDataFresh();
      app.renderDevicesTable();
    } catch (e) {
      if (e.message !== 'unauthorized') console.error('load devices:', e);
    }
  };

  app.state.devices = Object.assign({ data: [], sortKey: '', sortAsc: true, page: 1, pageSize: 25, searchQuery: '', enabled: null, rates: emptyRates() }, app.state.devices || {});
  Object.assign(app.el, {
    devicesBody: app.$('devicesBody'),
    devicesKpis: app.$('devicesKpis'),
    devicesNotice: app.$('devicesNotice'),
    devicesSearchInput: app.$('devicesSearchInput'),
    devicesFilterMeta: app.$('devicesFilterMeta'),
    clearDevicesFilter: app.$('clearDevicesFilter'),
    devicesPagination: app.$('devicesPagination'),
    noDevices: app.$('noDevices')
  });
  if (app.paginationConfig) {
    app.paginationConfig.devices = { container: app.el.devicesPagination, pageSizes: [25, 50, 100], render: () => app.renderDevicesTable() };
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
      if (app.state.activeTab === 'devices') app.renderDevicesTable();
    };
  })(app.refreshLocalizedUI);
})();
