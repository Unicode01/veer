(function () {
  const app = window.VeerApp;
  if (!app) return;

  // "Packet Drops" on the diagnostics page (docs/KERNEL.md "Packet drops"): a
  // watch counts what the kernel drops for some seconds. Nothing runs before
  // it is started or after it ends; while it runs the card reads it each
  // second.
  const POLL_MS = 1000;
  const SHOWN_ENTRIES = 50;

  function dropsState() {
    if (!app.state.drops) app.state.drops = { view: null, pending: false, timer: 0 };
    return app.state.drops;
  }

  function running(view) {
    return !!view && view.state === 'running';
  }

  // The kernel's name of a reason and what it means on a router; reasons
  // that are not in the list stand by their name alone.
  app.dropReason = function dropReason(entry) {
    const name = String((entry && entry.reason) || '');
    if (!name) {
      const code = Number(entry && entry.reason_code) || 0;
      return { name: code ? '#' + code : '', text: '' };
    }
    const key = 'drops.reason.' + name;
    const text = app.t(key);
    return { name, text: text === key ? '' : text };
  };

  function endpoint(address, port) {
    if (!address) return '';
    if (port == null) return address;
    return (address.includes(':') ? '[' + address + ']' : address) + ':' + port;
  }

  // The first packet of a line: where from, and where to with its length.
  function exampleNodes(example) {
    if (!example || !example.source) return null;
    const length = Number(example.length) || 0;
    return [
      app.createNode('div', { className: 'drops-name', text: endpoint(example.source, example.source_port) }),
      app.createNode('div', {
        children: [
          app.createNode('span', { className: 'drops-name', text: '→ ' + endpoint(example.destination, example.destination_port) }),
          length ? app.createNode('span', { className: 'drops-length', text: app.formatBytes(length) }) : null
        ]
      })
    ];
  }

  // What the table cannot say, one sentence each.
  app.dropNotes = function dropNotes(view) {
    const notes = [];
    if (!view || view.state === 'idle' || view.error) return notes;
    const count = (field) => Number(view[field]) || 0;
    const add = (key, field) => { if (count(field)) notes.push(app.t(key, { count: count(field).toLocaleString() })); };
    if (view.has_reasons === false) notes.push(app.t('drops.note.noReasons'));
    if (view.has_packets === false) notes.push(app.t('drops.note.noPackets'));
    (view.cards || []).forEach((card) => notes.push(app.t('drops.note.card', {
      name: card.interface,
      missed: (Number(card.rx_missed) || 0).toLocaleString(),
      received: (Number(card.rx_errors) || 0).toLocaleString(),
      sent: (Number(card.tx_errors) || 0).toLocaleString()
    })));
    add('drops.note.handedOver', 'handed_over');
    add('drops.note.otherNamespaces', 'other_namespaces');
    add('drops.note.notRecorded', 'not_recorded');
    const hidden = count('entries_left_out') + Math.max(0, (view.entries || []).length - SHOWN_ENTRIES);
    if (hidden) notes.push(app.t('drops.note.leftOut', { count: hidden.toLocaleString() }));
    return notes;
  };

  function statusText(view) {
    if (!view || view.state === 'idle') return '';
    if (view.error) return app.t('drops.status.failed', { message: view.error });
    const params = {
      packets: (Number(view.packets) || 0).toLocaleString(),
      bytes: app.formatBytes(view.bytes || 0),
      elapsed: String(Math.round(Number(view.elapsed_seconds) || 0)),
      seconds: String(view.seconds || 0)
    };
    return app.t(running(view) ? 'drops.status.running' : 'drops.status.finished', params);
  }

  function row(entry) {
    const reason = app.dropReason(entry);
    const none = () => app.emptyCellNode('stat-muted');
    const protocol = [entry.protocol, entry.transport].filter(Boolean).join(' ');
    const name = entry.interface || (entry.ifindex ? '#' + entry.ifindex : '');
    const tr = app.createNode('tr');
    tr.patchKey = [entry.reason_code, entry.function, entry.ifindex, protocol].join('|');
    tr.appendChild(app.createCell((Number(entry.packets) || 0).toLocaleString(), 'drops-count'));
    tr.appendChild(app.createCell(reason.name ? [
      app.createNode('div', { className: 'drops-name', text: reason.name }),
      reason.text ? app.createNode('div', { className: 'drops-hint', text: reason.text }) : null
    ] : none(), 'drops-reason'));
    tr.appendChild(app.createCell(name || none()));
    tr.appendChild(app.createCell(protocol || none()));
    tr.appendChild(app.createCell(exampleNodes(entry.example) || none()));
    tr.appendChild(app.createCell(entry.function ? app.createNode('span', { className: 'drops-name', text: entry.function }) : none(), 'drops-function'));
    return tr;
  }

  app.renderDrops = function renderDrops() {
    const el = app.el;
    if (!el.dropsStartBtn) return;
    const st = dropsState();
    const view = st.view;
    const busy = running(view);
    el.dropsStartBtn.hidden = busy;
    el.dropsStopBtn.hidden = !busy;
    el.dropsStartBtn.disabled = st.pending;
    el.dropsStopBtn.disabled = st.pending;
    el.dropsSeconds.disabled = busy || st.pending;
    Array.from(el.dropsSeconds.options).forEach((option) => app.setText(option, app.t('drops.seconds.option', { count: option.value })));

    const status = statusText(view);
    app.setText(el.dropsStatus, status);
    el.dropsStatus.hidden = !status;
    const entries = ((view && view.entries) || []).slice(0, SHOWN_ENTRIES);
    app.renderRows('drops', el.dropsBody, entries.map(row));
    el.dropsTableBox.hidden = entries.length === 0;
    app.patchChildren(el.dropsNotes, app.dropNotes(view).map((text) => app.createNode('li', { text })));
    el.dropsNotes.hidden = el.dropsNotes.childNodes.length === 0;
  };

  // The next look at a running watch, while the page is open.
  function schedule() {
    const st = dropsState();
    clearTimeout(st.timer);
    st.timer = 0;
    if (!running(st.view) || app.state.activeTab !== 'diagnostics' || document.hidden) return;
    st.timer = setTimeout(() => app.loadDrops(), POLL_MS);
  }

  function show(view) {
    dropsState().view = view || null;
    app.renderDrops();
    schedule();
  }

  app.loadDrops = async function loadDrops() {
    try {
      show(await app.apiCall('GET', '/api/diagnostics/drops'));
    } catch (e) {
      // The next look comes with the page, after the login.
      if (e.message === 'unauthorized') return;
      console.error('load packet drops:', e);
      schedule();
    }
  };

  async function change(request) {
    const st = dropsState();
    if (st.pending) return;
    st.pending = true;
    clearTimeout(st.timer);
    app.renderDrops();
    let view = st.view;
    try {
      view = await request();
    } catch (e) {
      // Somebody else started one: show that.
      if (e.status === 409) view = await app.apiCall('GET', '/api/diagnostics/drops').catch(() => view);
      else if (e.message !== 'unauthorized') app.notify('error', app.t('drops.startFailed', { message: e.message }));
    }
    st.pending = false;
    show(view);
  }

  if (app.el.dropsStartBtn) {
    app.el.dropsStartBtn.addEventListener('click', () => change(() =>
      app.apiCall('POST', '/api/diagnostics/drops', { seconds: Number(app.el.dropsSeconds.value) || 10 })));
    app.el.dropsStopBtn.addEventListener('click', () => change(() => app.apiCall('DELETE', '/api/diagnostics/drops')));
  }
})();
