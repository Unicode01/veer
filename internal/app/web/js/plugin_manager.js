(function () {
  const app = window.VeerApp;
  if (!app) return;

  // Using and controlling installed plugins. Installing, updating, rolling
  // back and removing them, their repositories and trusted publishers are
  // the host's: veer plugin there (the network API refuses them).
  const auditPageSize = 50;
	const deadLetterPageSize = 100;
  const managerAdvancedPages = new Set(['audit', 'dead-letters', 'secrets']);
  let managerFocusReturn = null;

  function managerState() {
    app.state.plugins = app.state.plugins || {};
    app.state.plugins.manager = app.state.plugins.manager || {};
    const state = app.state.plugins.manager;
    if (!Array.isArray(state.auditLogs)) state.auditLogs = [];
	if (!Array.isArray(state.deadLetters)) state.deadLetters = [];
    if (!Array.isArray(state.history)) state.history = [];
    if (!Object.prototype.hasOwnProperty.call(state, 'probation')) state.probation = null;
	if (!Object.prototype.hasOwnProperty.call(state, 'probationGroup')) state.probationGroup = null;
    if (typeof state.requestID !== 'number') state.requestID = 0;
    return state;
  }

  function managerPlugin(pluginID) {
    const id = String(pluginID || '').trim();
    return (app.state.plugins.data || []).find((plugin) => plugin && plugin.id === id) || null;
  }

  function managerErrorText(error) {
    if (!error) return app.t('plugins.manager.unknownError');
    if (error.payload && error.payload.error) return String(error.payload.error);
    return String(error.message || error);
  }

  function managerFormatDate(value) {
    const text = String(value || '').trim();
    if (!text) return app.t('common.dash');
    const date = new Date(text);
    if (Number.isNaN(date.getTime())) return text;
    try {
      return new Intl.DateTimeFormat(app.state.locale || undefined, {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
      }).format(date);
    } catch (_) {
      return text;
    }
  }

  function managerShortText(value, limit) {
    const text = String(value == null ? '' : value);
    const max = Math.max(16, Number(limit) || 96);
    return text.length > max ? text.slice(0, max - 3) + '...' : text;
  }

  function managerButton(text, className, handler, options) {
    const opts = options || {};
    const button = app.createNode('button', {
      className: className || 'mini-btn',
      text,
      title: opts.title || '',
      attrs: {
        type: 'button',
        disabled: opts.disabled ? 'disabled' : null,
        'aria-busy': opts.busy ? 'true' : 'false'
      }
    });
    button.disabled = !!opts.disabled;
    if (opts.busy) button.classList.add('is-busy');
    if (typeof handler === 'function') button.addEventListener('click', handler);
    return button;
  }

  function managerSetButtonBusy(button, busy, busyText, idleText) {
    if (!button) return;
    button.disabled = !!busy;
    button.classList.toggle('is-busy', !!busy);
    button.setAttribute('aria-busy', busy ? 'true' : 'false');
    if (busyText || idleText) button.textContent = busy ? busyText : idleText;
  }

  // Notices are quiet lines with a drawn close cross. A closed note or warning
  // stays closed while its text is the same; an error shows again next time.
  const closedManagerNotices = new Set();
  function managerNotice(text, tone) {
    const message = String(text == null ? '' : text);
    const label = app.t('common.dismiss');
    const notice = app.createNode('div', {
      className: 'ui-notice plugin-manager-notice' + (tone ? ' is-' + tone : ''),
      attrs: { 'data-tone': tone === 'danger' ? 'danger' : tone === 'warning' ? 'warn' : 'info', role: tone === 'danger' ? 'alert' : 'status' }
    });
    notice.appendChild(app.createNode('p', { className: 'ui-notice-body', text: message }));
    const close = app.createNode('button', { className: 'ui-notice-close', attrs: { type: 'button', 'aria-label': label, title: label } });
    close.addEventListener('click', () => {
      if (tone !== 'danger') closedManagerNotices.add(message);
      notice.hidden = true;
    });
    notice.appendChild(close);
    notice.hidden = tone !== 'danger' && closedManagerNotices.has(message);
    return notice;
  }

  function managerEmpty(text) {
    return app.createNode('div', { className: 'plugin-manager-empty', text });
  }

  function managerLoading() {
    return app.createNode('div', {
      className: 'plugin-manager-loading',
      text: app.t('plugins.manager.loading')
    });
  }

  function managerSection(title, children, actions) {
    const heading = app.createNode('div', {
      className: 'plugin-manager-section-heading',
      children: [
        app.createNode('h3', { text: title }),
        actions || null
      ].filter(Boolean)
    });
    return app.createNode('section', {
      className: 'plugin-manager-section',
      children: [heading].concat((children || []).filter(Boolean))
    });
  }

  function managerMenu(items) {
    return app.createNode('div', {
      className: 'plugin-manager-menu',
      children: (items || []).map((item) => {
        const button = app.createNode('button', {
          className: 'plugin-manager-menu-item',
          attrs: { type: 'button' },
          dataset: { managerView: item.view },
          children: [
            app.createNode('span', { text: item.label }),
            app.createNode('span', { className: 'plugin-manager-menu-open', text: app.t('plugins.manager.open'), attrs: { 'aria-hidden': 'true' } })
          ]
        });
        button.addEventListener('click', () => app.openPluginManager(item.view));
        return button;
      })
    });
  }

  function managerDisclosure(title, children, tone) {
    return app.createNode('details', {
      className: 'plugin-manager-disclosure' + (tone ? ' is-' + tone : ''),
      children: [
        app.createNode('summary', { text: title }),
        app.createNode('div', {
          className: 'plugin-manager-disclosure-body',
          children: (children || []).filter(Boolean)
        })
      ]
    });
  }

  function managerFacts(rows) {
    const facts = app.createNode('dl', { className: 'plugin-manager-facts' });
    (rows || []).filter((row) => row && row.value !== '' && row.value != null).forEach((row) => {
      const item = app.createNode('div', { className: 'plugin-manager-fact' });
      item.appendChild(app.createNode('dt', { text: row.label }));
      item.appendChild(app.createNode('dd', {
        className: row.mono ? 'plugin-manager-mono' : '',
        text: row.value,
        title: row.title || ''
      }));
      facts.appendChild(item);
    });
    return facts;
  }

  function managerList(values) {
    const list = app.createNode('ul', { className: 'plugin-manager-list' });
    (values || []).filter(Boolean).forEach((value) => {
      list.appendChild(app.createNode('li', {
        className: 'plugin-manager-list-item',
        text: value,
        title: value
      }));
    });
    return list;
  }

  function managerTable(headers, rows) {
    const table = app.createNode('table', { className: 'plugin-manager-table' });
    const thead = app.createNode('thead');
    const headerRow = app.createNode('tr');
    (headers || []).forEach((header) => headerRow.appendChild(app.createNode('th', { text: header })));
    thead.appendChild(headerRow);
    const tbody = app.createNode('tbody');
    (rows || []).forEach((cells) => {
      const row = app.createNode('tr');
      cells.forEach((cell) => row.appendChild(app.createCell(cell)));
      tbody.appendChild(row);
    });
    table.appendChild(thead);
    table.appendChild(tbody);
    return app.createNode('div', { className: 'plugin-manager-table-wrap', children: [table] });
  }

  function managerRender(content) {
    if (!app.el.pluginManagerBody) return;
    app.clearNode(app.el.pluginManagerBody);
    app.appendNodeContent(app.el.pluginManagerBody, content);
    app.el.pluginManagerBody.scrollTop = 0;
  }

  function managerSetHeader(title, meta) {
    if (app.el.pluginManagerTitle) app.el.pluginManagerTitle.textContent = title || app.t('plugins.manager.title');
    if (app.el.pluginManagerMeta) app.el.pluginManagerMeta.textContent = meta || '';
  }

  function managerNextRequest() {
    const state = managerState();
    state.requestID += 1;
    return state.requestID;
  }

  function managerRequestCurrent(requestID, view, pluginID, tab) {
    const state = managerState();
    if (!state.open || state.requestID !== requestID || state.view !== view) return false;
    if (pluginID != null && state.pluginID !== pluginID) return false;
    if (tab != null && state.tab !== tab) return false;
    return true;
  }

  function managerPluginNav() {
    return [
      { id: 'overview', label: app.t('plugins.manager.overview') },
      { id: 'history', label: app.t('plugins.history.title') },
      { id: 'logs', label: app.t('plugins.logs.title') }
    ];
  }

  function managerRenderNav() {
    const state = managerState();
    const nav = app.el.pluginManagerNav;
    if (app.el.closePluginManagerBtn) {
      app.el.closePluginManagerBtn.disabled = !!state.busy;
      app.el.closePluginManagerBtn.setAttribute('aria-disabled', state.busy ? 'true' : 'false');
    }
    if (!nav) return;
    app.clearNode(nav);
    // A plugin has tabs, a page of the advanced overview the way back to it,
    // and the overview itself nothing: its title says where one is.
    if (state.view === 'plugin') {
      managerPluginNav().forEach((item) => {
        nav.appendChild(managerButton(item.label, 'plugin-manager-nav-btn' + (item.id === state.tab ? ' is-active' : ''), () => {
          app.openPluginManager('plugin', { pluginID: state.pluginID, tab: item.id });
        }, { disabled: !!state.busy }));
      });
    } else if (managerAdvancedPages.has(state.view)) {
      const from = state.view;
      nav.appendChild(managerButton(app.t('plugins.manager.back'), 'mini-btn plugin-manager-back', () => {
        app.openPluginManager('advanced', { from });
      }, { disabled: !!state.busy }));
    }
    nav.hidden = !nav.firstChild;
  }

  // from: the page one comes back from, whose entry gets the focus.
  function managerRenderAdvanced(from) {
    managerSetHeader(app.t('plugins.manager.advanced'), '');
    managerRender(app.createNode('div', {
      className: 'plugin-manager-stack',
      children: [
        managerSection(app.t('plugins.manager.security'), [managerMenu([
          { label: app.t('plugins.secrets.title'), view: 'secrets' }
        ])]),
        managerSection(app.t('plugins.manager.operationsAndAudit'), [managerMenu([
          { label: app.t('plugins.audit.title'), view: 'audit' },
          { label: app.t('plugins.deadLetters.title'), view: 'dead-letters' }
        ])])
      ]
    }));
    managerFocusInitial(from && '[data-manager-view="' + from + '"]');
  }

  function managerOpenShell() {
    const state = managerState();
    if (!state.open) managerFocusReturn = document.activeElement;
    state.open = true;
    if (app.el.pluginManagerModal) {
      app.el.pluginManagerModal.classList.add('active');
      app.el.pluginManagerModal.setAttribute('aria-hidden', 'false');
    }
  }

  function managerFocusInitial(selector) {
    window.setTimeout(() => {
      const body = app.el.pluginManagerBody;
      const target = body && body.querySelector
        ? (selector && body.querySelector(selector)) || body.querySelector('input:not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled])')
        : null;
      if (target && typeof target.focus === 'function') target.focus();
      else if (app.el.closePluginManagerBtn && typeof app.el.closePluginManagerBtn.focus === 'function') app.el.closePluginManagerBtn.focus();
    }, 0);
  }

  function managerShowError(error, retry) {
    const controls = [];
    if (typeof retry === 'function') {
      controls.push(managerButton(app.t('common.retry'), 'mini-btn', retry));
    }
    managerRender(app.createNode('div', {
      className: 'plugin-manager-stack',
      children: [
        managerNotice(managerErrorText(error), 'danger'),
        controls.length ? app.createNode('div', { className: 'plugin-manager-actions', children: controls }) : null
      ].filter(Boolean)
    }));
  }

	function managerAPIRequest(method, path, body) {
		return app.apiCall(method, path, body);
	}

  function managerAuditDetails(value) {
    try {
      return JSON.stringify(value == null ? {} : value);
    } catch (_) {
      return '{}';
    }
  }

  function managerRenderAudit() {
    const state = managerState();
    managerSetHeader(app.t('plugins.audit.title'), app.t('plugins.audit.meta'));
    const select = app.createNode('select', { className: 'plugin-manager-filter' });
    const all = app.createNode('option', { text: app.t('plugins.audit.allPlugins'), attrs: { value: '' } });
    select.appendChild(all);
    (app.state.plugins.data || []).filter((plugin) => plugin && !plugin.builtin && plugin.id).forEach((plugin) => {
      select.appendChild(app.createNode('option', { text: plugin.name ? plugin.name + ' / ' + plugin.id : plugin.id, attrs: { value: plugin.id } }));
    });
    select.value = state.auditPluginID || '';
    select.addEventListener('change', () => {
      state.auditPluginID = select.value || '';
      managerLoadAudit(false);
    });
    const refresh = managerButton(app.t('common.refresh'), 'mini-btn', () => managerLoadAudit(false));
    const filter = app.createNode('div', { className: 'plugin-manager-filter-row', children: [select, refresh] });
    let list;
    if (!state.auditLogs.length) {
      list = managerEmpty(app.t('plugins.audit.empty'));
    } else {
      list = managerTable([
        app.t('plugins.manager.createdAt'),
        app.t('plugins.manager.plugin'),
        app.t('plugins.audit.operation'),
        app.t('plugins.audit.actor'),
        app.t('plugins.audit.outcome'),
        app.t('plugins.audit.details')
      ], state.auditLogs.map((entry) => {
        const details = managerAuditDetails(entry.details);
        return [
          app.createNode('span', { text: managerFormatDate(entry.created_at) }),
          app.createNode('code', { className: 'plugin-manager-mono', text: entry.plugin_id || app.t('plugins.audit.host') }),
          app.createNode('code', { className: 'plugin-manager-mono', text: entry.operation || '' }),
          app.createNode('span', { text: entry.actor || app.t('common.dash') }),
          app.createNode('span', {
            className: 'plugin-manager-outcome is-' + String(entry.outcome || '').toLowerCase(),
            text: entry.outcome || app.t('common.dash')
          }),
          app.createNode('code', { className: 'plugin-manager-mono', text: managerShortText(details, 150), title: details })
        ];
      }));
    }
    const loadOlder = state.auditHasMore
      ? managerButton(app.t('plugins.audit.loadOlder'), 'mini-btn', () => managerLoadAudit(true))
      : null;
    managerRender(app.createNode('div', {
      className: 'plugin-manager-stack',
      children: [filter, list, loadOlder ? app.createNode('div', { className: 'plugin-manager-actions', children: [loadOlder] }) : null].filter(Boolean)
    }));
  }

  async function managerLoadAudit(append) {
    const state = managerState();
    const requestID = managerNextRequest();
    const pluginID = state.auditPluginID || '';
    let path = '/api/plugin-audit?limit=' + auditPageSize;
    if (pluginID) path += '&plugin_id=' + encodeURIComponent(pluginID);
    if (append && state.auditLogs.length) path += '&before_id=' + encodeURIComponent(String(state.auditLogs[state.auditLogs.length - 1].id));
    managerSetHeader(app.t('plugins.audit.title'), app.t('plugins.audit.meta'));
    if (!append) managerRender(managerLoading());
    try {
      const response = await managerAPIRequest('GET', path);
      if (!managerRequestCurrent(requestID, 'audit')) return;
      const logs = Array.isArray(response && response.logs) ? response.logs : [];
      state.auditLogs = append ? state.auditLogs.concat(logs) : logs;
      state.auditHasMore = logs.length === auditPageSize;
      managerRenderAudit();
    } catch (error) {
      if (managerRequestCurrent(requestID, 'audit')) managerShowError(error, () => managerLoadAudit(!!append));
    }
  }

	function managerDeadLetterDetail(item) {
		return managerAuditDetails({
			delivery_id: item.delivery_id,
			subscription: item.subscription,
			topic: item.topic,
			source_plugin: item.source_plugin,
			target_plugin: item.target_plugin,
			resource: item.resource,
			schema_version: item.schema_version,
			payload: item.payload
		});
	}

	function managerRenderDeadLetters() {
		const state = managerState();
		managerSetHeader(app.t('plugins.deadLetters.title'), app.t('plugins.deadLetters.meta'));
		const select = app.createNode('select', { className: 'plugin-manager-filter' });
		select.appendChild(app.createNode('option', { text: app.t('plugins.deadLetters.allPlugins'), attrs: { value: '' } }));
		(app.state.plugins.data || []).filter((plugin) => plugin && !plugin.builtin && plugin.id).forEach((plugin) => {
			select.appendChild(app.createNode('option', { text: plugin.name ? plugin.name + ' / ' + plugin.id : plugin.id, attrs: { value: plugin.id } }));
		});
		select.value = state.deadLetterPluginID || '';
		select.addEventListener('change', () => {
			state.deadLetterPluginID = select.value || '';
			managerLoadDeadLetters(false);
		});
		const refresh = managerButton(app.t('common.refresh'), 'mini-btn', () => managerLoadDeadLetters(false), { disabled: !!state.busy });
		const filter = app.createNode('div', { className: 'plugin-manager-filter-row', children: [select, refresh] });
		let list;
		if (!state.deadLetters.length) {
			list = managerEmpty(app.t('plugins.deadLetters.empty'));
		} else {
			list = managerTable([
				app.t('plugins.manager.updatedAt'), app.t('plugins.manager.plugin'), app.t('plugins.deadLetters.topic'),
				app.t('plugins.deadLetters.source'), app.t('plugins.deadLetters.attempts'), app.t('plugins.error'), app.t('common.actions')
			], state.deadLetters.map((item) => {
				const detail = managerDeadLetterDetail(item);
				let retryButton;
				retryButton = managerButton(app.t('plugins.deadLetters.retry'), 'mini-btn', () => managerRetryDeadLetter(item, retryButton), {
					disabled: !!state.busy, title: detail
				});
				const discardButton = managerButton(app.t('plugins.deadLetters.discard'), 'mini-btn plugin-manager-danger-btn', () => managerDiscardDeadLetter(item), {
					disabled: !!state.busy, title: detail
				});
				return [
					app.createNode('span', { text: managerFormatDate(item.updated_at) }),
					app.createNode('code', { className: 'plugin-manager-mono', text: item.target_plugin || item.plugin_id || '' }),
					app.createNode('code', { className: 'plugin-manager-mono', text: item.topic || '', title: detail }),
					app.createNode('code', { className: 'plugin-manager-mono', text: item.source_plugin || app.t('plugins.audit.host') }),
					app.createNode('span', { text: String(Number(item.attempts || 0)) + ' / ' + String(Number(item.max_attempts || 0)) }),
					app.createNode('span', { text: managerShortText(item.last_error || '', 96), title: item.last_error || '' }),
					app.createNode('div', { className: 'plugin-manager-inline-actions', children: [retryButton, discardButton] })
				];
			}));
		}
		const loadOlder = state.deadLetterHasMore
			? managerButton(app.t('plugins.deadLetters.loadOlder'), 'mini-btn', () => managerLoadDeadLetters(true), { disabled: !!state.busy })
			: null;
		managerRender(app.createNode('div', {
			className: 'plugin-manager-stack',
			children: [filter, list, loadOlder ? app.createNode('div', { className: 'plugin-manager-actions', children: [loadOlder] }) : null].filter(Boolean)
		}));
	}

	async function managerLoadDeadLetters(append) {
		const state = managerState();
		const requestID = managerNextRequest();
		let path = '/api/plugin-event-dead-letters?limit=' + deadLetterPageSize;
		if (state.deadLetterPluginID) path += '&plugin_id=' + encodeURIComponent(state.deadLetterPluginID);
		if (append && state.deadLetters.length) path += '&before_id=' + encodeURIComponent(String(state.deadLetters[state.deadLetters.length - 1].id));
		managerSetHeader(app.t('plugins.deadLetters.title'), app.t('plugins.deadLetters.meta'));
		if (!append) managerRender(managerLoading());
		try {
			const response = await managerAPIRequest('GET', path);
			if (!managerRequestCurrent(requestID, 'dead-letters')) return;
			const items = Array.isArray(response) ? response : [];
			state.deadLetters = append ? state.deadLetters.concat(items) : items;
			state.deadLetterHasMore = items.length === deadLetterPageSize;
			managerRenderDeadLetters();
		} catch (error) {
			if (managerRequestCurrent(requestID, 'dead-letters')) managerShowError(error, () => managerLoadDeadLetters(!!append));
		}
	}

	async function managerRetryDeadLetter(item, button) {
		const state = managerState();
		if (state.busy || !item) return;
		state.busy = true;
		managerRenderNav();
		managerSetButtonBusy(button, true, app.t('plugins.deadLetters.retrying'), app.t('plugins.deadLetters.retry'));
		try {
			await managerAPIRequest('POST', '/api/plugin-event-dead-letters/retry', { plugin_id: item.target_plugin || item.plugin_id, delivery_id: item.delivery_id });
			app.notify('success', app.t('plugins.deadLetters.retried'));
			await managerLoadDeadLetters(false);
		} catch (error) {
			app.notify('error', app.t('plugins.deadLetters.retryFailed', { message: managerErrorText(error) }));
		} finally {
			state.busy = false;
			managerRenderNav();
		}
	}

	async function managerDiscardDeadLetter(item) {
		if (!item) return;
		const confirmed = await app.confirmAction({
			title: app.t('plugins.deadLetters.discardTitle'),
			message: app.t('plugins.deadLetters.discardConfirm'),
			confirmText: app.t('plugins.deadLetters.discard'),
			danger: true
		});
		if (!confirmed) return;
		const state = managerState();
		state.busy = true;
		managerRenderNav();
		try {
			await managerAPIRequest('POST', '/api/plugin-event-dead-letters/discard', { plugin_id: item.target_plugin || item.plugin_id, delivery_id: item.delivery_id });
			app.notify('success', app.t('plugins.deadLetters.discarded'));
			await managerLoadDeadLetters(false);
		} catch (error) {
			app.notify('error', app.t('plugins.deadLetters.discardFailed', { message: managerErrorText(error) }));
		} finally {
			state.busy = false;
			managerRenderNav();
		}
	}

  function managerRenderSecrets() {
    const state = managerState();
    const secrets = state.secrets || {};
    managerSetHeader(app.t('plugins.secrets.title'), app.t('plugins.secrets.meta'));
    const facts = managerFacts([
      { label: app.t('plugins.secrets.available'), value: secrets.available ? app.t('common.yes') : app.t('common.no') },
      { label: app.t('plugins.secrets.persistent'), value: secrets.persistent ? app.t('common.yes') : app.t('common.no') },
      { label: app.t('plugins.secrets.activeKey'), value: secrets.active_key || app.t('common.dash'), mono: true },
      { label: app.t('plugins.secrets.keyCount'), value: String(Number(secrets.key_count || 0)) }
    ]);
    const children = [facts];
    if (!secrets.available) children.push(managerNotice(app.t('plugins.secrets.unavailable'), 'danger'));
    else if (!secrets.persistent) children.push(managerNotice(app.t('plugins.secrets.ephemeral'), 'warning'));
    else children.push(managerNotice(app.t('plugins.secrets.rotateHint')));
    const rotate = managerButton(app.t('plugins.secrets.rotate'), '', () => app.rotatePluginSecrets(rotate), {
      disabled: !secrets.available || !secrets.persistent || !!state.busy
    });
    children.push(app.createNode('div', { className: 'plugin-manager-actions', children: [rotate] }));
    managerRender(app.createNode('div', { className: 'plugin-manager-stack', children }));
  }

  async function managerLoadSecrets() {
    const requestID = managerNextRequest();
    managerSetHeader(app.t('plugins.secrets.title'), app.t('plugins.secrets.meta'));
    managerRender(managerLoading());
    try {
      const secrets = await managerAPIRequest('GET', '/api/plugin-secrets');
      if (!managerRequestCurrent(requestID, 'secrets')) return;
      managerState().secrets = secrets || {};
      managerRenderSecrets();
    } catch (error) {
      if (managerRequestCurrent(requestID, 'secrets')) managerShowError(error, managerLoadSecrets);
    }
  }

  app.rotatePluginSecrets = async function rotatePluginSecrets(button) {
    const state = managerState();
    if (state.busy) return null;
    const confirmed = await app.confirmAction({
      title: app.t('plugins.secrets.rotateTitle'),
      message: app.t('plugins.secrets.rotateConfirm'),
      confirmText: app.t('plugins.secrets.rotate'),
      danger: false
    });
    if (!confirmed) return null;
    state.busy = true;
    managerRenderNav();
    managerSetButtonBusy(button, true, app.t('plugins.secrets.rotating'), app.t('plugins.secrets.rotate'));
    try {
      const result = await managerAPIRequest('POST', '/api/plugin-secrets', {});
      state.secrets = Object.assign({}, state.secrets || {}, result || {}, { available: true, persistent: true });
      managerRenderSecrets();
      app.notify('success', app.t('plugins.secrets.rotated'));
      return result;
    } catch (error) {
      app.notify('error', app.t('plugins.secrets.rotateFailed', { message: managerErrorText(error) }));
      return null;
    } finally {
      state.busy = false;
      managerRenderNav();
      managerSetButtonBusy(button, false, app.t('plugins.secrets.rotating'), app.t('plugins.secrets.rotate'));
      if (state.open && state.view === 'secrets') managerRenderSecrets();
    }
  };

  function managerRuntimeStatus(plugin) {
    const runtime = plugin && plugin.runtime || {};
    return [plugin && plugin.status, runtime.mode].filter(Boolean).join(' / ') || app.t('common.dash');
  }

	function managerRenderProbation(probation, group) {
    if (!probation) return null;
    const pending = !!probation.pending;
    const status = pending ? app.t('plugins.probation.pending') : app.t('plugins.probation.observing');
    const notice = pending
      ? app.t('plugins.probation.pendingMeta')
      : app.t('plugins.probation.observingMeta', { expires: managerFormatDate(probation.expires_at) });
    const facts = managerFacts([
      { label: app.t('common.status'), value: status },
      { label: app.t('plugins.version'), value: probation.version || app.t('common.dash') },
      { label: app.t('plugins.probation.startedAt'), value: managerFormatDate(probation.started_at) },
      { label: app.t('plugins.probation.expiresAt'), value: managerFormatDate(probation.expires_at) },
      { label: app.t('plugins.probation.fallback'), value: probation.previous_history_id || app.t('plugins.probation.disableFallback'), mono: !!probation.previous_history_id },
	  { label: app.t('plugins.probation.group'), value: probation.group_id || '', mono: !!probation.group_id },
      { label: app.t('plugins.probation.restarts'), value: String(Number(probation.unclean_starts || 0)) },
      { label: app.t('plugins.probation.recoveryAttempts'), value: String(Number(probation.recovery_attempts || 0)) },
      { label: app.t('plugins.probation.nextRecovery'), value: managerFormatDate(probation.next_recovery_at) },
      { label: app.t('plugins.probation.lastFailure'), value: probation.last_failure || '', title: probation.last_failure || '' }
    ]);
	const children = [managerNotice(notice, pending ? 'warning' : ''), facts];
	if (group && Array.isArray(group.members) && group.members.length) {
	  children.push(managerNotice(app.t('plugins.probation.groupMeta', { count: group.members.length }), 'warning'));
	  children.push(managerList(group.members.map((member) => [member.plugin_id, member.version, member.operation].filter(Boolean).join(' / '))));
	}
	return managerSection(app.t('plugins.probation.title'), children);
  }

  function managerRenderPluginOverview() {
    const state = managerState();
    const plugin = managerPlugin(state.pluginID);
    if (!plugin) {
      managerShowError(new Error(app.t('plugins.manager.pluginMissing')));
      return;
    }
    const runtime = plugin.runtime || {};
    const health = runtime.control_health || {};
    const worker = runtime.worker_queue || {};
    const eventBus = runtime.event_bus || {};
	const operationState = runtime.operations || null;
	const operationDetail = operationState ? Object.keys(operationState.by_status || {}).sort().map((status) => {
	  return status + ': ' + String(Number(operationState.by_status[status] || 0));
	}).concat([
	  app.t('plugins.manager.resumable') + ': ' + String(Number(operationState.resumable || 0)),
	  app.formatBytes(Number(operationState.bytes || 0))
	]).join(' | ') : '';
    const leases = Array.isArray(runtime.leases) ? runtime.leases : [];
    const leaseDetail = leases.map((item) => [item.type, item.key].filter(Boolean).join(': ')).join(' | ');
    const isolation = runtime.isolation || null;
    const isolationDetail = isolation ? [
      isolation.platform,
      Array.isArray(isolation.pids) && isolation.pids.length ? 'PID ' + isolation.pids.join(', ') : '',
      isolation.restart_backoff_until ? app.t('plugins.manager.backoffUntil') + ': ' + isolation.restart_backoff_until : '',
      isolation.last_error
    ].filter(Boolean).join(' | ') : '';
    managerSetHeader(plugin.name || plugin.id, [plugin.id, plugin.version].filter(Boolean).join(' / '));
    const summaryFacts = managerFacts([
      { label: app.t('common.status'), value: managerRuntimeStatus(plugin) },
      { label: app.t('plugins.version'), value: plugin.version || app.t('common.dash') },
      { label: app.t('plugins.stability'), value: plugin.stability || app.t('common.dash') },
      { label: app.t('plugins.manager.health'), value: health.status || app.t('common.dash') },
      { label: app.t('plugins.error'), value: plugin.error || runtime.error || '' },
      { label: app.t('plugins.detail.reason'), value: runtime.reason || '' }
    ]);
    const technicalFacts = managerFacts([
      { label: 'ID', value: plugin.id, mono: true },
      { label: app.t('plugins.kind'), value: plugin.kind || app.t('common.dash') },
      { label: app.t('plugins.source'), value: plugin.source || app.t('common.dash'), mono: true },
      { label: app.t('plugins.runtime.attachments'), value: String(Number(runtime.attachment_count || 0)) },
      { label: app.t('plugins.manager.calls'), value: String(Number(health.calls || 0)) },
      { label: app.t('plugins.manager.failures'), value: String(Number(health.failures || 0)) },
      { label: app.t('plugins.manager.openCircuits'), value: String(Number(health.open_circuits || 0)) },
      { label: app.t('plugins.manager.logs'), value: String(Number(health.log_entries || 0)) + ' / ' + app.t('plugins.manager.dropped') + ' ' + String(Number(health.dropped_logs || 0)) },
      { label: app.t('plugins.manager.workerQueue'), value: String(Number(worker.pending_requests || 0)) + ' / ' + String(Number(worker.request_limit || 0)) },
      { label: app.t('plugins.manager.events'), value: String(Number(eventBus.delivered || 0)) + ' / ' + app.t('plugins.manager.dropped') + ' ' + String(Number(eventBus.dropped || 0)) },
	  operationState ? { label: app.t('plugins.manager.operations'), value: String(Number(operationState.total || 0)) + ' / ' + app.t('plugins.manager.resumable') + ' ' + String(Number(operationState.resumable || 0)), title: operationDetail } : null,
      { label: app.t('plugins.manager.leases'), value: String(leases.length), title: leaseDetail },
      isolation ? { label: app.t('plugins.manager.isolation'), value: isolation.enabled ? app.t('common.yes') : app.t('common.no'), title: isolationDetail } : null,
      isolation ? { label: app.t('plugins.manager.hostProcesses'), value: String(Number(isolation.process_count || 0)) + ' / ' + app.t('plugins.manager.restarts') + ' ' + String(Number(isolation.restart_count || 0)), title: isolationDetail } : null,
      isolation ? { label: app.t('plugins.manager.hostMemory'), value: app.formatBytes(Number(isolation.rss_bytes || 0)), title: isolationDetail } : null
    ]);
    managerRender(app.createNode('div', {
      className: 'plugin-manager-stack',
	  children: [
        managerSection(app.t('plugins.manager.overview'), [summaryFacts]),
        managerRenderProbation(state.probation, state.probationGroup),
        managerDisclosure(app.t('plugins.manager.technicalDetails'), [technicalFacts])
      ].filter(Boolean)
    }));
  }

  async function managerLoadPluginOverview(pluginID) {
    const state = managerState();
    const requestID = managerNextRequest();
    managerRender(managerLoading());
    try {
      const probations = await managerAPIRequest('GET', '/api/plugin-packages/probations?plugin_id=' + encodeURIComponent(pluginID));
      if (!managerRequestCurrent(requestID, 'plugin', pluginID, 'overview')) return;
      state.probation = Array.isArray(probations) && probations.length ? probations[0] : null;
	  state.probationGroup = null;
	  if (state.probation && state.probation.group_id) {
		const groups = await managerAPIRequest('GET', '/api/plugin-packages/probation-groups?group_id=' + encodeURIComponent(state.probation.group_id));
		if (!managerRequestCurrent(requestID, 'plugin', pluginID, 'overview')) return;
		state.probationGroup = Array.isArray(groups) && groups.length ? groups[0] : null;
	  }
      managerRenderPluginOverview();
      managerFocusInitial();
    } catch (error) {
      if (managerRequestCurrent(requestID, 'plugin', pluginID, 'overview')) managerShowError(error, () => managerLoadPluginOverview(pluginID));
    }
  }

  function managerRenderPluginHistory() {
    const state = managerState();
    const plugin = managerPlugin(state.pluginID);
    managerSetHeader(plugin && (plugin.name || plugin.id) || state.pluginID, app.t('plugins.history.meta'));
    if (!state.history.length) {
      managerRender(managerEmpty(app.t('plugins.history.empty')));
      return;
    }
    const rows = state.history.map((entry) => [
      app.createNode('span', { text: entry.version || app.t('common.dash') }),
      app.createNode('span', { text: entry.reason || app.t('common.dash') }),
      app.createNode('span', { text: managerFormatDate(entry.created_at) }),
      app.createNode('code', { className: 'plugin-manager-mono', text: managerShortText(entry.archive_sha256 || entry.source_fingerprint, 24), title: entry.archive_sha256 || entry.source_fingerprint || '' })
    ]);
    managerRender(managerTable([
      app.t('plugins.version'),
      app.t('plugins.history.reason'),
      app.t('plugins.manager.createdAt'),
      app.t('plugins.history.fingerprint')
    ], rows));
  }

  async function managerLoadPluginHistory(pluginID) {
    const state = managerState();
    const requestID = managerNextRequest();
    managerRender(managerLoading());
    try {
      const history = await managerAPIRequest('GET', '/api/plugin-packages/history?plugin_id=' + encodeURIComponent(pluginID));
      if (!managerRequestCurrent(requestID, 'plugin', pluginID, 'history')) return;
      state.history = Array.isArray(history) ? history : [];
      managerRenderPluginHistory();
    } catch (error) {
      if (managerRequestCurrent(requestID, 'plugin', pluginID, 'history')) managerShowError(error, () => managerLoadPluginHistory(pluginID));
    }
  }

  function managerRenderPluginLogs() {
    const state = managerState();
    const plugin = managerPlugin(state.pluginID);
    const response = state.logs || { logs: [], state: {} };
    const logs = Array.isArray(response.logs) ? response.logs : [];
    managerSetHeader(plugin && (plugin.name || plugin.id) || state.pluginID, app.t('plugins.logs.meta', {
      entries: Number(response.state && response.state.entries || 0),
      dropped: Number(response.state && response.state.dropped || 0)
    }));
    const select = app.createNode('select', { className: 'plugin-manager-filter' });
    [
      ['', app.t('plugins.logs.allLevels')],
      ['debug', 'DEBUG'],
      ['info', 'INFO'],
      ['warn', 'WARN'],
      ['error', 'ERROR']
    ].forEach((item) => select.appendChild(app.createNode('option', { text: item[1], attrs: { value: item[0] } })));
    select.value = state.logLevel || '';
    select.addEventListener('change', () => {
      state.logLevel = select.value || '';
      managerLoadPluginLogs(state.pluginID);
    });
    const refresh = managerButton(app.t('common.refresh'), 'mini-btn', () => managerLoadPluginLogs(state.pluginID));
    const filter = app.createNode('div', { className: 'plugin-manager-filter-row', children: [select, refresh] });
    let content = managerEmpty(app.t('plugins.logs.empty'));
    if (logs.length) {
      content = managerTable([
        app.t('plugins.manager.createdAt'),
        app.t('plugins.logs.level'),
        app.t('plugins.logs.event'),
        app.t('plugins.logs.worker'),
        app.t('plugins.logs.message'),
        app.t('plugins.logs.fields')
      ], logs.map((entry) => {
        const fields = managerAuditDetails(entry.fields || {});
        return [
          app.createNode('span', { text: managerFormatDate(entry.created_at) }),
          app.createNode('span', { className: 'plugin-manager-log-level is-' + String(entry.level || 'info'), text: String(entry.level || 'info').toUpperCase() }),
          app.createNode('code', { className: 'plugin-manager-mono', text: entry.event || app.t('common.dash') }),
          app.createNode('code', { className: 'plugin-manager-mono', text: entry.worker || app.t('common.dash') }),
          app.createNode('span', { text: entry.message || '' }),
          app.createNode('code', { className: 'plugin-manager-mono', text: managerShortText(fields, 120), title: fields })
        ];
      }));
    }
    managerRender(app.createNode('div', { className: 'plugin-manager-stack', children: [filter, content] }));
  }

  async function managerLoadPluginLogs(pluginID) {
    const state = managerState();
    const requestID = managerNextRequest();
    let path = '/api/plugins/' + encodeURIComponent(pluginID) + '/logs?limit=200';
    if (state.logLevel) path += '&level=' + encodeURIComponent(state.logLevel);
    managerRender(managerLoading());
    try {
      const logs = await managerAPIRequest('GET', path);
      if (!managerRequestCurrent(requestID, 'plugin', pluginID, 'logs')) return;
      state.logs = logs || { logs: [], state: {} };
      managerRenderPluginLogs();
    } catch (error) {
      if (managerRequestCurrent(requestID, 'plugin', pluginID, 'logs')) managerShowError(error, () => managerLoadPluginLogs(pluginID));
    }
  }

  app.openPluginManager = function openPluginManager(view, options) {
    const state = managerState();
    const opts = options || {};
    managerNextRequest();
    managerOpenShell();
    state.view = String(view || 'advanced');
    state.pluginID = state.view === 'plugin' ? String(opts.pluginID || state.pluginID || '').trim() : '';
    state.tab = state.view === 'plugin' ? String(opts.tab || 'overview') : '';
    state.busy = false;
    managerRenderNav();
    // The entry that was clicked is gone with the overview.
    const back = managerAdvancedPages.has(state.view) && app.el.pluginManagerNav && app.el.pluginManagerNav.firstChild;
    if (back && typeof back.focus === 'function') back.focus();
    if (state.view === 'audit') {
      state.auditLogs = [];
      state.auditHasMore = false;
      managerLoadAudit(false);
      return;
    }
	if (state.view === 'dead-letters') {
		state.deadLetters = [];
		state.deadLetterHasMore = false;
		managerLoadDeadLetters(false);
		return;
	}
    if (state.view === 'secrets') {
      managerLoadSecrets();
      return;
    }
    if (state.view === 'plugin') {
      if (!state.pluginID) {
        managerShowError(new Error(app.t('plugins.manager.pluginMissing')));
        return;
      }
      if (state.tab === 'history') {
        managerLoadPluginHistory(state.pluginID);
        return;
      }
      if (state.tab === 'logs') {
        managerLoadPluginLogs(state.pluginID);
        return;
      }
      managerLoadPluginOverview(state.pluginID);
      return;
    }
    state.view = 'advanced';
    managerRenderNav();
    managerRenderAdvanced(opts.from);
  };

  app.closePluginManager = function closePluginManager(force) {
    const state = managerState();
    if (state.busy && !force) return false;
    state.open = false;
    state.requestID += 1;
    if (app.el.pluginManagerModal) {
      app.el.pluginManagerModal.classList.remove('active');
      app.el.pluginManagerModal.setAttribute('aria-hidden', 'true');
    }
    if (managerFocusReturn && typeof managerFocusReturn.focus === 'function') managerFocusReturn.focus();
    managerFocusReturn = null;
    return true;
  };

  function managerFocusableElements() {
    const modal = app.el.pluginManagerModal;
    if (!modal || !modal.querySelectorAll) return [];
    return Array.from(modal.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'))
      .filter((node) => !node.hidden);
  }

  function managerHandleKeydown(event) {
    const state = managerState();
    if (!state.open) return;
    if (app.el.confirmModal && app.el.confirmModal.classList.contains('active')) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      app.closePluginManager();
      return;
    }
    if (event.key !== 'Tab') return;
    const focusable = managerFocusableElements();
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  if (app.el.managePluginsAdvancedBtn) app.el.managePluginsAdvancedBtn.addEventListener('click', () => app.openPluginManager('advanced'));
  if (app.el.closePluginManagerBtn) app.el.closePluginManagerBtn.addEventListener('click', () => app.closePluginManager());
  if (app.el.pluginManagerModal) {
    app.el.pluginManagerModal.addEventListener('click', (event) => {
      if (event.target === app.el.pluginManagerModal) app.closePluginManager();
    });
  }
  document.addEventListener('keydown', managerHandleKeydown);

  app.showTokenModal = (function wrapPluginManagerTokenModal(original) {
    return function showTokenModalWithoutPluginOverlay() {
      if (managerState().open) app.closePluginManager(true);
      if (typeof original === 'function') return original.apply(app, arguments);
    };
  })(app.showTokenModal);

  app.refreshLocalizedUI = (function wrapPluginManagerLocalizedUI(original) {
    return function refreshLocalizedUIWithPluginManager() {
      if (typeof original === 'function') original();
      const state = managerState();
      if (!state.open) return;
      managerRenderNav();
      if (state.view === 'advanced') managerRenderAdvanced();
      else if (state.view === 'audit') managerRenderAudit();
	  else if (state.view === 'dead-letters') managerRenderDeadLetters();
      else if (state.view === 'secrets') managerRenderSecrets();
      else if (state.view === 'plugin' && state.tab === 'history') managerRenderPluginHistory();
      else if (state.view === 'plugin' && state.tab === 'logs') managerRenderPluginLogs();
      else if (state.view === 'plugin') managerRenderPluginOverview();
    };
  })(app.refreshLocalizedUI);

  if (app.__enablePluginTests) {
    app.__pluginManagerLoadAuditForTest = managerLoadAudit;
	app.__pluginManagerLoadDeadLettersForTest = managerLoadDeadLetters;
    app.__pluginManagerLoadSecretsForTest = managerLoadSecrets;
    app.__pluginManagerLoadHistoryForTest = managerLoadPluginHistory;
    app.__pluginManagerLoadLogsForTest = managerLoadPluginLogs;
    app.__pluginManagerLoadOverviewForTest = managerLoadPluginOverview;
  }
})();
