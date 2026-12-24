(function () {
  'use strict';

  // The Settings page, one sub-tab at a time: config.json (General & access,
  // Dataplane & kernel, Plugins), the read-only API keys, the panel's certificate, full
  // backups and restores, and the version with its maintenance commands.
  // Diagnostics only looks; what changes the installation itself is here.
  // Settings are drafted on the page and saved together; those that need a
  // restart say so, and the page can ask for it.
  const app = window.VeerApp;
  if (!app) return;

  const ICON_COPY = 'M9 9h10a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V10a1 1 0 0 1 1-1Z M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1';
  const ICON_CHECK = 'M5 12.5l4.5 4.5L19 7.5';
  const ICON_LOCK = 'M7 11h10a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1Z M8.5 11V8a3.5 3.5 0 0 1 7 0v3 M12 14.5v2';
  const BOOTSTRAP = 'bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)';
  const PEM_MAX_BYTES = 256 * 1024;
  const RESTART_POLL_MS = 1500;
  const RESTART_SLOW_MS = 45000;

  const st = app.state.settings = {
    section: 'general',
    system: null,
    certificate: null,
    backup: null,
    config: null,
    'read-only-keys': null,
    draft: {},
    fieldErrors: {},
    customBind: false,
    errors: {},
    includeSecrets: false,
    panelAccess: false,
    busy: '',
    progress: -1,
    certificateChanged: false
  };

  const t = (key, params) => app.t('settings.' + key, params);
  const readOnly = () => app.state.readOnly === true;

  function h(tag, options, children) {
    const opts = typeof options === 'string' ? { className: options } : Object.assign({}, options);
    opts.children = children;
    return app.createNode(tag, opts);
  }

  // ---- requests ----

  function call(method, path, body) {
    return app.apiCall(method, '/api/settings/' + path, body);
  }

  function panelUrl(https, host, port) {
    const bracketed = host.includes(':') && !host.startsWith('[');
    return (https ? 'https://' : 'http://') + (bracketed ? '[' + host + ']' : host) + ':' + port;
  }

  // What went wrong, in the panel's language where the server sent a code
  // the page knows.
  function failure(error) {
    const code = error && error.payload && error.payload.code;
    const message = error && error.message ? error.message : String(error);
    const key = 'settings.error.' + code;
    const field = error && error.payload && error.payload.field;
    const text = code ? app.t(key, { message, field: field ? t('cfg.' + field) : '' }) : key;
    return text === key ? message : text;
  }

  function reportFailure(error) {
    if (error && error.message === 'unauthorized') return;
    app.notify('error', failure(error));
  }

  // One action at a time; the page shows which. Resolves to undefined when
  // the action failed (and said so).
  async function run(name, task) {
    if (st.busy) return undefined;
    st.busy = name;
    render();
    try {
      return await task();
    } catch (error) {
      reportFailure(error);
      return undefined;
    } finally {
      st.busy = '';
      st.progress = -1;
      render();
    }
  }

  // What the page reads, each part from /api/settings/<part>.
  const PARTS = ['system', 'certificate', 'backup', 'config', 'read-only-keys'];

  async function load(part) {
    const before = JSON.stringify([st[part], st.errors[part]]);
    try {
      st[part] = await call('GET', part);
      delete st.errors[part];
    } catch (error) {
      if (error.message === 'unauthorized') return;
      st.errors[part] = failure(error);
      // None of the keys works then: no list that says they do.
      if (part === 'read-only-keys' && error.payload && error.payload.code === 'keys_unusable') st[part] = null;
    }
    // While a restore waits this is read every 5 s: no news, no new buttons.
    if (JSON.stringify([st[part], st.errors[part]]) !== before) render();
  }

  // The page changes only when someone does something here, so the 5 s
  // refresh reads it again only after a failure or while a restore waits.
  app.loadSettings = function loadSettings() {
    const settled = PARTS.every((part) => st[part]) && !Object.keys(st.errors).length;
    if (app.state.pollRequestContext && (st.busy || (settled && !st.backup.pending))) return Promise.resolve();
    render();
    return Promise.all(PARTS.map(load)).then(() => app.markDataFresh());
  };

  // ---- small parts ----

  app.copyText = async function copyText(value) {
    try {
      if (window.isSecureContext && navigator.clipboard) {
        await navigator.clipboard.writeText(value);
        return true;
      }
    } catch (_) {
      // Refused: the old way below.
    }
    const back = document.activeElement;
    const area = h('textarea', { className: 'settings-copy-source', attrs: { readonly: true, 'aria-hidden': 'true', tabindex: '-1' } });
    area.value = value;
    document.body.appendChild(area);
    area.select();
    let done = false;
    try {
      done = document.execCommand('copy');
    } catch (_) {
      done = false;
    }
    area.remove();
    if (back && typeof back.focus === 'function') back.focus();
    return done;
  };

  function copyButton(value, label) {
    const button = h('button', { className: 'icon-button settings-copy', attrs: { type: 'button', 'aria-label': label, title: label } }, app.icon(ICON_COPY));
    let timer = 0;
    // A redraw keeps the button on the page and hands it this handler: the
    // handlers below act on the element they run on, not on the one built here.
    button.onclick = async (event) => {
      const button = event.currentTarget;
      if (!(await app.copyText(value))) {
        app.notify('error', t('copy.failed'));
        return;
      }
      button.replaceChildren(app.icon(ICON_CHECK));
      button.classList.add('is-done');
      button.setAttribute('aria-label', t('copy.done'));
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        button.replaceChildren(app.icon(ICON_COPY));
        button.classList.remove('is-done');
        button.setAttribute('aria-label', label);
      }, 1600);
    };
    return button;
  }

  function codeLine(command, label) {
    return h('div', 'settings-code', [h('code', {}, command), copyButton(command, label)]);
  }

  function button(id, label, onClick, options) {
    const opts = options || {};
    const item = h('button', { className: (opts.primary ? 'primary-button' : 'mini-btn') + (opts.danger ? ' mini-btn-danger' : ''), attrs: { type: 'button', id } }, label);
    if (opts.busy) item.classList.add('is-busy');
    if (opts.changes && readOnly()) {
      item.disabled = true;
      item.title = t('readOnly.action');
    } else if (opts.disabled || st.busy) {
      item.disabled = true;
    }
    item.onclick = onClick;
    return item;
  }

  // The "?" of the plugin pages: what it says shows on hover, focus or a tap.
  // Its name is that text, so a control can name it (`id`) as its description.
  function tip(text, id) {
    const item = h('button', { className: 'veer-tip', attrs: Object.assign({ type: 'button', 'aria-label': text, 'aria-expanded': 'false' }, id ? { id } : {}) }, '?');
    app.bindFloatingDetailTooltip(item, () => h('p', 'popover-tip', text));
    return item;
  }

  function check(id, checked, label, hint, onChange, options) {
    const opts = options || {};
    const input = h('input', { attrs: { type: 'checkbox', id, 'aria-describedby': id + 'Hint' } });
    input.checked = checked;
    input.disabled = !!st.busy || (opts.changes && readOnly());
    input.onchange = (event) => onChange(event.currentTarget.checked);
    return h('div', 'settings-check', [
      input,
      h('div', 'settings-text', [h('label', { attrs: { for: id } }, label), h('p', { attrs: { id: id + 'Hint' } }, hint)])
    ]);
  }

  // A line of a card: what it is about on the left, what to do on the right.
  function line(title, hint, action) {
    return h('div', 'settings-line', [
      h('div', 'settings-text', [h('h3', {}, title), hint ? h('p', {}, hint) : null]),
      action ? h('div', 'settings-line-action', action) : null
    ]);
  }

  function block(children) { return h('div', 'settings-block', children); }

  // The name of a part of a card, what it is about beside it.
  function subhead(title, hint) {
    return h('div', 'settings-subhead', [h('h3', {}, title), hint ? h('p', {}, hint) : null]);
  }

  // Two blocks side by side on a desktop, one under the other elsewhere.
  function columns(left, right) { return h('div', 'settings-columns', [left, right]); }

  function note(tone, children, action) {
    return h('div', { className: 'settings-note is-' + tone }, [h('div', 'settings-note-text', children), action || null]);
  }

  function state(tone, text) { return h('span', 'popover-state is-' + tone, text); }

  // Label and value rows, two to a line on a desktop when `paired`; a long
  // value takes the whole line there, and one of its own on a phone.
  function facts(rows, paired) {
    return h('dl', 'settings-facts' + (paired ? ' is-paired' : ''), rows.filter(Boolean).map(([label, value, long]) =>
      h('div', 'settings-fact' + (long ? ' is-long' : ''), [h('dt', {}, label), h('dd', {}, value)])));
  }

  function mono(text) { return h('span', 'mono', text); }

  function when(value, options) {
    const date = new Date(value);
    if (!value || Number.isNaN(date.getTime())) return app.t('common.dash');
    return date.toLocaleString(app.state.locale, options || { dateStyle: 'medium', timeStyle: 'short' });
  }

  function day(value) { return when(value, { dateStyle: 'medium' }); }

  // 32 bytes as two halves of two groups: one, two or four even lines.
  function fingerprint(sha256) {
    const bytes = String(sha256 || '').split(':');
    const group = (from) => h('span', {}, bytes.slice(from, from + 8).join(':') + (from + 8 < bytes.length ? ':' : ''));
    return h('span', { className: 'settings-fingerprint mono', attrs: { title: sha256 } }, [0, 16].map((from) => h('span', {}, [group(from), group(from + 8)])));
  }

  // ---- dialogs ----

  let dialogs = 0;

  // A dialog drawn like the confirm dialog, with content of its own.
  // `closed` resolves to what close() was given.
  function openDialog(options) {
    const id = 'settingsDialog' + (++dialogs);
    const back = document.activeElement;
    const actions = h('div', 'confirm-actions');
    const form = h('form', {
      className: 'modal-content confirm-dialog settings-dialog' + (options.wide ? ' is-wide' : ''),
      attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': id + 'Title', novalidate: true, tabindex: '-1' }
    }, [h('h2', { attrs: { id: id + 'Title' } }, options.title), h('div', 'settings-dialog-body', options.body), actions]);
    const modal = h('div', { className: 'modal active settings-modal', attrs: { id: options.id } }, form);
    let resolve;
    const dialog = {
      form,
      title: form.querySelector('h2'),
      body: form.querySelector('.settings-dialog-body'),
      closed: new Promise((done) => { resolve = done; }),
      setActions(items) { actions.replaceChildren(...items); actions.hidden = !items.length; },
      close(value) {
        if (!modal.isConnected) return;
        modal.remove();
        const target = back && back.isConnected ? back : back && back.id ? document.getElementById(back.id) : null;
        if (target) target.focus();
        resolve(value);
      }
    };
    const dismissible = () => options.dismissible !== false && !dialog.locked;
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      if (options.submit) options.submit(dialog);
    });
    modal.addEventListener('pointerdown', (event) => { if (event.target === modal && dismissible()) dialog.close(); });
    modal.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        event.stopPropagation();
        if (dismissible()) dialog.close();
      }
      if (event.key !== 'Tab') return;
      const items = Array.from(form.querySelectorAll('button, input, textarea, select, a[href]')).filter((item) => !item.disabled && item.offsetParent);
      if (!items.length) { event.preventDefault(); return; }
      const edge = event.shiftKey ? items[0] : items[items.length - 1];
      if (document.activeElement !== edge && form.contains(document.activeElement) && document.activeElement !== form) return;
      event.preventDefault();
      (event.shiftKey ? items[items.length - 1] : items[0]).focus();
    });
    document.body.appendChild(modal);
    if (options.open) options.open(dialog);
    const first = form.querySelector('input:not([type="file"]), textarea') || form;
    first.focus();
    return dialog;
  }

  function dialogButton(label, onClick, options) {
    const opts = options || {};
    const item = h('button', { className: opts.cancel ? 'btn-cancel' : opts.danger ? 'is-danger' : '', attrs: { type: opts.submit ? 'submit' : 'button' } }, label);
    if (onClick) item.addEventListener('click', onClick);
    return item;
  }

  function errorLine() { return h('p', { className: 'settings-dialog-error', attrs: { role: 'alert', hidden: true } }); }

  function setError(line, text) {
    line.textContent = text || '';
    line.hidden = !text;
  }

  // ---- backups ----

  // The browser saves what the address answers; the session cookie goes
  // with it.
  function saveFile(url, name) {
    const link = h('a', { attrs: { href: url, download: name, hidden: true } });
    document.body.appendChild(link);
    link.click();
    link.remove();
  }

  async function exportBackup() {
    const secrets = st.includeSecrets;
    const made = await run('export', () => call('POST', 'backup/export', { include_secrets: secrets }));
    if (!made) return;
    saveFile(made.url, made.name);
    app.notify('success', t('export.done', { name: made.name, size: app.formatBytes(made.bytes) }));
  }

  function sendBackup(file) {
    return new Promise((resolve, reject) => {
      const request = new XMLHttpRequest();
      request.open('POST', '/api/settings/backup/upload?name=' + encodeURIComponent(file.name));
      const headers = app.authHeaders('POST', { 'Content-Type': 'application/gzip' });
      Object.keys(headers).forEach((name) => request.setRequestHeader(name, headers[name]));
      request.upload.addEventListener('progress', (event) => {
        const progress = event.lengthComputable && event.total ? Math.floor((event.loaded / event.total) * 100) : -1;
        if (progress === st.progress) return;
        st.progress = progress;
        const label = document.getElementById('settingsChooseBackup');
        if (label) label.textContent = uploadLabel();
      });
      request.addEventListener('load', () => {
        let payload = {};
        try {
          payload = JSON.parse(request.responseText);
        } catch (_) {
          payload = {};
        }
        if (request.status === 401) {
          app.handleUnauthorized({ headers: { get: (name) => request.getResponseHeader(name) } });
          reject(new Error('unauthorized'));
          return;
        }
        if (request.getResponseHeader('X-Veer-Read-Only') === '1') app.setReadOnly(true);
        if (request.status >= 200 && request.status < 300) resolve(payload);
        else reject(Object.assign(new Error(payload.error || request.statusText || String(request.status)), { status: request.status, payload }));
      });
      request.addEventListener('error', () => reject(new Error(t('error.network'))));
      request.send(file);
    });
  }

  function uploadLabel() {
    if (st.busy !== 'upload') return t('restore.choose');
    return st.progress >= 0 && st.progress < 100 ? t('restore.uploading', { percent: st.progress }) : t('restore.checking');
  }

  async function chooseBackup(file) {
    if (!file) return;
    const max = st.backup ? Number(st.backup.upload_max_bytes) : 0;
    if (max && file.size > max) {
      app.notify('error', t('error.too_large'));
      return;
    }
    const status = await run('upload', () => sendBackup(file));
    if (status) showCandidate(status);
  }

  function showCandidate(status) {
    st.backup = status;
    st.panelAccess = false;
    render();
    const box = document.getElementById('settingsCandidate');
    if (box) { box.focus({ preventScroll: true }); box.scrollIntoView({ block: 'nearest' }); }
  }

  async function updateBackup(name, request) {
    const status = await run(name, request);
    if (!status) return false;
    st.backup = status;
    render();
    return true;
  }

  function discardCandidate() {
    return updateBackup('discard', () => call('DELETE', 'backup/upload'));
  }

  async function dropRestore() {
    if (await updateBackup('cancel', () => call('DELETE', 'backup/restore'))) app.notify('success', t('pending.dropped'));
  }

  async function restoreCandidate() {
    const candidate = st.backup && st.backup.candidate;
    if (!candidate) return;
    const access = st.panelAccess && candidate.panel_access.available;
    const parts = [t('restore.confirm.message', { time: when(candidate.created_at), host: candidate.hostname || t('unknownHost') })];
    if (access) parts.push(t('restore.confirm.access', { address: restoredAddress(candidate.panel_access) }));
    parts.push(t('restore.confirm.safety'));
    const confirmed = await app.confirmAction({ title: t('restore.confirm.title'), message: parts.join('\n\n'), confirmText: t('restore.confirm.submit'), danger: true });
    if (!confirmed) return;
    const started = await run('restore', () => call('POST', 'backup/restore', { id: candidate.id, panel_access: access }));
    if (!started) { load('backup'); return; }
    if (started.restarting) watchRestore(started);
    else load('backup');
  }

  // Follows the restart to its end. The daemon answers /readyz once it
  // serves, and the outcome of this restore is in its backup status.
  async function watchRestore(started) {
    const text = h('p', { attrs: { role: 'status' } }, t('progress.message'));
    const slow = h('p', { attrs: { hidden: true } }, t('progress.slow'));
    const dialog = openDialog({
      id: 'settingsProgressModal',
      title: t('progress.title'),
      dismissible: false,
      body: [h('div', { className: 'settings-progress', attrs: { 'aria-hidden': 'true' } }), text, slow],
      open: (self) => self.setActions([])
    });
    if (typeof app.stopPolling === 'function') app.stopPolling();
    const reload = dialogButton(t('progress.reload'), () => window.location.reload());
    const since = Date.now();
    for (;;) {
      await new Promise((resolve) => window.setTimeout(resolve, RESTART_POLL_MS));
      const record = await restoreOutcome(started.id);
      if (record === 'signed-out') { window.location.reload(); return; }
      if (record) {
        const applied = record.outcome === 'applied';
        dialog.form.querySelector('.settings-progress').remove();
        dialog.title.textContent = t(applied ? 'progress.doneTitle' : 'progress.failedTitle');
        text.textContent = t('outcome.' + record.outcome, { time: when(record.backup_created_at) });
        slow.hidden = applied || !record.error;
        slow.textContent = record.error || '';
        dialog.setActions([reload]);
        reload.focus();
        return;
      }
      if (slow.hidden && Date.now() - since > RESTART_SLOW_MS) {
        slow.hidden = false;
        dialog.setActions([reload]);
      }
    }
  }

  async function restoreOutcome(id) {
    try {
      if (!(await fetch('/readyz', { cache: 'no-store' })).ok) return null;
      const response = await fetch('/api/settings/backup', { credentials: 'same-origin', cache: 'no-store', headers: { 'X-Veer-Background': '1' } });
      if (response.status === 401) return 'signed-out';
      const status = response.ok ? await response.json() : null;
      return status && status.last_restore && status.last_restore.id === id ? status.last_restore : null;
    } catch (_) {
      return null;
    }
  }

  async function downloadSaved(name) {
    const made = await run('saved', () => call('POST', 'backup/saved/' + encodeURIComponent(name) + '/download'));
    if (made) saveFile(made.url, made.name);
  }

  async function openSaved(name) {
    const status = await run('open', () => call('POST', 'backup/saved/' + encodeURIComponent(name) + '/open'));
    if (status) showCandidate(status);
  }

  async function deleteSaved(item) {
    const confirmed = await app.confirmAction({ title: t('saved.deleteTitle'), message: t('saved.deleteMessage', { time: when(item.created_at) }), confirmText: app.t('common.delete'), danger: true });
    if (confirmed) await updateBackup('saved', () => call('DELETE', 'backup/saved/' + encodeURIComponent(item.name)));
  }

  function candidateWarning(warning) {
    const plugins = (warning.plugins || []).join(t('listSeparator'));
    return note('warn', t('warning.' + warning.code, { version: warning.version, hostname: warning.hostname, message: warning.message, plugins }));
  }

  function pluginRow(plugin) {
    return h('li', {}, [
      h('div', 'settings-text', [h('strong', {}, plugin.name || plugin.id), h('p', {}, t('plugin.' + plugin.state))]),
      h('span', 'mono', plugin.state === 'extra' ? plugin.installed_version : plugin.state === 'missing' ? plugin.version : t('plugin.versions', { here: plugin.installed_version, backup: plugin.version }))
    ]);
  }

  // Where the panel will be with the settings of the backup. One that
  // listens on every address keeps the name it is open under now.
  function restoredAddress(access) {
    const everywhere = access.bind === '0.0.0.0' || access.bind === '::';
    return panelUrl(access.https, everywhere ? window.location.hostname : access.bind, access.port);
  }

  function accessHint(access) {
    if (!st.panelAccess) return t('access.off');
    const parts = [t('access.on', { address: restoredAddress(access) })];
    if (access.certificate_missing) parts.push(t('access.selfSigned'));
    if (!access.address_here) parts.push(t('access.elsewhere'));
    return parts.join(' ');
  }

  // Why the panel settings of the backup stay out.
  function accessRefusal(access) {
    if (!access.error) return t('access.none');
    const known = access.code === 'port_in_use' ? t('access.portInUse') : access.code === 'lockout' ? optional('lockout.' + access.field) : '';
    return t('access.unusable', { message: known || access.error });
  }

  function candidateBox(candidate) {
    const counts = (candidate.counts || []).filter((count) => count.current || count.backup);
    const plugins = candidate.plugins || [];
    const differing = plugins.filter((plugin) => plugin.state !== 'same');
    const same = plugins.length - differing.length;
    const access = candidate.panel_access || {};
    const origin = [candidate.hostname || t('unknownHost'), when(candidate.created_at), candidate.version, app.formatBytes(candidate.bytes)].filter(Boolean).join(' · ');
    const number = (value) => Number(value || 0).toLocaleString(app.state.locale);
    const body = counts.map((count) => h('tr', { className: count.current === count.backup ? 'is-same' : '' }, [
      h('th', { attrs: { scope: 'row' } }, t('count.' + count.name)), h('td', {}, number(count.current)), h('td', {}, number(count.backup))
    ]));
    return h('div', { className: 'settings-candidate', attrs: { id: 'settingsCandidate', role: 'group', tabindex: '-1', 'aria-label': t('candidate.label') } }, [
      h('div', 'settings-candidate-head', [h('strong', 'mono', candidate.file_name || t('candidate.label')), h('p', {}, origin)]),
      (candidate.warnings || []).length ? h('div', 'settings-notes', candidate.warnings.map(candidateWarning)) : null,
      h('div', 'settings-candidate-parts', [
        h('table', 'settings-compare', [
          h('thead', {}, h('tr', {}, [h('th', { attrs: { scope: 'col' } }, t('candidate.contents')), h('th', { attrs: { scope: 'col' } }, t('candidate.now')), h('th', { attrs: { scope: 'col' } }, t('candidate.after'))])),
          h('tbody', {}, body.length ? body : h('tr', {}, h('td', { attrs: { colspan: '3' } }, t('candidate.empty'))))
        ]),
        plugins.length ? h('div', 'settings-plugins', [
          h('h4', {}, t('candidate.plugins')),
          same ? h('p', {}, t(differing.length ? 'candidate.pluginsSame' : 'candidate.pluginsAllSame', { count: same })) : null,
          differing.length ? h('ul', {}, differing.map(pluginRow)) : null
        ]) : null
      ]),
      access.available
        ? check('settingsPanelAccess', st.panelAccess, t('access.label'), accessHint(access), (value) => { st.panelAccess = value; render(); }, { changes: true })
        : h('p', 'settings-hint', accessRefusal(access)),
      h('div', 'settings-candidate-actions', [
        button('settingsDiscardBackup', t('candidate.discard'), discardCandidate, { changes: true }),
        button('settingsRestoreBackup', t('candidate.restore'), restoreCandidate, { changes: true, danger: true, busy: st.busy === 'restore' })
      ])
    ]);
  }

  function savedRow(item) {
    const action = (id, label, run, options) => button('settingsSaved-' + id + '-' + item.name, label, run, options);
    return h('li', {}, [
      h('div', 'settings-text', [h('strong', {}, when(item.created_at)), h('p', {}, app.formatBytes(item.bytes))]),
      h('div', 'settings-row-actions', [
        action('download', t('saved.download'), () => downloadSaved(item.name), { changes: true }),
        action('open', t('saved.open'), () => openSaved(item.name), { changes: true, disabled: st.backup.pending }),
        action('delete', app.t('common.delete'), () => deleteSaved(item), { changes: true, danger: true })
      ])
    ]);
  }

  function renderBackup(backup) {
    const file = h('input', { attrs: { type: 'file', id: 'settingsBackupFile', accept: '.gz,.tgz,application/gzip', hidden: true } });
    file.onchange = (event) => { const input = event.currentTarget; const chosen = input.files[0]; input.value = ''; chooseBackup(chosen); };
    const last = backup.last_restore;
    const saved = backup.saved || [];
    const waiting = backup.pending || backup.restarting;
    const candidate = !waiting && backup.candidate;
    const restore = [
      line(t('restore.title'), t('restore.hint'), [file, button('settingsChooseBackup', uploadLabel(), () => app.$('settingsBackupFile').click(), { changes: true, disabled: waiting, busy: st.busy === 'upload' })])
    ];
    if (waiting) {
      restore.push(note('warn', t(backup.restarting ? 'pending.restarting' : 'pending.message'),
        backup.restarting ? null : button('settingsDropRestore', t('pending.drop'), dropRestore, { changes: true })));
    }
    if (last && !candidate && !waiting) {
      const applied = last.outcome === 'applied';
      restore.push(h('p', 'settings-hint', [state(applied ? 'ok' : 'bad', t('last.' + last.outcome)), ' ' + when(last.finished_at) + (last.error ? ' · ' + last.error : '')]));
    }
    return [
      columns(
        block([
          line(t('export.title'), t('export.hint'), button('settingsExportBackup', t(st.busy === 'export' ? 'export.working' : 'export.action'), exportBackup, { primary: true, busy: st.busy === 'export' })),
          check('settingsIncludeSecrets', st.includeSecrets, t('secrets.label'), t(st.includeSecrets ? 'secrets.included' : 'secrets.off'), (value) => { st.includeSecrets = value; render(); }),
          st.includeSecrets ? note('warn', t('secrets.on')) : null
        ]),
        block(restore)
      ),
      candidate ? block([candidateBox(candidate)]) : null,
      saved.length ? block([subhead(t('saved.title'), t('saved.hint', { directory: backup.directory })), h('ul', 'settings-list', saved.map(savedRow))]) : null
    ];
  }

  // ---- the certificate ----

  // `status`: the facts of the certificate in use, with where it came from,
  // for the width of the card.
  function certificateFacts(certificate, status) {
    const names = (certificate.dns_names || []).concat(certificate.ip_addresses || []);
    const issuer = certificate.self_signed ? t('certificate.selfSigned') : [certificate.issuer_common_name, certificate.issuer_organization].filter(Boolean).join(' · ') || app.t('common.dash');
    const left = Math.floor((new Date(certificate.not_after).getTime() - Date.now()) / 86400000);
    const print = [t('certificate.fingerprint'), [fingerprint(certificate.sha256), copyButton(certificate.sha256, t('copy.fingerprint'))], true];
    const covers = [t('certificate.names'), h('span', 'popover-chips', names.map((name) => h('span', 'popover-chip mono', name))), true];
    return facts([
      status ? [t('certificate.status'), state('ok', t('certificate.on'))] : print,
      status ? [t('certificate.origin'), t('origin.' + status.origin, { path: status.path })] : null,
      [t('certificate.subject'), [certificate.common_name, certificate.organization].filter(Boolean).join(' · ') || app.t('common.dash')],
      status ? null : covers,
      [t('certificate.issuer'), issuer],
      [t('certificate.validity'), [h('span', 'settings-range', [h('span', {}, day(certificate.not_before) + ' –'), h('span', {}, day(certificate.not_after))]), h('span', 'settings-aside', left >= 0 ? t('certificate.daysLeft', { count: left.toLocaleString(app.state.locale) }) : t('certificate.expired'))]],
      [t('certificate.key'), mono(certificate.key_type)],
      status ? print : null,
      status ? covers : null
    ], !!status);
  }

  function certificateNotes(certificate) {
    const notes = (certificate.warnings || []).map((code) => note(code === 'expired' ? 'bad' : 'warn', t('certificateWarning.' + code)));
    // Only a checked certificate says whether it covers this address.
    if (certificate.covers_host === false) notes.push(note('warn', t('upload.otherHost', { host: certificate.host })));
    return notes.length ? h('div', 'settings-notes', notes) : null;
  }

  async function changeCertificate(request) {
    const changed = await run('certificate', request);
    if (!changed) return false;
    st.certificate = changed;
    st.certificateChanged = true;
    render();
    app.notify('success', t('certificate.changed'));
    return true;
  }

  async function useSelfSigned(renew) {
    const name = renew ? 'renew' : 'selfSigned';
    const confirmed = await app.confirmAction({ title: t(name + '.confirmTitle'), message: t(name + '.confirmMessage'), confirmText: t(name + '.confirmSubmit') });
    if (confirmed) await changeCertificate(() => call('POST', 'certificate/self-signed', { renew }));
  }

  // A PEM field: pasted, or read from a file.
  function pemField(id, label, hint, placeholder) {
    const area = h('textarea', { className: 'mono', attrs: { id, rows: '5', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', wrap: 'off', placeholder, 'aria-describedby': id + 'Hint' } });
    const file = h('input', { attrs: { type: 'file', id: id + 'File', accept: '.pem,.crt,.cer,.key,.txt', hidden: true } });
    const open = h('button', { className: 'mini-btn', attrs: { type: 'button' } }, t('upload.chooseFile'));
    open.addEventListener('click', () => file.click());
    const field = h('div', 'settings-field', [
      h('div', 'settings-field-head', [h('label', { attrs: { for: id } }, label), file, open]),
      area,
      h('p', { attrs: { id: id + 'Hint' } }, hint)
    ]);
    return { field, area, file };
  }

  function openUpload() {
    const certificate = pemField('settingsCertificatePem', t('upload.certificate'), t('upload.certificateHint'), '-----BEGIN CERTIFICATE-----');
    const key = pemField('settingsKeyPem', t('upload.key'), t('upload.keyHint'), '-----BEGIN PRIVATE KEY-----');
    const error = errorLine();
    const fields = h('div', 'settings-fields', [certificate.field, key.field, error]);
    const pair = () => ({ certificate: certificate.area.value, private_key: key.area.value });
    let checked = false;
    let submit;

    const dialog = openDialog({
      id: 'settingsCertificateModal',
      title: t('upload.title'),
      wide: true,
      body: [h('p', {}, t('upload.message')), fields],
      async submit(self) {
        if (self.locked) return;
        if (!checked) { await checkPair(self); return; }
        self.locked = true;
        submit.disabled = true;
        const done = await changeCertificate(() => call('POST', 'certificate/upload', pair()));
        self.locked = false;
        submit.disabled = false;
        if (done) { certificate.area.value = ''; key.area.value = ''; self.close(); }
      },
      open(self) { edit(self); }
    });

    function edit(self) {
      checked = false;
      submit = dialogButton(t('upload.check'), null, { submit: true });
      self.body.replaceChildren(h('p', {}, t('upload.message')), fields);
      self.setActions([dialogButton(app.t('common.cancel'), () => self.close(), { cancel: true }), submit]);
    }

    async function checkPair(self) {
      const value = pair();
      const missing = !value.certificate.trim() ? certificate.area : !value.private_key.trim() ? key.area : null;
      if (missing) { setError(error, t(missing === key.area ? 'upload.keyRequired' : 'upload.certificateRequired')); missing.focus(); return; }
      setError(error, '');
      self.locked = true;
      submit.disabled = true;
      try {
        const result = await call('POST', 'certificate/check', value);
        checked = true;
        submit = dialogButton(t('upload.submit'), null, { submit: true });
        submit.disabled = result.current === true;
        self.body.replaceChildren(
          h('p', {}, t(result.current ? 'upload.same' : 'upload.checked')),
          certificateNotes(result) || '',
          certificateFacts(result)
        );
        self.setActions([dialogButton(t('upload.back'), () => { edit(self); certificate.area.focus(); }, { cancel: true }), submit]);
        (submit.disabled ? self.form : submit).focus();
      } catch (err) {
        if (err.message !== 'unauthorized') setError(error, failure(err));
        submit.disabled = false;
      }
      self.locked = false;
    }

    [certificate, key].forEach((item) => {
      item.area.addEventListener('input', () => setError(error, ''));
      item.file.addEventListener('change', async () => {
        const chosen = item.file.files[0];
        item.file.value = '';
        if (!chosen) return;
        if (chosen.size > PEM_MAX_BYTES) { setError(error, t('error.pem_size')); return; }
        item.area.value = await chosen.text();
        setError(error, '');
      });
    });
    return dialog;
  }

  // Over plain HTTP: what that means, and the two ways to turn HTTPS on.
  function renderPlainHTTP() {
    const field = fieldOf('web_tls');
    const open = () => {
      chooseSection('general');
      app.$(controlId(field)).focus();
    };
    return [columns(
      block([line(state('warn', t('plain.title')), t('plain.hint')), h('p', 'settings-hint', t('plain.after'))]),
      block([
        field ? line(t('plain.enable'), t('plain.enableHint'), button('settingsOpenHTTPS', t('plain.enableAction'), open)) : null,
        h('p', 'settings-hint', t('plain.host')),
        codeLine('"web_tls": true', t('copy.setting'))
      ])
    )];
  }

  function renderCertificate(status) {
    if (!status.enabled) return renderPlainHTTP();
    const certificate = status.certificate;
    const uploaded = status.origin !== 'generated';
    return [
      block([
        certificate ? null : line(state('ok', t('certificate.on')), t('origin.' + status.origin, { path: status.path })),
        st.certificateChanged ? note('info', t('certificate.reload'), button('settingsReload', t('certificate.reloadAction'), () => window.location.reload())) : null,
        certificate ? certificateNotes(certificate) : null,
        certificate ? certificateFacts(certificate, status) : null
      ]),
      block(h('div', 'settings-actions', [
        line(t('download.title'), t('download.hint'),
          button('settingsDownloadCertificate', t('certificate.download'), () => saveFile('/api/settings/certificate/download', 'veer-panel.crt'), { disabled: !certificate })),
        line(t('replace.title'), t('replace.hint'), button('settingsUploadCertificate', t('replace.action'), openUpload, { changes: true })),
        uploaded
          ? line(t('selfSigned.title'), t('selfSigned.hint'), button('settingsSelfSigned', t('selfSigned.action'), () => useSelfSigned(false), { changes: true }))
          : line(t('renew.title'), t('renew.hint'), button('settingsRenewCertificate', t('renew.action'), () => useSelfSigned(true), { changes: true }))
      ]))
    ];
  }

  // ---- version and maintenance ----

  // The optional kernel module: running, not used, or missing for this
  // kernel on a host that did install it.
  function kernelHelper(helper) {
    if (!helper || !helper.compiled) return { value: state('unknown', t('helper.notCompiled')) };
    if (helper.available) return { value: state('ok', t('helper.available')), hint: helper.reload_hint };
    const build = helper.auto_build || {};
    if (!helper.loaded && (build.state === 'queued' || build.state === 'building')) return { value: state('unknown', t('helper.building')) };
    if (helper.rebuild_command) return { value: state('warn', t('helper.missing', { release: helper.kernel_release })), command: helper.rebuild_command };
    if (!helper.loaded && !helper.module_installed) return { value: state('unknown', t('helper.notInstalled')) };
    return { value: state('warn', t('helper.unusable')), hint: helper.reason };
  }

  function rollbackCommand(system) {
    const swap = 'install -m 755 ' + system.install_dir + '/veer.rollback ' + system.install_dir + '/veer';
    if (system.service_manager === 'systemd') return 'systemctl stop veer && ' + swap + ' && systemctl start veer';
    if (system.service_manager === 'openrc') return 'rc-service veer stop && ' + swap + ' && rc-service veer start';
    return swap;
  }

  // What a command does, and it: in a second column on a desktop.
  function commandItem(title, hint, command) {
    return h('div', 'settings-command', [h('div', 'settings-text', [h('h4', {}, title), hint ? h('p', {}, hint) : null]), codeLine(command, t('copy.command'))]);
  }

  function renderSystem(system) {
    const helper = kernelHelper(system.kernel_helper);
    const rollback = system.rollback || {};
    const commit = system.revision
      ? [mono(system.revision.slice(0, 12)), copyButton(system.revision, t('copy.revision')), h('span', 'settings-aside', [system.modified ? t('version.modified') : '', system.commit_time ? day(system.commit_time) : ''].filter(Boolean).join(' · '))]
      : app.t('common.unknown');
    const build = [system.edition || t('version.full'), system.kernel_release ? t('version.kernel', { release: system.kernel_release }) : ''].filter(Boolean).join(' · ');
    return [
      block([
        facts([
          [t('version.version'), [mono(system.version), h('span', 'settings-aside', t(system.release ? 'version.release' : 'version.development'))]],
          [t('version.commit'), commit],
          [t('version.platform'), [mono(system.platform), h('span', { className: 'settings-aside is-line', attrs: { title: build } }, build)]],
          [t('version.helper'), [helper.value, helper.hint ? h('span', 'settings-aside', helper.hint) : null]],
          [t('version.rollback'), rollback.present ? [state('ok', t('rollback.present')), h('span', 'settings-aside', app.formatBytes(rollback.bytes) + ' · ' + when(rollback.saved_at))] : state('unknown', t('rollback.absent'))],
          [t('version.started'), [h('span', {}, when(system.started_at)), st.config ? restartControl() : null]]
        ], true)
      ]),
      block([
        subhead(t('commands.title'), t('commands.hint')),
        h('div', 'settings-commands', [
          helper.command ? commandItem(t('commands.helper'), '', helper.command) : null,
          commandItem(t('commands.backup'), t('commands.backupHint'), 'veer backup create'),
          commandItem(t('commands.upgrade'), t('commands.upgradeHint'), BOOTSTRAP),
          rollback.present ? commandItem(t('commands.rollback'), t('commands.rollbackHint'), rollbackCommand(system)) : null
        ])
      ])
    ];
  }

  // ---- preferences ----

  // The pages of the sidebar, under its group names.
  function startPageOptions(chosen) {
    const groups = [];
    let known = !chosen;
    document.querySelectorAll('.tabs > *').forEach((item) => {
      if (item.classList.contains('nav-group')) { groups.push(h('optgroup', { attrs: { label: item.textContent } })); return; }
      if (!item.classList.contains('tab') || item.hidden || !groups.length) return;
      if (item.dataset.tab === chosen) known = true;
      groups[groups.length - 1].appendChild(h('option', { attrs: { value: item.dataset.tab } }, item.dataset.pageTitle || item.textContent));
    });
    const options = [h('option', { attrs: { value: '' } }, t('start.last'))].concat(groups.filter((group) => group.children.length));
    if (!known) options.push(h('option', { attrs: { value: chosen } }, t('start.gone', { page: chosen.replace(/^plugin-/, '') })));
    return options;
  }

  function renderPreferences() {
    const chosen = app.getStartPage();
    const select = h('select', { className: 'settings-select', attrs: { id: 'settingsStartPage', 'aria-describedby': 'settingsStartPage-hint' } }, startPageOptions(chosen));
    select.value = chosen;
    select.onchange = (event) => {
      app.setStartPage(event.currentTarget.value);
      app.notify('success', t('start.saved'));
    };
    return h('div', 'settings-options', h('div', 'settings-option', [
      h('div', 'settings-text', [
        h('div', 'settings-label', h('label', { attrs: { for: select.id } }, t('start.title'))),
        h('p', { attrs: { id: select.id + '-hint' } }, t('start.hint'))
      ]),
      h('div', 'settings-control', select)
    ]));
  }

  // ---- read-only API keys ----

  // A name, then the key itself, this one time: the dialog stays until it is
  // said to be kept. That button waits a moment, since it takes the place of
  // "Create": the second click of a double click would close the dialog.
  const KEEP_MS = 800;
  function newReadOnlyKey() {
    const name = h('input', { attrs: { type: 'text', id: 'settingsKeyName', maxlength: '64', autocomplete: 'off', spellcheck: 'false', placeholder: 'Prometheus', 'aria-describedby': 'settingsKeyNameHint' } });
    const error = errorLine();
    let submit;
    let cancel;
    name.addEventListener('input', () => setError(error, ''));
    return openDialog({
      id: 'settingsKeyModal',
      title: t('keys.newTitle'),
      body: [h('div', 'settings-field', [h('label', { attrs: { for: 'settingsKeyName' } }, t('keys.name')), name, h('p', { attrs: { id: 'settingsKeyNameHint' } }, t('keys.nameHint')), error])],
      open(self) {
        submit = dialogButton(t('keys.create'), null, { submit: true });
        cancel = dialogButton(app.t('common.cancel'), () => self.close(), { cancel: true });
        self.setActions([cancel, submit]);
      },
      async submit(self) {
        if (self.locked) return;
        if (!name.value.trim()) { setError(error, t('keys.nameRequired')); name.focus(); return; }
        self.locked = true;
        submit.disabled = cancel.disabled = true;
        try {
          const made = await call('POST', 'read-only-keys', { name: name.value.trim() });
          const done = dialogButton(t('keys.done'), () => self.close());
          done.disabled = true;
          window.setTimeout(() => { done.disabled = false; }, KEEP_MS);
          self.title.textContent = t('keys.madeTitle', { name: made.name });
          self.body.replaceChildren(h('p', {}, t('keys.madeMessage')), codeLine(made.key, t('copy.key')));
          self.setActions([done]);
          self.body.querySelector('.settings-copy').focus();
          load('read-only-keys');
        } catch (err) {
          self.locked = false;
          submit.disabled = cancel.disabled = false;
          if (err.message === 'unauthorized') { self.close(); return; }
          // Without an answer the key may exist all the same; and a name that
          // is taken is one the list behind should show.
          setError(error, err.payload ? failure(err) : t('keys.noAnswer'));
          name.focus();
          load('read-only-keys');
        }
      }
    });
  }

  async function revokeReadOnlyKey(key) {
    const confirmed = await app.confirmAction({ title: t('keys.revokeTitle', { name: key.name }), message: t('keys.revokeMessage'), confirmText: t('keys.revoke'), danger: true });
    if (!confirmed) return;
    const left = await run('keys', () => call('DELETE', 'read-only-keys/' + encodeURIComponent(key.id)));
    // Someone else may have revoked it: show what there is.
    if (!left) { load('read-only-keys'); return; }
    st['read-only-keys'] = left;
    render();
    app.notify('success', t('keys.revoked', { name: key.name }));
  }

  function renderReadOnlyKeys(status) {
    const keys = status.keys || [];
    return [
      block([line(t('keys.new'), t('keys.newHint'), button('settingsNewKey', t('keys.create'), newReadOnlyKey, { changes: true, disabled: keys.length >= status.max }))]),
      keys.length ? block([h('ul', 'settings-list settings-keys', keys.map((key) => h('li', {}, [
        h('div', 'settings-text', [h('strong', {}, key.name), h('p', {}, t('keys.created', { time: when(key.created_at) }))]),
        h('div', 'settings-row-actions', button('settingsRevokeKey-' + key.id, t('keys.revoke'), () => revokeReadOnlyKey(key), { changes: true, danger: true }))
      ])))]) : null
    ];
  }

  // ---- config.json ----

  // The settings of config.json each sub-tab draws: a few everyday ones in
  // view, the rest folded away (Advanced, Experimental, plugin limits) and
  // closed until someone opens them. On a desktop the cards sit two to a row,
  // one alone (`wide`) takes the row and its settings pair up, and folded
  // settings sit three to a row. Hints are written out where people decide
  // something every day or who gets in; the dense folds (`tips`) keep them
  // behind a "?".
  const SECTIONS = ['general', 'dataplane', 'plugins', 'certificate', 'backup', 'system'];
  const GROUPS = {
    general: [
      { id: 'panel', keys: ['web_bind', 'web_port', 'web_tls'] },
      { id: 'signIn', keys: ['web_auth_realms', 'web_session_idle_minutes', 'web_session_max_hours'] },
      { id: 'tags', keys: ['tags'] },
      { id: 'browser', browser: true },
      { id: 'keys', wide: true, keysCard: true },
      { id: 'accessMore', fold: 'advanced', grid: true, keys: ['web_root_login', 'web_admin_groups', 'web_trusted_proxies'] }
    ],
    dataplane: [
      { id: 'engine', wide: true, keys: ['default_engine', 'kernel_tc_flow_cache', 'managed_network_auto_repair', 'device_table', 'tcp_latency', 'kernel_ipv6_maps'] },
      { id: 'kernelMore', fold: 'advanced', grid: true, tips: true,
        keys: ['kernel_engine_order', 'xdp_generic', 'kernel_maps_preallocate', 'kernel_receive_steering', 'kernel_rules_map_limit', 'kernel_flows_map_limit', 'kernel_nat_ports_map_limit',
          'kernel_nat_port_min', 'kernel_nat_port_max', 'kernel_tcp_established_idle_timeout_seconds', 'max_workers', 'drain_timeout_hours'] },
      { id: 'experimental', fold: 'experimental', grid: true, tips: true, prefix: 'experimental_features.' }
    ],
    plugins: [
      // Installing plugins and its policies stay on the host (veer plugin).
      { id: 'pluginsMain', wide: true, keys: ['plugins_enabled', 'plugins_dataplane_enabled'] },
      { id: 'limits', fold: 'limits', grid: true, tips: true, prefix: 'plugins_resource_limits.', parts: {
        counts: ['objects_per_plugin', 'capabilities_per_plugin', 'programs_per_plugin', 'maps_per_plugin', 'hooks_per_plugin', 'resources_per_plugin', 'actions_per_plugin', 'services_per_plugin', 'virtual_interfaces_per_plugin'],
        instructions: ['instructions_per_program', 'instructions_per_plugin'],
        memory: ['map_memory_mb', 'plugin_map_memory_mb', 'global_map_memory_mb'],
        storage: ['plugin_database_mb', 'global_database_mb', 'blob_objects_per_plugin', 'blob_object_mb', 'plugin_blob_mb', 'global_blob_mb', 'plugin_file_mb', 'global_file_mb'],
        control: ['control_memory_mb', 'global_control_memory_mb', 'control_process_memory_mb', 'control_pids', 'global_control_pids', 'control_cpu_percent']
      } }
    ]
  };
  const BINDS = [['127.0.0.1', 'local'], ['0.0.0.0', 'ipv4'], ['::', 'all']];
  const ENGINE_ORDERS = ['tc', 'xdp,tc', 'tc,xdp', 'xdp'];
  const PANEL_KEYS = ['web_bind', 'web_port', 'web_tls'];

  const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

  // A text the catalog may lack (hints of the folded settings): '' then.
  function optional(key) {
    const text = app.t('settings.' + key);
    return text === 'settings.' + key ? '' : text;
  }

  function configFields() { return (st.config && st.config.fields) || []; }
  function fieldOf(key) { return configFields().find((field) => field.key === key); }
  function shownOnPage(field) { return field && !field.locked && field.available !== false; }
  function label(field) { return t('cfg.' + field.key); }

  // What a setting shows: its draft when it has one, else the file.
  function shown(field) {
    if (!own(st.draft, field.key)) return field.value;
    return st.draft[field.key] === null ? field.default : st.draft[field.key];
  }

  function unitOf(key) {
    if (/_minutes$/.test(key)) return 'minutes';
    if (/_hours$/.test(key)) return 'hours';
    if (/_seconds$/.test(key)) return 'seconds';
    if (/_mb$/.test(key)) return 'mb';
    if (/_percent$/.test(key)) return 'percent';
    if (/_map_limit$/.test(key)) return 'entries';
    return '';
  }

  function rangeText(field) {
    return t(field.auto ? 'cfg.rangeAuto' : 'cfg.range', { min: field.min, max: field.max });
  }

  // A drafted value; back to what the file says, no draft at all.
  function changeField(field, value, problem) {
    if (problem) st.fieldErrors[field.key] = problem;
    else delete st.fieldErrors[field.key];
    if (same(value, field.value)) delete st.draft[field.key];
    else st.draft[field.key] = value;
    render();
  }

  // Back to the default: the setting leaves config.json when it was there.
  function resetField(field) {
    delete st.fieldErrors[field.key];
    if (field.set && !same(field.value, field.default)) st.draft[field.key] = null;
    else if (same(field.value, field.default)) delete st.draft[field.key];
    else st.draft[field.key] = null;
  }

  function controlId(field) { return 'cfg-' + field.key.replace(/[^a-z0-9]+/gi, '-'); }

  function splitList(text) {
    return Array.from(new Set(String(text).split(/[\s,，]+/).map((item) => item.trim()).filter(Boolean)));
  }

  function isAddress(text) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(text) && text.split('.').every((part) => Number(part) <= 255) || /^[0-9a-f:.]+$/i.test(text) && text.includes(':');
  }

  // What Veer uses on this host now for a setting left to it.
  function autoText(field) {
    return field.auto_value ? t('cfg.autoValue', { value: field.auto_value }) : t('cfg.auto');
  }

  function numberControl(field, id, value, off, described) {
    const input = h('input', { className: 'settings-input is-number', attrs: { type: 'number', id, inputmode: 'numeric', step: '1', min: String(field.auto ? 0 : field.min), max: String(field.max), placeholder: field.auto ? autoText(field) : String(field.default), 'aria-describedby': described } });
    input.value = field.auto && value === 0 ? '' : String(value);
    input.disabled = off;
    input.onchange = (event) => {
      const text = event.currentTarget.value.trim();
      if (!text) {
        if (field.auto) changeField(field, 0);
        else { resetField(field); render(); }
        return;
      }
      const number = Number(text);
      const whole = Number.isInteger(number);
      const fits = whole && ((field.auto && number === 0) || (number >= field.min && number <= field.max));
      changeField(field, whole ? number : text, fits ? '' : rangeText(field));
    };
    const unit = unitOf(field.key);
    return h('span', 'settings-number', [input, unit ? h('label', { className: 'settings-unit', attrs: { for: id } }, t('unit.' + unit)) : null]);
  }

  function selectControl(id, described, options, value, off, onChange) {
    const select = h('select', { className: 'settings-select', attrs: { id, 'aria-describedby': described } },
      options.map(([choice, text]) => h('option', { attrs: { value: choice } }, text)));
    select.value = value;
    select.disabled = off;
    select.onchange = (event) => onChange(event.currentTarget.value);
    return select;
  }

  function choiceText(field, choice) {
    const text = t('cfg.choice.' + field.key + '.' + choice);
    if (choice === 'auto' && field.auto_value) return t('cfg.autoCurrent', { choice: text, current: t('cfg.choice.' + field.key + '.' + field.auto_value) });
    return choice === field.default ? t('cfg.recommended', { choice: text }) : text;
  }

  function addressControl(field, id, value, off, described) {
    const preset = BINDS.some(([address]) => address === value);
    const custom = st.customBind || !preset;
    const options = BINDS.map(([address, name]) => [address, t('cfg.bind.' + name)]).concat([['', t('cfg.bind.other')]]);
    const select = selectControl(id, described, options, custom ? '' : value, off, (chosen) => {
      st.customBind = !chosen;
      if (chosen) changeField(field, chosen);
      else render();
    });
    if (!custom) return select;
    const input = h('input', { className: 'settings-input', attrs: { type: 'text', id: id + '-address', spellcheck: 'false', autocomplete: 'off', placeholder: '192.0.2.10', 'aria-label': label(field) } });
    input.value = preset ? '' : value;
    input.disabled = off;
    input.onchange = (event) => {
      const text = event.currentTarget.value.trim().replace(/^\[(.*)\]$/, '$1');
      changeField(field, text, isAddress(text) ? '' : t('cfg.bindInvalid'));
    };
    return h('span', 'settings-address', [select, input]);
  }

  function subsetControl(field, id, value, off, described) {
    if (field.key === 'kernel_engine_order') {
      const options = ENGINE_ORDERS.map((order) => [order, t('cfg.order.' + order)]);
      return selectControl(id, described, options, value.join(','), off, (chosen) => changeField(field, chosen.split(',')));
    }
    return h('span', { className: 'settings-choices', attrs: { role: 'group', id, 'aria-labelledby': id + '-label', 'aria-describedby': described } }, field.choices.map((choice) => {
      const box = h('input', { attrs: { type: 'checkbox', id: id + '-' + choice } });
      box.checked = value.includes(choice);
      box.disabled = off;
      box.onchange = (event) => {
        const next = event.currentTarget.checked ? value.concat(choice) : value.filter((item) => item !== choice);
        changeField(field, next, next.length ? '' : t('cfg.realmsNone'));
      };
      return h('label', { className: 'settings-choice', attrs: { for: box.id } }, [box, h('span', {}, t('cfg.realm.' + choice))]);
    }));
  }

  function fieldControl(field) {
    const id = controlId(field);
    const value = shown(field);
    const off = readOnly() || !!st.busy;
    const described = id + '-hint';
    switch (field.type) {
      case 'bool': {
        const input = h('input', { className: 'settings-switch', attrs: { type: 'checkbox', role: 'switch', id, 'aria-describedby': described } });
        input.checked = value === true;
        input.disabled = off;
        input.onchange = (event) => changeField(field, event.currentTarget.checked);
        return input;
      }
      case 'int': return numberControl(field, id, value, off, described);
      case 'choice': return selectControl(id, described, field.choices.slice().reverse().map((choice) => [choice, choiceText(field, choice)]), value, off, (chosen) => changeField(field, chosen));
      case 'address': return addressControl(field, id, value, off, described);
      case 'subset': return subsetControl(field, id, value, off, described);
      default: {
        const input = h('input', { className: 'settings-input is-wide', attrs: { type: 'text', id, spellcheck: 'false', autocomplete: 'off', placeholder: t('cfg.listPlaceholder'), 'aria-describedby': described } });
        input.value = (value || []).join(', ');
        input.disabled = off;
        input.onchange = (event) => changeField(field, splitList(event.currentTarget.value));
        return input;
      }
    }
  }

  // One setting: its name, marks and hint, and the control. A switch or a
  // number stays beside the name on a phone too. The hint, under the name or
  // in a "?" after it, describes the control either way.
  function fieldRow(field, group) {
    const id = controlId(field);
    const hint = optional('cfg.' + field.key + '.hint');
    const error = st.fieldErrors[field.key];
    const drafted = own(st.draft, field.key);
    const marks = [];
    if (field.apply === 'live') marks.push(h('span', 'settings-mark is-live', t('cfg.live')));
    if (drafted) marks.push(h('span', 'settings-mark is-changed', t('cfg.changed')));
    else if (field.pending) marks.push(h('span', 'settings-mark is-pending', t('cfg.pending')));
    const name = field.type === 'subset' && field.key !== 'kernel_engine_order'
      ? h('span', { className: 'settings-label-text', attrs: { id: id + '-label' } }, label(field))
      : h('label', { attrs: { for: id, id: id + '-label' } }, label(field));
    const tipped = hint && group.tips ? tip(hint, id + '-hint') : null;
    const row = h('div', 'settings-option' + (group.grid ? ' is-compact' : '') + (field.type === 'bool' || field.type === 'int' ? ' is-inline' : '') + (error ? ' has-error' : ''), [
      h('div', 'settings-text', [
        h('div', 'settings-label', [tipped ? h('span', 'settings-name', [name, tipped]) : name].concat(marks)),
        hint && !tipped ? h('p', { attrs: { id: id + '-hint' } }, hint) : null,
        error ? h('p', { className: 'settings-option-error', attrs: { role: 'alert' } }, error) : null
      ]),
      h('div', 'settings-control', fieldControl(field))
    ]);
    row.patchKey = field.key;
    return row;
  }

  function groupFields(group, keys) {
    const names = keys || group.keys || configFields().filter((field) => field.key.startsWith(group.prefix)).map((field) => field.key.slice(group.prefix.length));
    return names.map((name) => fieldOf((group.prefix || '') + name)).filter(shownOnPage);
  }

  function resetGroup(fields) {
    fields.forEach(resetField);
    render();
  }

  // A group in view: a card with its name on top.
  function groupCard(group, children, rows) {
    const hint = optional('group.' + group.id + '.hint');
    const card = h('section', { className: 'settings-card' + (group.wide ? ' is-wide' : ''), attrs: { 'aria-labelledby': 'settingsGroup-' + group.id } }, [
      h('div', 'settings-card-head', [h('h2', { attrs: { id: 'settingsGroup-' + group.id } }, t('group.' + group.id)), hint ? h('p', 'section-desc', hint) : null]),
      h('div', 'settings-card-body' + (rows ? ' is-rows' : ''), children)
    ]);
    card.patchKey = group.id;
    return card;
  }

  // A folded group: closed by default, with a count of what is not at its
  // default and a way back to the defaults.
  function foldCard(group, fields, body) {
    const changed = fields.filter((field) => !same(shown(field), field.default)).length;
    const summary = h('summary', {}, [
      h('span', 'settings-more-title', t('fold.' + group.fold)),
      h('span', 'settings-more-hint', t('group.' + group.id)),
      changed ? h('span', 'settings-count', t('fold.changed', { count: changed })) : null
    ]);
    const reset = changed ? h('div', 'settings-more-actions', button('settingsReset-' + group.id, t('fold.reset'), () => resetGroup(fields), { changes: true })) : null;
    const details = h('details', { className: 'settings-more', attrs: { id: 'settingsFold-' + group.id } }, [summary, h('div', 'settings-more-body', [body, reset])]);
    details.patchKey = group.id;
    return details;
  }

  function groupBlock(group) {
    if (group.browser) return groupCard(group, renderPreferences(), true);
    if (group.keysCard) return groupCard(group, cardContent('read-only-keys', renderReadOnlyKeys));
    const fields = groupFields(group);
    if (!fields.length) return null;
    let body;
    if (group.parts) {
      body = h('div', 'settings-parts', Object.keys(group.parts).map((part) => {
        const rows = groupFields(group, group.parts[part]).map((field) => fieldRow(field, group));
        const item = h('div', 'settings-part', [h('h4', {}, t('limits.' + part)), h('div', 'settings-grid', rows)]);
        item.patchKey = part;
        return item;
      }));
    } else {
      const layout = group.grid ? 'settings-grid' + (fields.some((field) => field.auto) ? ' has-auto' : '') : 'settings-options' + (group.wide ? ' is-paired' : '');
      body = h('div', layout, fields.map((field) => fieldRow(field, group)));
    }
    return group.fold ? foldCard(group, fields, body) : groupCard(group, body, true);
  }

  function renderConfigSection(section) {
    if (!st.config) {
      const waiting = st.errors.config
        ? [line(t('loadFailed'), st.errors.config, button('settingsRetry-config', app.t('common.retry'), () => load('config')))]
        : [h('p', 'settings-hint', app.t('common.loading'))];
      return [groupCard(GROUPS[section][0], waiting)].concat(GROUPS[section].filter((group) => group.browser || group.keysCard).map((group) => groupBlock(group)));
    }
    const folds = [];
    const cards = [];
    GROUPS[section].forEach((group) => {
      const item = groupBlock(group);
      if (item) (group.fold ? folds : cards).push(item);
    });
    return cards.concat(folds.length ? [h('div', 'settings-folds', folds)] : []);
  }

  // ---- saving ----

  function draftKeys() { return Object.keys(st.draft); }

  function risks(changes) {
    const next = (key) => {
      const field = fieldOf(key);
      if (!field || !own(changes, key)) return undefined;
      return changes[key] === null ? field.default : changes[key];
    };
    const current = (key) => { const field = fieldOf(key); return field ? shown(field) : undefined; };
    const out = [];
    if (next('plugins_enabled') === false) out.push(t('risk.pluginsOff'));
    if (next('plugins_dataplane_enabled') === false) out.push(t('risk.pluginDataplaneOff'));
    if ((own(changes, 'web_bind') || own(changes, 'web_tls')) && !['127.0.0.1', '::1'].includes(current('web_bind')) && current('web_tls') === false) out.push(t('risk.plainHttp'));
    return out;
  }

  // The field a refusal names gets its text under it.
  function fieldFailure(error) {
    const payload = (error && error.payload) || {};
    const field = payload.field && fieldOf(payload.field);
    if (!field) return failure(error);
    if (payload.code === 'invalid_value') {
      st.fieldErrors[field.key] = payload.reason || failure(error);
      return t('error.invalid_value', { field: label(field) });
    }
    if (payload.code === 'port_in_use' || payload.code === 'certificate_unreadable') {
      st.fieldErrors[field.key] = t('error.' + payload.code, { message: payload.reason || '' });
      return st.fieldErrors[field.key];
    }
    if (payload.code === 'lockout') {
      st.fieldErrors[field.key] = optional('lockout.' + field.key) || payload.reason || '';
      return t('error.lockout', { field: label(field) });
    }
    return failure(error);
  }

  async function saveConfig() {
    const changes = Object.assign({}, st.draft);
    if (!Object.keys(changes).length || Object.keys(st.fieldErrors).length) return;
    const warnings = risks(changes);
    if (warnings.length) {
      const confirmed = await app.confirmAction({ title: t('risk.title'), message: warnings.join('\n\n'), confirmText: t('risk.submit'), danger: true });
      if (!confirmed) return;
    }
    if (st.busy) return;
    st.busy = 'config';
    render();
    try {
      st.config = await call('PUT', 'config', { revision: st.config.revision, changes });
      const restart = Object.keys(changes).filter((key) => { const field = fieldOf(key); return field && field.apply !== 'live'; });
      st.draft = {};
      st.fieldErrors = {};
      st.customBind = false;
      app.notify('success', t(restart.length ? 'save.doneRestart' : 'save.done'));
    } catch (error) {
      if (error && error.message === 'unauthorized') return;
      if (error && error.payload && error.payload.code === 'changed') {
        app.notify('error', t('error.changed'));
        load('config');
      } else {
        app.notify('error', fieldFailure(error));
      }
    } finally {
      st.busy = '';
      render();
    }
  }

  function discardDraft() {
    st.draft = {};
    st.fieldErrors = {};
    st.customBind = false;
    render();
  }

  function renderSaveBar() {
    const keys = draftKeys();
    if (!keys.length) return [];
    const restart = keys.filter((key) => { const field = fieldOf(key); return field && field.apply !== 'live'; }).length;
    const waits = restart === keys.length ? t('save.restartAll') : t('save.restart', { count: restart });
    const invalid = Object.keys(st.fieldErrors).length;
    const saving = st.busy === 'config';
    return [
      h('div', 'settings-savebar-text', [
        h('strong', {}, keys.length === 1 ? t('save.one') : t('save.count', { count: keys.length })),
        invalid ? h('span', 'settings-savebar-bad', t('save.invalid')) : (restart ? h('span', {}, waits) : null)
      ]),
      h('div', 'settings-savebar-actions', [
        button('settingsDiscard', t('save.discard'), discardDraft, { disabled: saving }),
        button('settingsSave', t(saving ? 'save.working' : 'save.action'), saveConfig, { primary: true, changes: true, busy: saving, disabled: invalid > 0 })
      ])
    ];
  }

  // ---- restarting ----

  function restartInfo() { return (st.config && st.config.restart) || {}; }

  // Where the panel is after the restart, when a saved setting moves it.
  function panelAddress() {
    const pending = PANEL_KEYS.map(fieldOf).filter((field) => field && field.pending);
    if (!pending.length) return '';
    const tls = fieldOf('web_tls');
    const port = fieldOf('web_port');
    const url = panelUrl(tls && tls.value, window.location.hostname, port ? port.value : window.location.port) + '/';
    return url === window.location.origin + '/' ? '' : url;
  }

  function renderRestartNotice() {
    const pending = ((st.config && st.config.pending_restart) || []).map(fieldOf).filter(shownOnPage);
    const info = restartInfo();
    if (info.requested) return [note('info', t('restart.running'))];
    if (!pending.length) return [];
    const names = pending.slice(0, 4).map(label).join(t('listSeparator')) + (pending.length > 4 ? t('listSeparator') + '…' : '');
    const text = [t('restart.pending', { fields: names })];
    if (info.restore_pending) text.push(' ' + t('restart.withRestore'));
    if (!info.available) text.push(' ' + t('restart.manual'));
    return [note('info', text, info.available ? button('settingsRestartNow', t('restart.now'), restartVeer, { changes: true }) : null)];
  }

  async function restartVeer() {
    const info = restartInfo();
    const message = [t(info.hot ? 'restart.confirmHot' : 'restart.confirmCold')];
    if (info.restore_pending) message.push(t('restart.withRestore'));
    const confirmed = await app.confirmAction({ title: t('restart.confirmTitle'), message: message.join('\n\n'), confirmText: t('restart.submit') });
    if (!confirmed) return;
    const moved = panelAddress();
    const started = await run('restart', () => call('POST', 'restart', {}));
    if (started) watchRestart(moved);
  }

  // Waits for the daemon to come back, then reloads; a panel that moved
  // is opened at its new address instead.
  async function watchRestart(moved) {
    const before = st.system && st.system.started_at;
    const text = h('p', { attrs: { role: 'status' } }, moved ? t('restart.moved', { url: moved }) : t('restart.progress'));
    const slow = h('p', { attrs: { hidden: true } }, t('restart.slow'));
    const dialog = openDialog({
      id: 'settingsRestartModal',
      title: t('restart.title'),
      dismissible: false,
      body: [h('div', { className: 'settings-progress', attrs: { 'aria-hidden': 'true' } }), text, slow],
      open: (self) => self.setActions(moved ? [dialogButton(t('restart.open'), () => { window.location.href = moved; })] : [])
    });
    if (typeof app.stopPolling === 'function') app.stopPolling();
    if (moved) return;
    const since = Date.now();
    for (;;) {
      await new Promise((resolve) => window.setTimeout(resolve, RESTART_POLL_MS));
      const started = await startedAt();
      if (started === 'signed-out' || (started && started !== before)) { window.location.reload(); return; }
      if (slow.hidden && Date.now() - since > RESTART_SLOW_MS) {
        slow.hidden = false;
        dialog.setActions([dialogButton(t('progress.reload'), () => window.location.reload())]);
      }
    }
  }

  async function startedAt() {
    try {
      if (!(await fetch('/readyz', { cache: 'no-store' })).ok) return null;
      const response = await fetch('/api/settings/system', { credentials: 'same-origin', cache: 'no-store', headers: { 'X-Veer-Background': '1' } });
      if (response.status === 401) return 'signed-out';
      const system = response.ok ? await response.json() : null;
      return system && system.started_at;
    } catch (_) {
      return null;
    }
  }

  // Beside how long Veer runs: the button that restarts it, and what that
  // does or why it cannot.
  function restartControl() {
    const info = restartInfo();
    return h('span', 'settings-restart', [
      button('settingsRestart', t('restart.title'), restartVeer, { changes: true, disabled: !info.available || info.requested, busy: st.busy === 'restart' }),
      tip(t(!info.available ? 'restart.unavailable' : info.hot ? 'restart.hintHot' : 'restart.hint'))
    ]);
  }

  // ---- the page ----

  const cards = [
    ['backup', 'settingsBackupBody', renderBackup],
    ['certificate', 'settingsCertificateBody', renderCertificate],
    ['system', 'settingsSystemBody', renderSystem]
  ];

  function cardContent(part, draw) {
    if (st[part]) return draw(st[part]);
    if (!st.errors[part]) return [h('p', 'settings-hint', app.t('common.loading'))];
    return [line(t('loadFailed'), st.errors[part], button('settingsRetry-' + part, app.t('common.retry'), () => load(part)))];
  }

  function sectionName(name) { return name.charAt(0).toUpperCase() + name.slice(1); }

  function chooseSection(name, focus) {
    if (!SECTIONS.includes(name) || st.section === name) return;
    st.section = name;
    render();
    if (focus) app.$('settingsTab-' + name).focus();
  }

  // The sub-tabs: arrows, Home and End move between them.
  function wireSectionTabs() {
    const list = app.$('settingsTabs');
    if (!list || list.dataset.wired) return;
    list.dataset.wired = '1';
    list.addEventListener('click', (event) => {
      const tab = event.target.closest('[data-section]');
      if (tab) chooseSection(tab.dataset.section, false);
    });
    list.addEventListener('keydown', (event) => {
      const at = SECTIONS.indexOf(st.section);
      const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: SECTIONS.length - 1 }[event.key];
      if (to === undefined) return;
      event.preventDefault();
      chooseSection(SECTIONS[(to + SECTIONS.length) % SECTIONS.length], true);
    });
  }

  // Draws the page again in place: what is selected, focused, opened or
  // typed stays.
  function render() {
    if (app.state.activeTab !== 'settings') return;
    const banner = app.$('settingsReadOnly');
    if (!banner) return;
    wireSectionTabs();
    banner.hidden = !readOnly();
    app.patchChildren(banner, [app.icon(ICON_LOCK), h('span', {}, t('readOnly.banner'))]);
    SECTIONS.forEach((name) => {
      const tab = app.$('settingsTab-' + name);
      const chosen = name === st.section;
      tab.setAttribute('aria-selected', String(chosen));
      tab.tabIndex = chosen ? 0 : -1;
      app.$('settingsPanel-' + name).hidden = !chosen;
    });
    const notice = app.$('settingsNotice');
    const notes = renderRestartNotice();
    notice.hidden = !notes.length;
    app.patchChildren(notice, notes);
    ['general', 'dataplane', 'plugins'].forEach((name) => {
      const body = app.$('settings' + sectionName(name) + 'Body');
      app.patchChildren(body, renderConfigSection(name).filter(Boolean));
      body.setAttribute('aria-busy', String(!st.config && !st.errors.config));
    });
    cards.forEach(([part, id, draw]) => {
      const body = app.$(id);
      app.patchChildren(body, cardContent(part, draw).filter(Boolean));
      body.setAttribute('aria-busy', String(!st[part] && !st.errors[part]));
    });
    const bar = app.$('settingsSaveBar');
    const saving = renderSaveBar();
    bar.hidden = !saving.length || readOnly();
    app.patchChildren(bar, saving);
  }
  app.renderSettings = render;

  app.refreshLocalizedUI = (function wrapRefreshLocalizedUI(original) {
    return function refreshLocalizedUIWithSettings() {
      if (typeof original === 'function') original();
      render();
    };
  })(app.refreshLocalizedUI);
})();
