(function () {
  'use strict';

  // The Settings page: full backups and restores, the panel's certificate,
  // the version and its maintenance commands, and what this browser keeps
  // about the panel. Diagnostics only looks; what changes the installation
  // itself is here.
  const app = window.VeerApp;
  if (!app) return;

  const ICON_COPY = 'M9 9h10a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V10a1 1 0 0 1 1-1Z M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1';
  const ICON_CHECK = 'M5 12.5l4.5 4.5L19 7.5';
  const ICON_LOCK = 'M7 11h10a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1Z M8.5 11V8a3.5 3.5 0 0 1 7 0v3 M12 14.5v2';
  const BOOTSTRAP = 'bash <(curl -fsSL https://raw.githubusercontent.com/Unicode01/veer/refs/heads/main/bootstrap.sh)';
  const ADMIN_TOKEN_COMMAND = 'veer token reset --plugin-admin';
  const PEM_MAX_BYTES = 256 * 1024;
  const RESTART_POLL_MS = 1500;
  const RESTART_SLOW_MS = 45000;

  const st = app.state.settings = {
    system: null,
    certificate: null,
    backup: null,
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

  // Every request carries the administrator token this tab has, if any.
  function call(method, path, body) {
    return app.pluginAdminAPICall(method, '/api/settings/' + path, body);
  }

  // What went wrong, in the panel's language where the server sent a code
  // the page knows.
  function failure(error) {
    const code = error && error.payload && error.payload.code;
    const message = error && error.message ? error.message : String(error);
    const key = 'settings.error.' + code;
    const text = code ? app.t(key, { message }) : key;
    return text === key ? message : text;
  }

  function reportFailure(error) {
    if (error && error.message === 'unauthorized') return;
    app.notify('error', failure(error));
  }

  // One action at a time; the page shows which. What takes the
  // administrator token asks for it first, and again when the server does
  // not take the one this tab has. Resolves to undefined when the action
  // failed (and said so) or the token was not given.
  async function run(name, task, admin) {
    if (st.busy) return undefined;
    let allowed = !admin || app.getPluginAdminToken() !== '';
    for (;;) {
      if (!allowed && !(await unlock())) return undefined;
      st.busy = name;
      render();
      try {
        return await task();
      } catch (error) {
        if (!admin || error.status !== 403) {
          reportFailure(error);
          return undefined;
        }
        allowed = false;
        app.clearPluginAdminToken();
      } finally {
        st.busy = '';
        st.progress = -1;
        render();
      }
    }
  }

  async function load(part) {
    const before = JSON.stringify([st[part], st.errors[part]]);
    try {
      st[part] = await call('GET', part);
      delete st.errors[part];
    } catch (error) {
      if (error.message === 'unauthorized') return;
      st.errors[part] = failure(error);
    }
    // While a restore waits this is read every 5 s: no news, no new buttons.
    if (JSON.stringify([st[part], st.errors[part]]) !== before) render();
  }

  // The page changes only when someone does something here, so the 5 s
  // refresh reads it again only after a failure or while a restore waits.
  app.loadSettings = function loadSettings() {
    const settled = st.system && st.certificate && st.backup && !Object.keys(st.errors).length;
    if (app.state.pollRequestContext && (st.busy || (settled && !st.backup.pending))) return Promise.resolve();
    render();
    return Promise.all(['system', 'certificate', 'backup'].map(load)).then(() => app.markDataFresh());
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
    button.addEventListener('click', async () => {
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
    });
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
    item.addEventListener('click', onClick);
    return item;
  }

  function check(id, checked, label, hint, onChange, options) {
    const opts = options || {};
    const input = h('input', { attrs: { type: 'checkbox', id, 'aria-describedby': id + 'Hint' } });
    input.checked = checked;
    input.disabled = !!st.busy || (opts.changes && readOnly());
    input.addEventListener('change', () => onChange(input.checked));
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

  function note(tone, children, action) {
    return h('div', { className: 'settings-note is-' + tone }, [h('div', 'settings-note-text', children), action || null]);
  }

  function state(tone, text) { return h('span', 'popover-state is-' + tone, text); }

  // Label and value rows; a long value takes a line of its own on a phone.
  function facts(rows) {
    return h('dl', 'settings-facts', rows.filter(Boolean).map(([label, value, long]) =>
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

  // ---- the administrator token ----

  // Asks for the token (kept in this tab, as on the Plugins page) and
  // resolves to whether the server takes it.
  function unlock() {
    const configured = !st.system || st.system.administrator.configured;
    const error = errorLine();
    const token = h('input', { attrs: { type: 'password', id: 'settingsAdminToken', autocomplete: 'off', spellcheck: 'false', 'data-1p-ignore': 'true', 'data-lpignore': 'true', 'data-bwignore': 'true', 'data-form-type': 'other' } });
    const body = configured
      ? [h('p', {}, t('unlock.message')), h('label', { className: 'settings-field', attrs: { for: 'settingsAdminToken' } }, [h('span', {}, t('unlock.token')), token]), error]
      : [h('p', {}, t('unlock.none')), codeLine(ADMIN_TOKEN_COMMAND, t('copy.command'))];
    const dialog = openDialog({
      id: 'settingsUnlockModal',
      title: t('unlock.title'),
      body,
      async submit(self) {
        const value = token.value.trim();
        if (!value) { setError(error, t('unlock.required')); token.focus(); return; }
        app.setPluginAdminToken(value);
        self.locked = true;
        let granted = false;
        try {
          granted = (await app.pluginAdminAPICall('GET', '/api/plugin-admin/status')).authorized === true;
          if (!granted) setError(error, t('unlock.wrong'));
        } catch (err) {
          setError(error, failure(err));
        }
        self.locked = false;
        if (!granted) { app.clearPluginAdminToken(); token.select(); return; }
        self.close(true);
      },
      open(self) {
        self.setActions(configured
          ? [dialogButton(app.t('common.cancel'), () => self.close(), { cancel: true }), dialogButton(t('unlock.submit'), null, { submit: true })]
          : [dialogButton(app.t('common.close'), () => self.close(), { cancel: true })]);
        token.addEventListener('input', () => setError(error, ''));
      }
    });
    return dialog.closed.then((value) => value === true);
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
    const made = await run('export', () => call('POST', 'backup/export', { include_secrets: secrets }), secrets);
    if (!made) return;
    saveFile(made.url, made.name);
    app.notify('success', t('export.done', { name: made.name, size: app.formatBytes(made.bytes) }));
  }

  function sendBackup(file) {
    return new Promise((resolve, reject) => {
      const request = new XMLHttpRequest();
      request.open('POST', '/api/settings/backup/upload?name=' + encodeURIComponent(file.name));
      const headers = app.authHeaders('POST', { 'Content-Type': 'application/gzip', 'X-Veer-Plugin-Admin': app.getPluginAdminToken() });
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
    const status = await run('upload', () => sendBackup(file), true);
    if (status) showCandidate(status);
  }

  function showCandidate(status) {
    st.backup = status;
    st.panelAccess = false;
    render();
    const box = document.getElementById('settingsCandidate');
    if (box) { box.focus({ preventScroll: true }); box.scrollIntoView({ block: 'nearest' }); }
  }

  async function updateBackup(name, request, admin) {
    const status = await run(name, request, admin);
    if (!status) return false;
    st.backup = status;
    render();
    return true;
  }

  function discardCandidate() {
    return updateBackup('discard', () => call('DELETE', 'backup/upload'));
  }

  async function dropRestore() {
    if (await updateBackup('cancel', () => call('DELETE', 'backup/restore'), true)) app.notify('success', t('pending.dropped'));
  }

  async function restoreCandidate() {
    const candidate = st.backup && st.backup.candidate;
    if (!candidate) return;
    const access = st.panelAccess && candidate.panel_access.available;
    const parts = [t('restore.confirm.message', { time: when(candidate.created_at), host: candidate.hostname || t('unknownHost') })];
    if (access) parts.push(t('restore.confirm.access'));
    parts.push(t('restore.confirm.safety'));
    const confirmed = await app.confirmAction({ title: t('restore.confirm.title'), message: parts.join('\n\n'), confirmText: t('restore.confirm.submit'), danger: true });
    if (!confirmed) return;
    const started = await run('restore', () => call('POST', 'backup/restore', { id: candidate.id, panel_access: access }), true);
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
    const made = await run('saved', () => call('POST', 'backup/saved/' + encodeURIComponent(name) + '/download'), true);
    if (made) saveFile(made.url, made.name);
  }

  async function openSaved(name) {
    const status = await run('open', () => call('POST', 'backup/saved/' + encodeURIComponent(name) + '/open'), true);
    if (status) showCandidate(status);
  }

  async function deleteSaved(item) {
    const confirmed = await app.confirmAction({ title: t('saved.deleteTitle'), message: t('saved.deleteMessage', { time: when(item.created_at) }), confirmText: app.t('common.delete'), danger: true });
    if (confirmed) await updateBackup('saved', () => call('DELETE', 'backup/saved/' + encodeURIComponent(item.name)), true);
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
      h('table', 'settings-compare', [
        h('thead', {}, h('tr', {}, [h('th', { attrs: { scope: 'col' } }, t('candidate.contents')), h('th', { attrs: { scope: 'col' } }, t('candidate.now')), h('th', { attrs: { scope: 'col' } }, t('candidate.after'))])),
        h('tbody', {}, body.length ? body : h('tr', {}, h('td', { attrs: { colspan: '3' } }, t('candidate.empty'))))
      ]),
      plugins.length ? h('div', 'settings-plugins', [
        h('h4', {}, t('candidate.plugins')),
        same ? h('p', {}, t(differing.length ? 'candidate.pluginsSame' : 'candidate.pluginsAllSame', { count: same })) : null,
        differing.length ? h('ul', {}, differing.map(pluginRow)) : null
      ]) : null,
      access.available
        ? check('settingsPanelAccess', st.panelAccess, t('access.label'), t(st.panelAccess ? (access.certificate_missing ? 'access.onSelfSigned' : 'access.on') : 'access.off'), (value) => { st.panelAccess = value; render(); }, { changes: true })
        : h('p', 'settings-hint', access.error ? t('access.unusable', { message: access.error }) : t('access.none')),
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
    file.addEventListener('change', () => { const chosen = file.files[0]; file.value = ''; chooseBackup(chosen); });
    const last = backup.last_restore;
    const saved = backup.saved || [];
    const waiting = backup.pending || backup.restarting;
    const restore = [
      line(t('restore.title'), t('restore.hint'), [file, button('settingsChooseBackup', uploadLabel(), () => file.click(), { changes: true, disabled: waiting, busy: st.busy === 'upload' })])
    ];
    if (waiting) {
      restore.push(note('warn', t(backup.restarting ? 'pending.restarting' : 'pending.message'),
        backup.restarting ? null : button('settingsDropRestore', t('pending.drop'), dropRestore, { changes: true })));
    } else if (backup.candidate) {
      restore.push(candidateBox(backup.candidate));
    }
    if (last && !backup.candidate && !waiting) {
      const applied = last.outcome === 'applied';
      restore.push(h('p', 'settings-hint', [state(applied ? 'ok' : 'bad', t('last.' + last.outcome)), ' ' + when(last.finished_at) + (last.error ? ' · ' + last.error : '')]));
    }
    return [
      block([
        line(t('export.title'), t('export.hint'), button('settingsExportBackup', t(st.busy === 'export' ? 'export.working' : 'export.action'), exportBackup, { primary: true, busy: st.busy === 'export' })),
        check('settingsIncludeSecrets', st.includeSecrets, t('secrets.label'), t(st.includeSecrets ? 'secrets.included' : 'secrets.off'), (value) => { st.includeSecrets = value; render(); }),
        st.includeSecrets ? note('warn', t('secrets.on')) : null
      ]),
      block(restore),
      saved.length ? block([line(t('saved.title'), t('saved.hint', { directory: backup.directory })), h('ul', 'settings-list', saved.map(savedRow))]) : null
    ];
  }

  // ---- the certificate ----

  function certificateFacts(certificate) {
    const names = (certificate.dns_names || []).concat(certificate.ip_addresses || []);
    const issuer = certificate.self_signed ? t('certificate.selfSigned') : [certificate.issuer_common_name, certificate.issuer_organization].filter(Boolean).join(' · ') || app.t('common.dash');
    const left = Math.floor((new Date(certificate.not_after).getTime() - Date.now()) / 86400000);
    return facts([
      [t('certificate.fingerprint'), [fingerprint(certificate.sha256), copyButton(certificate.sha256, t('copy.fingerprint'))], true],
      [t('certificate.subject'), [certificate.common_name, certificate.organization].filter(Boolean).join(' · ') || app.t('common.dash')],
      [t('certificate.names'), h('span', 'popover-chips', names.map((name) => h('span', 'popover-chip mono', name))), true],
      [t('certificate.issuer'), issuer],
      [t('certificate.validity'), [h('span', 'settings-range', [h('span', {}, day(certificate.not_before) + ' –'), h('span', {}, day(certificate.not_after))]), h('span', 'settings-aside', left >= 0 ? t('certificate.daysLeft', { count: left.toLocaleString(app.state.locale) }) : t('certificate.expired'))]],
      [t('certificate.key'), mono(certificate.key_type)]
    ]);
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

  function renderCertificate(status) {
    if (!status.enabled) {
      return [block([line(t('plain.title'), t('plain.hint')), codeLine('"web_tls": true', t('copy.setting')), h('p', 'settings-hint', t('plain.after'))])];
    }
    const certificate = status.certificate;
    const uploaded = status.origin !== 'generated';
    return [
      block([
        line(state('ok', t('certificate.on')), t('origin.' + status.origin, { path: status.path }),
          button('settingsDownloadCertificate', t('certificate.download'), () => saveFile('/api/settings/certificate/download', 'veer-panel.crt'), { disabled: !certificate })),
        st.certificateChanged ? note('info', t('certificate.reload'), button('settingsReload', t('certificate.reloadAction'), () => window.location.reload())) : null,
        certificate ? certificateNotes(certificate) : null,
        certificate ? certificateFacts(certificate) : null
      ]),
      block([
        line(t('replace.title'), t('replace.hint'), button('settingsUploadCertificate', t('replace.action'), openUpload, { changes: true })),
        uploaded
          ? line(t('selfSigned.title'), t('selfSigned.hint'), button('settingsSelfSigned', t('selfSigned.action'), () => useSelfSigned(false), { changes: true }))
          : line(t('renew.title'), t('renew.hint'), button('settingsRenewCertificate', t('renew.action'), () => useSelfSigned(true), { changes: true }))
      ])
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

  function commandItem(title, hint, command) {
    return h('div', 'settings-command', [h('div', 'settings-text', [h('h4', {}, title), hint ? h('p', {}, hint) : null]), codeLine(command, t('copy.command'))]);
  }

  function renderSystem(system) {
    const helper = kernelHelper(system.kernel_helper);
    const rollback = system.rollback || {};
    const commit = system.revision
      ? [mono(system.revision.slice(0, 12)), copyButton(system.revision, t('copy.revision')), h('span', 'settings-aside', [system.modified ? t('version.modified') : '', system.commit_time ? day(system.commit_time) : ''].filter(Boolean).join(' · '))]
      : app.t('common.unknown');
    return [
      block([
        facts([
          [t('version.version'), [mono(system.version), h('span', 'settings-aside', t(system.release ? 'version.release' : 'version.development'))]],
          [t('version.commit'), commit],
          [t('version.platform'), [mono(system.platform), h('span', 'settings-aside', [system.edition || t('version.full'), system.kernel_release ? t('version.kernel', { release: system.kernel_release }) : ''].filter(Boolean).join(' · '))]],
          [t('version.helper'), [helper.value, helper.hint ? h('span', 'settings-aside', helper.hint) : null]],
          [t('version.rollback'), rollback.present ? [state('ok', t('rollback.present')), h('span', 'settings-aside', app.formatBytes(rollback.bytes) + ' · ' + when(rollback.saved_at))] : state('unknown', t('rollback.absent'))],
          [t('version.started'), when(system.started_at)]
        ])
      ]),
      block([
        line(t('commands.title'), t('commands.hint')),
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
    const select = h('select', { className: 'settings-select', attrs: { id: 'settingsStartPage', 'aria-label': t('start.title') } }, startPageOptions(chosen));
    select.value = chosen;
    select.addEventListener('change', () => {
      app.setStartPage(select.value);
      app.notify('success', t('start.saved'));
    });
    return [block([line(t('start.title'), t('start.hint'), select)])];
  }

  // ---- the page ----

  const cards = [
    ['backup', 'settingsBackupBody', renderBackup],
    ['certificate', 'settingsCertificateBody', renderCertificate],
    ['system', 'settingsSystemBody', renderSystem],
    ['', 'settingsPreferencesBody', renderPreferences]
  ];

  function cardContent(part, draw) {
    if (!part || st[part]) return draw(st[part]);
    if (!st.errors[part]) return [h('p', 'settings-hint', app.t('common.loading'))];
    return [line(t('loadFailed'), st.errors[part], button('settingsRetry-' + part, app.t('common.retry'), () => load(part)))];
  }

  // Draws the cards again; what had the focus keeps it.
  function render() {
    if (app.state.activeTab !== 'settings') return;
    const banner = app.$('settingsReadOnly');
    if (!banner) return;
    banner.hidden = !readOnly();
    banner.replaceChildren(app.icon(ICON_LOCK), h('span', {}, t('readOnly.banner')));
    const focused = document.activeElement && document.activeElement.id;
    cards.forEach(([part, id, draw]) => {
      const body = app.$(id);
      const inside = focused && body.contains(document.activeElement);
      body.replaceChildren(...cardContent(part, draw).filter(Boolean));
      body.setAttribute('aria-busy', String(!!part && !st[part] && !st.errors[part]));
      const again = inside ? document.getElementById(focused) : null;
      if (again) again.focus({ preventScroll: true });
    });
  }
  app.renderSettings = render;

  app.refreshLocalizedUI = (function wrapRefreshLocalizedUI(original) {
    return function refreshLocalizedUIWithSettings() {
      if (typeof original === 'function') original();
      render();
    };
  })(app.refreshLocalizedUI);
})();
