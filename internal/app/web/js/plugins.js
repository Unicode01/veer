(function () {
  const app = window.VeerApp;
  if (!app) return;

  const pluginUIRPCMaxInflight = 32;
  const pluginUIRPCMaxPayloadBytes = 2 * 1024 * 1024;
  const pluginUIRPCMaxPendingBytes = 4 * 1024 * 1024;
  const pluginUIRPCRateWindowMs = 10 * 1000;
  const pluginUIRPCRateLimit = 120;
  // What a page asks this soon after input, after it was opened or after one
  // of its changes was answered belongs to that; later requests without new
  // input are the page's own refresh.
  const pluginUIActivityMs = 10 * 1000;
  const pluginUIAssetTextMaxBytes = 1024 * 1024;
  const pluginUIAssetDataMaxBytes = 4 * 1024 * 1024;
  const pluginFrameRPCStates = new WeakMap();
  let pluginUIConfirmFrame = null;

  function listText(values) {
    if (!Array.isArray(values) || values.length === 0) return '';
    return values.filter(Boolean).join(', ');
  }

  function pluginStatusInfo(plugin) {
    const status = String(plugin && plugin.status || '').toLowerCase();
    if (status === 'builtin') return { badge: 'kernel', text: app.t('plugins.status.builtin') };
    if (status === 'active') return { badge: 'running', text: app.t('plugins.status.active') };
    if (status === 'disabled') return { badge: 'disabled', text: app.t('plugins.status.disabled') };
    if (status === 'error') return { badge: 'error', text: app.t('plugins.status.error') };
    if (status === 'pending') return { badge: 'warning', text: app.t('plugins.status.pending') };
    return { badge: 'disabled', text: status || app.t('common.dash') };
  }

  function pluginStabilityInfo(plugin) {
    const stability = String(plugin && plugin.stability || 'lab').toLowerCase();
    if (stability === 'stable') return { className: 'is-stable', text: app.t('plugins.stability.stable') };
    if (stability === 'preview') return { className: 'is-preview', text: app.t('plugins.stability.preview') };
    if (stability === 'deprecated') return { className: 'is-deprecated', text: app.t('plugins.stability.deprecated') };
    return { className: 'is-lab', text: app.t('plugins.stability.lab') };
  }

  function pluginStabilityBadgeNode(plugin) {
    const info = pluginStabilityInfo(plugin);
    return app.createNode('span', {
      className: 'plugin-stability-badge ' + info.className,
      text: info.text,
      title: app.t('plugins.stability') + ': ' + info.text
    });
  }

  function pluginRuntimeModeText(mode) {
    const value = String(mode || '').toLowerCase();
    if (value === 'builtin') return app.t('plugins.runtime.builtin');
    if (value === 'dataplane') return app.t('plugins.runtime.dataplane');
    if (value === 'control') return app.t('plugins.runtime.control');
    if (value === 'disabled') return app.t('plugins.runtime.disabled');
    if (value === 'error') return app.t('plugins.runtime.error');
    if (value === 'registered') return app.t('plugins.runtime.registered');
    if (value === 'invalid') return app.t('plugins.runtime.invalid');
    return value || app.t('common.dash');
  }

  function pluginRuntimeSummary(plugin) {
    const runtime = plugin && plugin.runtime ? plugin.runtime : null;
    if (!runtime) return '';
    const parts = [
      pluginRuntimeModeText(runtime.mode),
      app.t('plugins.runtime.attachable') + ': ' + (runtime.attachable ? app.t('common.yes') : app.t('common.no')),
      app.t('plugins.runtime.attached') + ': ' + (runtime.attached ? app.t('common.yes') : app.t('common.no'))
    ];
    if (typeof runtime.attachment_count === 'number') parts.push(app.t('plugins.runtime.attachments') + ': ' + runtime.attachment_count);
    if (runtime.error) parts.push(app.t('plugins.error') + ': ' + runtime.error);
    if (runtime.reason) parts.push(runtime.reason);
    return parts.filter(Boolean).join(' | ');
  }

  let pluginDetailLayer = null;

  function textOrDash(value) {
    const text = String(value == null ? '' : value).trim();
    return text || app.t('common.dash');
  }

  function detailRow(label, value) {
    const text = String(value == null ? '' : value).trim();
    if (!text) return null;
    return { label, value: text };
  }

  function pluginObjectDetail(object) {
    const programs = Array.isArray(object && object.programs) ? object.programs : [];
    const parts = [
      object && object.path,
      object && object.status ? 'status=' + object.status : '',
      object && typeof object.program_count === 'number' ? 'programs=' + object.program_count : (programs.length ? 'programs=' + programs.length : ''),
      object && typeof object.map_count === 'number' ? 'maps=' + object.map_count : '',
      object && object.error ? app.t('plugins.error') + ': ' + object.error : '',
      object && object.description
    ].filter(Boolean);
    const programText = programs.map((program) => [
      program.id,
      program.section,
      program.type
    ].filter(Boolean).join(' / ')).filter(Boolean).join(', ');
    if (programText) parts.push(programText);
    return parts.join(' | ');
  }

  function pluginHookDetail(hook) {
    const engine = String(hook && hook.engine || '').toLowerCase();
    const netfilter = engine === 'netfilter';
    return [
      engine ? engine.toUpperCase() : '',
      netfilter && hook && hook.family ? 'family=' + hook.family : '',
      netfilter && hook && hook.hook ? 'hook=' + hook.hook : '',
      netfilter && hook && hook.phase ? 'phase=' + hook.phase : '',
      netfilter && hook && hook.namespace ? 'namespace=' + hook.namespace : '',
      !netfilter && hook && hook.attach,
      !netfilter && hook && hook.stage,
      hook && typeof hook.priority === 'number' ? 'priority=' + hook.priority : '',
      hook && hook.program,
      hook && hook.mode,
      hook && Array.isArray(hook.before) && hook.before.length ? 'before=' + hook.before.join(',') : '',
      hook && Array.isArray(hook.after) && hook.after.length ? 'after=' + hook.after.join(',') : '',
      pluginPacketMetadataDetail(hook && hook.packet_metadata),
      hook && Array.isArray(hook.context) && hook.context.length ? 'ctx=' + hook.context.join(',') : '',
      hook && Array.isArray(hook.interfaces) && hook.interfaces.length ? 'if=' + hook.interfaces.join(',') : ''
    ].filter(Boolean).join(' | ');
  }

  function pluginPacketMetadataDetail(bindings) {
    if (!Array.isArray(bindings) || !bindings.length) return '';
    return 'metadata=' + bindings.map((binding) => [
      's' + String(binding && binding.slot != null ? binding.slot : 0),
      binding && binding.namespace,
      binding && binding.schema_version ? 'v' + binding.schema_version : '',
      binding && binding.max_bytes ? String(binding.max_bytes) + 'B' : '',
      binding && binding.access
    ].filter(Boolean).join(':')).join(',');
  }

  function pluginMetricNumber(value) {
    const number = Number(value || 0);
    if (!Number.isFinite(number)) return app.t('common.dash');
    try {
      return new Intl.NumberFormat(app.state.locale || undefined, { maximumFractionDigits: 3 }).format(number);
    } catch (_) {
      return String(number);
    }
  }

  function pluginMetricIdentity(metric) {
    const name = String(metric && metric.name || '').trim() || app.t('plugins.metrics.title');
    const labels = metric && metric.labels && typeof metric.labels === 'object' ? metric.labels : {};
    const entries = Object.keys(labels).sort().map((key) => key + '=' + String(labels[key]));
    return entries.length ? name + '{' + entries.join(', ') + '}' : name;
  }

  function pluginMetricDetail(metric) {
    return [
      metric && metric.type,
      pluginMetricNumber(metric && metric.value),
      metric && metric.updated_at
    ].filter(Boolean).join(' | ');
  }

  function pluginAttachmentMetricDetail(attachment) {
    const total = attachment && attachment.metrics && attachment.metrics.total;
    if (!total || typeof total !== 'object') return '';
    return [
      app.t('plugins.metrics.packets') + '=' + pluginMetricNumber(total.packets),
      app.t('plugins.metrics.bytes') + '=' + pluginMetricNumber(total.bytes),
      app.t('plugins.metrics.continued') + '=' + pluginMetricNumber(total.continued_packets),
      app.t('plugins.metrics.terminal') + '=' + pluginMetricNumber(total.terminal_packets),
      Number(total.tail_call_misses || 0) ? app.t('plugins.metrics.misses') + '=' + pluginMetricNumber(total.tail_call_misses) : ''
    ].filter(Boolean).join(' / ');
  }

  function pluginAttachmentDetail(attachment) {
    const engine = String(attachment && attachment.engine || '').toLowerCase();
    const netfilter = engine === 'netfilter';
    return [
      engine ? engine.toUpperCase() : '',
      netfilter && attachment && attachment.family ? 'family=' + attachment.family : '',
      netfilter && attachment && attachment.netfilter_hook ? 'hook=' + attachment.netfilter_hook : '',
      netfilter && attachment && attachment.phase ? 'phase=' + attachment.phase : '',
      netfilter && attachment && attachment.namespace ? 'namespace=' + attachment.namespace : '',
      !netfilter && attachment && attachment.attach,
      !netfilter && attachment && attachment.stage,
      !netfilter && attachment && attachment.interface,
      attachment && attachment.status,
      attachment && attachment.program,
      attachmentPriorityParts(attachment).join(' | '),
      attachment && Array.isArray(attachment.context) && attachment.context.length ? 'ctx=' + attachment.context.join(',') : '',
      pluginPacketMetadataDetail(attachment && attachment.packet_metadata),
      attachment && attachment.filter_handle ? (netfilter ? 'kernel=' : '') + attachment.filter_handle : '',
      pluginAttachmentMetricDetail(attachment),
      attachment && attachment.error ? app.t('plugins.error') + ': ' + attachment.error : ''
    ].filter(Boolean).join(' | ');
  }

  function pluginDetailsSections(plugin) {
    const item = plugin || {};
    const runtime = item.runtime && typeof item.runtime === 'object' ? item.runtime : null;
    const info = pluginStatusInfo(item);
    const capabilities = Array.isArray(item.capabilities) ? item.capabilities.filter(Boolean) : [];
    const vifs = Array.isArray(item.virtual_interfaces) ? item.virtual_interfaces : [];
    const objects = Array.isArray(item.objects) ? item.objects : [];
    const hooks = Array.isArray(item.hooks) ? item.hooks : [];
    const attachments = runtime && Array.isArray(runtime.attachments) ? runtime.attachments : [];
    const metrics = runtime && Array.isArray(runtime.metrics) ? runtime.metrics : [];
    const sections = [];

    sections.push({
      title: app.t('plugins.detail.runtime'),
      rows: [
        detailRow('ID', item.id),
        detailRow(app.t('common.status'), info.text),
        detailRow(app.t('plugins.stability'), pluginStabilityInfo(item).text),
        detailRow(app.t('plugins.detail.mode'), runtime ? pluginRuntimeModeText(runtime.mode) : ''),
        detailRow(app.t('plugins.runtime.attachable'), runtime ? (runtime.attachable ? app.t('common.yes') : app.t('common.no')) : ''),
        detailRow(app.t('plugins.runtime.attached'), runtime ? (runtime.attached ? app.t('common.yes') : app.t('common.no')) : ''),
        detailRow(app.t('plugins.runtime.attachments'), runtime && typeof runtime.attachment_count === 'number' ? String(runtime.attachment_count) : ''),
        detailRow(app.t('plugins.kind'), item.kind),
        detailRow(app.t('plugins.version'), item.version),
        detailRow(app.t('plugins.source'), item.source),
        detailRow(app.t('plugins.error'), item.error || (runtime && runtime.error)),
        detailRow(app.t('plugins.detail.reason'), runtime && runtime.reason),
        detailRow(app.t('plugins.detail.description'), item.description)
      ].filter(Boolean)
    });

    const capabilityRows = [];
    if (capabilities.length) capabilityRows.push(detailRow(app.t('plugins.capabilities'), capabilities.join(', ')));
    vifs.forEach((vif) => {
      capabilityRows.push(detailRow(vif.id || app.t('plugins.virtualInterfaces'), [
        vif.type ? 'type=' + vif.type : '',
        vif.description || ''
      ].filter(Boolean).join(' | ')));
    });
    if (capabilityRows.length) {
      sections.push({
        title: app.t('plugins.detail.capabilitySurface'),
        rows: capabilityRows.filter(Boolean)
      });
    }

    if (objects.length) {
      sections.push({
        title: app.t('plugins.objects'),
        rows: objects.map((object) => detailRow(object.id || app.t('plugins.objects'), pluginObjectDetail(object))).filter(Boolean)
      });
    }

    if (hooks.length) {
      sections.push({
        title: app.t('plugins.hooks'),
        rows: hooks.map((hook) => detailRow(hook.id || app.t('plugins.hooks'), pluginHookDetail(hook))).filter(Boolean)
      });
    }

    if (attachments.length) {
      sections.push({
        title: app.t('plugins.runtime.attachments'),
        rows: attachments.map((attachment) => detailRow(attachment.hook_id || app.t('plugins.runtime.attachments'), pluginAttachmentDetail(attachment))).filter(Boolean)
      });
    }

    if (metrics.length) {
      sections.push({
        title: app.t('plugins.metrics.title'),
        rows: metrics.map((metric) => detailRow(pluginMetricIdentity(metric), pluginMetricDetail(metric))).filter(Boolean)
      });
    }

    return sections.filter((section) => section.rows && section.rows.length);
  }

  function pluginDetailsPlainText(plugin) {
    return pluginDetailsSections(plugin).map((section) => {
      const rows = section.rows.map((row) => row.label + ': ' + row.value);
      return [section.title].concat(rows).join('\n');
    }).join('\n\n');
  }

  function pluginDetailSectionNode(section, index) {
    return app.popoverSection({
      className: 'plugin-detail-section',
      title: section.title,
      summary: String(section.rows.length),
      open: index === 0,
      children: app.popoverRows(section.rows.map((row) => ({ label: row.label, value: row.value })), { className: 'plugin-detail-breakdown' })
    });
  }

  function pluginDetailContent(plugin) {
    const item = plugin || {};
    const info = pluginStatusInfo(item);
    const manageButton = !item.builtin && item.id && item.id !== 'veer_core'
      ? app.createNode('button', {
          className: 'popover-action plugin-detail-manage',
          text: app.t('plugins.manager.action'),
          attrs: { type: 'button' }
        })
      : null;
    if (manageButton && typeof manageButton.addEventListener === 'function') {
      manageButton.addEventListener('click', () => {
        hidePluginPopover();
        if (typeof app.openPluginManager === 'function') {
          app.openPluginManager('plugin', { pluginID: item.id, tab: 'overview' });
        }
      });
    }
    const meta = [
      item.id,
      item.kind,
      item.version
    ].filter(Boolean).join(' / ');
    const sections = pluginDetailsSections(item);
    return [
      app.popoverHeader({
        className: 'plugin-detail-header',
        title: item.name || item.id || app.t('plugins.details'),
        meta: meta || app.t('common.dash'),
        aside: [app.createStatusBadgeNode(info, ''), pluginStabilityBadgeNode(item)].filter(Boolean),
        actions: manageButton,
        closeClassName: 'plugin-detail-close',
        onClose: () => hidePluginPopover({ restoreFocus: true })
      }),
      sections.length
        ? app.createNode('div', {
            className: 'popover-sections plugin-detail-sections',
            children: sections.map(pluginDetailSectionNode)
          })
        : app.createNode('p', {
            className: 'popover-empty',
            text: app.t('plugins.detail.empty')
          })
    ];
  }

  function pluginPopoverLayer() {
    if (!pluginDetailLayer) {
      pluginDetailLayer = app.createFloatingLayer({
        id: 'pluginRuntimeTooltip',
        className: 'is-wide plugin-detail-popover',
        role: 'dialog',
        placement: { align: 'start', maxHeight: 440 }
      });
    }
    return pluginDetailLayer;
  }

  function hidePluginPopover(options) {
    if (pluginDetailLayer) pluginDetailLayer.hide(options && options.restoreFocus ? { restoreFocus: true } : null);
  }

  function showPluginPopover(trigger, pinned) {
    if (!trigger) return;
    const pluginID = trigger.dataset ? String(trigger.dataset.pluginId || '') : '';
    const plugin = (app.state.plugins.data || []).find((item) => item && item.id === pluginID);
    if (!plugin) return;
    pluginPopoverLayer().show(trigger, pluginDetailContent(plugin), {
      pinned: pinned,
      label: plugin.name || plugin.id || app.t('plugins.details')
    });
  }

  function togglePluginPopover(trigger) {
    if (pluginDetailLayer && pluginDetailLayer.isOpenFor(trigger) && pluginDetailLayer.pinned) {
      hidePluginPopover();
      return;
    }
    showPluginPopover(trigger, true);
  }

  function attachmentChainSlot(attachment) {
    if (!attachment || typeof attachment.chain_slot !== 'number' || !Number.isFinite(attachment.chain_slot)) return 0;
    return attachment.chain_slot;
  }

  function pluginPipelineCorePriority() {
    const catalog = app.state.plugins.catalog || {};
    const runtime = catalog.runtime || {};
    if (typeof runtime.core_priority === 'number' && Number.isFinite(runtime.core_priority)) return runtime.core_priority;
    const plugins = Array.isArray(app.state.plugins.data) ? app.state.plugins.data : [];
    const core = plugins.find((plugin) => plugin && plugin.id === 'veer_core');
    const hooks = core && Array.isArray(core.hooks) ? core.hooks : [];
    const coreHook = hooks.find((hook) => hook && hook.engine === 'tc' && hook.attach === 'ingress' && hook.stage === 'forward');
    if (coreHook && typeof coreHook.priority === 'number' && Number.isFinite(coreHook.priority)) return coreHook.priority;
    return 1000;
  }

  function attachmentPriorityParts(attachment) {
    const parts = [];
    if (typeof attachment.priority === 'number') {
      const engine = String(attachment.engine || '').toLowerCase();
      parts.push((engine === 'tc' && attachment.filter_handle ? 'tc_prio=' : 'priority=') + attachment.priority);
    }
    const slot = attachmentChainSlot(attachment);
    if (typeof attachment.order === 'number' && Number.isFinite(attachment.order)) {
      parts.push('order=' + attachment.order);
    }
    if (slot > 0) parts.push('chain_slot=' + slot);
    return parts;
  }

  function pluginSortValue(plugin, key) {
    if (key === 'status') return plugin.status || '';
    if (key === 'kind') return plugin.kind || '';
    if (key === 'version') return plugin.version || '';
    if (key === 'name') return plugin.name || '';
    return plugin.id || '';
  }

  function pluginSearchValues(plugin) {
    const hooks = Array.isArray(plugin.hooks) ? plugin.hooks : [];
    const attachments = plugin && plugin.runtime && Array.isArray(plugin.runtime.attachments) ? plugin.runtime.attachments : [];
    const virtualInterfaces = Array.isArray(plugin.virtual_interfaces) ? plugin.virtual_interfaces : [];
    const objects = Array.isArray(plugin.objects) ? plugin.objects : [];
    return [
      plugin.id,
      plugin.name,
      plugin.version,
      plugin.kind,
      plugin.stability,
      plugin.status,
      plugin.source,
      plugin.error,
      plugin.description,
      plugin.asset_base_path,
      pluginRuntimeSummary(plugin),
      listText(plugin.capabilities),
      objects.map((object) => [
        object.id,
        object.path,
        object.status,
        object.error,
        object.sha256,
        object.resolved_sha256,
        object.description,
        Array.isArray(object.programs) ? object.programs.map((program) => [program.id, program.section, program.type].filter(Boolean).join(' ')).join(' ') : ''
      ].filter(Boolean).join(' ')).join(' '),
      hooks.map((hook) => [hook.id, hook.engine, hook.attach, hook.stage, hook.family, hook.hook, hook.phase, hook.namespace, hook.program, hook.mode, Array.isArray(hook.before) ? hook.before.join(' ') : '', Array.isArray(hook.after) ? hook.after.join(' ') : '', pluginPacketMetadataDetail(hook.packet_metadata), Array.isArray(hook.context) ? hook.context.join(' ') : ''].filter(Boolean).join(' ')).join(' '),
      attachments.map((attachment) => [attachment.hook_id, attachment.engine, attachment.attach, attachment.stage, attachment.interface, attachment.family, attachment.netfilter_hook, attachment.phase, attachment.namespace, attachment.program, attachment.status, attachment.filter_handle, Array.isArray(attachment.before) ? attachment.before.join(' ') : '', Array.isArray(attachment.after) ? attachment.after.join(' ') : '', pluginPacketMetadataDetail(attachment.packet_metadata), Array.isArray(attachment.context) ? attachment.context.join(' ') : '', String(attachment.order ?? ''), String(attachment.chain_slot || ''), String(attachment.priority || '')].filter(Boolean).join(' ')).join(' '),
      virtualInterfaces.map((vif) => [vif.id, vif.type, vif.description].filter(Boolean).join(' ')).join(' ')
    ];
  }

  function normalizePluginPageID(value) {
    const page = String(value || '').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
    return page && page !== 'plugins' && page !== 'diagnostics' ? page : '';
  }

  function pluginPageInfo(plugin) {
    if (!plugin || !plugin.asset_base_path || !(plugin.ui && plugin.ui.entry)) return null;
    const ui = plugin.ui || {};
    const page = normalizePluginPageID(ui.page);
    if (!page) return null;
    const title = String(ui.page_title || '').trim() || plugin.name || page;
    return {
      tabID: 'plugin-' + page,
      page,
      title,
      pluginID: plugin.id || '',
      entry: plugin.ui.entry,
      plugin
    };
  }

  function attachmentDirection(attachment) {
    const stage = String(attachment && attachment.stage || '').toLowerCase();
    const slot = attachmentChainSlot(attachment);
    if (stage.indexOf('reply') >= 0 || slot >= 29) return 'reply';
    return 'forward';
  }

  function attachmentIsPostCore(attachment, corePriority) {
    const stage = String(attachment && attachment.stage || '').toLowerCase();
    const priority = typeof (attachment && attachment.priority) === 'number' ? attachment.priority : 0;
    const slot = attachmentChainSlot(attachment);
    const direction = attachmentDirection(attachment);
    if (direction === 'reply') {
      return stage === 'post_reply' || priority > corePriority || slot >= 37;
    }
    return stage === 'post_lookup' || stage === 'next_forward' || priority > corePriority || (slot >= 18 && slot < 26);
  }

  function pluginAttachmentSortValue(item) {
    const attachment = item && item.attachment ? item.attachment : {};
    const slot = attachmentChainSlot(attachment);
    const priority = typeof attachment.priority === 'number' ? attachment.priority : 0;
    return {
      slot: slot > 0 ? slot : 9999,
      priority,
      pluginID: item && item.pluginID || '',
      hookID: attachment.hook_id || ''
    };
  }

  function comparePluginAttachmentItems(a, b) {
    const av = pluginAttachmentSortValue(a);
    const bv = pluginAttachmentSortValue(b);
    if (av.slot !== bv.slot) return av.slot - bv.slot;
    if (av.priority !== bv.priority) return av.priority - bv.priority;
    if (av.pluginID !== bv.pluginID) return av.pluginID < bv.pluginID ? -1 : 1;
    return av.hookID < bv.hookID ? -1 : av.hookID > bv.hookID ? 1 : 0;
  }

  function pluginRuntimeAttachmentItems() {
    const data = Array.isArray(app.state.plugins.data) ? app.state.plugins.data : [];
    const out = [];
    data.forEach((plugin) => {
      const runtime = plugin && plugin.runtime && typeof plugin.runtime === 'object' ? plugin.runtime : null;
      const attachments = runtime && Array.isArray(runtime.attachments) ? runtime.attachments : [];
      const hooks = Array.isArray(plugin && plugin.hooks) ? plugin.hooks : [];
      attachments.forEach((attachment) => {
        out.push({
          pluginID: plugin && plugin.id || '',
          pluginName: plugin && plugin.name || '',
          hook: hooks.find((hook) => hook && hook.id === attachment.hook_id) || null,
          attachment
        });
      });
    });
    return out;
  }

  function attachmentGroupKey(item) {
    const attachment = item && item.attachment ? item.attachment : {};
    const interfaces = pluginAttachmentInterfaces(item);
    return [
      String(attachment.engine || '').toLowerCase(),
      String(attachment.attach || '').toLowerCase(),
      attachmentDirection(attachment),
      interfaces.length ? interfaces.slice().sort().join(',').toLowerCase() : String(attachment.interface || '').toLowerCase()
    ].join('\x1f');
  }

  function attachmentGroupLabel(item) {
    const attachment = item && item.attachment ? item.attachment : {};
    const engine = attachment.engine ? String(attachment.engine).toUpperCase() : 'TC';
    return [
      engine,
      attachment.attach || '',
      attachmentDirection(attachment)
    ].filter(Boolean).join(' ');
  }

  function pluginAttachmentInterfaces(item) {
    const hook = item && item.hook ? item.hook : null;
    return hook && Array.isArray(hook.interfaces)
      ? hook.interfaces.map((value) => String(value || '').trim()).filter(Boolean)
      : [];
  }

  function pluginInterfaceSegment(interfaces, pipelineInterface, attach, direction) {
    const values = Array.isArray(interfaces) ? interfaces.filter(Boolean) : [];
    const text = values.length ? values.join(',') : (pipelineInterface || app.t('plugins.link.unbound'));
    return {
      text,
      title: values.length ? values.join(', ') : app.t('plugins.link.unbound'),
      detailTitle: text,
      detailRows: [
        detailRow(app.t('plugins.field.interfaces'), values.length ? values.join(', ') : app.t('plugins.link.unbound')),
        detailRow(app.t('plugins.field.pipeline'), pipelineInterface),
        detailRow(app.t('plugins.field.attach'), attach),
        detailRow(app.t('plugins.link.direction'), direction)
      ].filter(Boolean)
    };
  }

  function pluginAttachmentSegment(item, currentPluginID) {
    const attachment = item && item.attachment ? item.attachment : {};
    const interfaces = pluginAttachmentInterfaces(item);
    const slot = attachmentChainSlot(attachment);
    const label = item.pluginID || attachment.hook_id || app.t('common.dash');
    const netfilter = String(attachment.engine || '').toLowerCase() === 'netfilter';
    return {
      text: label,
      title: [
        item.pluginName || item.pluginID,
        attachment.hook_id,
        netfilter && attachment.family ? 'family=' + attachment.family : '',
        netfilter && attachment.netfilter_hook ? 'hook=' + attachment.netfilter_hook : '',
        netfilter && attachment.phase ? 'phase=' + attachment.phase : '',
        netfilter && attachment.namespace ? 'namespace=' + attachment.namespace : '',
        attachment.stage,
        attachment.mode,
        attachment.program,
        interfaces.length ? 'if=' + interfaces.join(',') : '',
        attachment.status,
        attachment.error ? app.t('plugins.error') + ': ' + attachment.error : ''
      ].filter(Boolean).join(' | '),
      current: item.pluginID === currentPluginID,
      error: !!attachment.error,
      detailTitle: [item.pluginID, attachment.hook_id].filter(Boolean).join('.') || label,
      detailRows: [
        detailRow(app.t('plugins.field.plugin'), item.pluginName || item.pluginID),
        detailRow(app.t('plugins.field.hook'), attachment.hook_id),
        detailRow(app.t('plugins.field.engine'), attachment.engine ? String(attachment.engine).toUpperCase() : ''),
        detailRow(app.t('plugins.field.family'), netfilter ? attachment.family : ''),
        detailRow(app.t('plugins.field.netfilterHook'), netfilter ? attachment.netfilter_hook : ''),
        detailRow(app.t('plugins.field.phase'), netfilter ? attachment.phase : ''),
        detailRow(app.t('plugins.field.namespace'), netfilter ? attachment.namespace : ''),
        detailRow(app.t('plugins.field.attach'), netfilter ? '' : attachment.attach),
        detailRow(app.t('plugins.field.stage'), netfilter ? '' : attachment.stage),
        detailRow(app.t('plugins.field.mode'), attachment.mode),
        detailRow(app.t('plugins.field.interfaces'), !netfilter && interfaces.length ? interfaces.join(', ') : ''),
        detailRow(app.t('plugins.field.pipeline'), netfilter ? '' : attachment.interface),
        detailRow(app.t('plugins.field.program'), attachment.program),
        detailRow(app.t('plugins.field.status'), attachment.status),
        detailRow(app.t('plugins.field.priority'), typeof attachment.priority === 'number' ? String(attachment.priority) : ''),
        detailRow(app.t('plugins.field.kernelAttachment'), netfilter ? attachment.filter_handle : ''),
        detailRow(app.t('plugins.field.before'), Array.isArray(attachment.before) && attachment.before.length ? attachment.before.join(', ') : ''),
        detailRow(app.t('plugins.field.after'), Array.isArray(attachment.after) && attachment.after.length ? attachment.after.join(', ') : ''),
        detailRow(app.t('plugins.field.resolvedOrder'), typeof attachment.order === 'number' ? String(attachment.order) : ''),
        detailRow(app.t('plugins.field.packetMetadata'), pluginPacketMetadataDetail(attachment.packet_metadata)),
        detailRow(app.t('plugins.field.slot'), slot > 0 ? String(slot) : ''),
        detailRow(app.t('plugins.field.context'), Array.isArray(attachment.context) && attachment.context.length ? attachment.context.join(', ') : ''),
        detailRow(app.t('plugins.error'), attachment.error)
      ].filter(Boolean)
    };
  }

  function pluginCoreSegment(direction, corePriority) {
    return {
      text: direction === 'reply'
        ? app.t('plugins.link.replyCoreCompact')
        : app.t('plugins.link.coreCompact'),
      title: direction === 'reply'
        ? app.t('plugins.chain.replyCore', { priority: corePriority })
        : app.t('plugins.chain.core', { priority: corePriority }),
      core: true,
      detailTitle: direction === 'reply' ? app.t('plugins.chain.replyCore', { priority: corePriority }) : app.t('plugins.chain.core', { priority: corePriority }),
      detailRows: [
        detailRow(app.t('plugins.link.role'), direction === 'reply' ? app.t('plugins.link.replyCoreCompact') : app.t('plugins.link.coreCompact')),
        detailRow(app.t('plugins.link.direction'), direction),
        detailRow(app.t('plugins.field.priority'), String(corePriority))
      ].filter(Boolean)
    };
  }

  function pluginApplySegment(direction) {
    return {
      text: direction === 'reply' ? app.t('plugins.chain.replyApplyCompact') : app.t('plugins.chain.applyCompact'),
      title: direction === 'reply' ? app.t('plugins.chain.replyApply') : app.t('plugins.chain.apply'),
      apply: true,
      detailTitle: direction === 'reply' ? app.t('plugins.chain.replyApply') : app.t('plugins.chain.apply'),
      detailRows: [
        detailRow(app.t('plugins.link.role'), direction === 'reply' ? app.t('plugins.chain.replyApplyCompact') : app.t('plugins.chain.applyCompact')),
        detailRow(app.t('plugins.link.direction'), direction)
      ].filter(Boolean)
    };
  }

  function pluginAttachmentChainRows(plugin) {
    const currentID = plugin && plugin.id || '';
    if (!currentID) return [];
    const all = pluginRuntimeAttachmentItems().filter((item) => String(item && item.attachment && item.attachment.engine || '').toLowerCase() !== 'netfilter');
    const current = all.filter((item) => item.pluginID === currentID);
    if (!current.length) return [];
    const relevantKeys = new Set(current.map(attachmentGroupKey));
    const corePriority = pluginPipelineCorePriority();
    const groups = [];
    const groupMap = new Map();
    all.forEach((item) => {
      const key = attachmentGroupKey(item);
      if (!relevantKeys.has(key)) return;
      let group = groupMap.get(key);
      if (!group) {
        group = { key, sample: item, items: [] };
        groupMap.set(key, group);
        groups.push(group);
      }
      group.items.push(item);
    });
    groups.sort((a, b) => {
      const al = attachmentGroupLabel(a.sample);
      const bl = attachmentGroupLabel(b.sample);
      return al < bl ? -1 : al > bl ? 1 : 0;
    });
    return groups.map((group) => {
      const direction = attachmentDirection(group.sample.attachment);
      const pre = group.items.filter((item) => !attachmentIsPostCore(item.attachment, corePriority)).sort(comparePluginAttachmentItems);
      const post = group.items.filter((item) => attachmentIsPostCore(item.attachment, corePriority)).sort(comparePluginAttachmentItems);
      return {
        kind: app.t('plugins.link.interfaceChain'),
        label: attachmentGroupLabel(group.sample),
        segments: [pluginInterfaceSegment(
          pluginAttachmentInterfaces(group.sample),
          group.sample.attachment && group.sample.attachment.interface,
          group.sample.attachment && group.sample.attachment.attach,
          direction
        )].concat(pre.map((item) => pluginAttachmentSegment(item, currentID)))
          .concat([pluginCoreSegment(direction, corePriority)])
          .concat(post.map((item) => pluginAttachmentSegment(item, currentID)))
          .concat([pluginApplySegment(direction)])
      };
    });
  }

  function netfilterPlacementKey(item) {
    const attachment = item && item.attachment ? item.attachment : {};
    return [
      String(attachment.namespace || attachment.interface || 'host').toLowerCase(),
      String(attachment.family || 'inet').toLowerCase(),
      String(attachment.netfilter_hook || attachment.attach || '').toLowerCase(),
      String(attachment.phase || attachment.stage || '').toLowerCase()
    ].join('\x1f');
  }

  function netfilterPlacementLabel(item) {
    const attachment = item && item.attachment ? item.attachment : {};
    return [
      attachment.namespace || attachment.interface || 'host',
      attachment.family || 'inet',
      attachment.netfilter_hook || attachment.attach,
      attachment.phase || attachment.stage
    ].filter(Boolean).join(' / ');
  }

  function compareNetfilterAttachmentItems(a, b) {
    const aa = a && a.attachment ? a.attachment : {};
    const ba = b && b.attachment ? b.attachment : {};
    const ao = typeof aa.order === 'number' ? aa.order : 9999;
    const bo = typeof ba.order === 'number' ? ba.order : 9999;
    if (ao !== bo) return ao - bo;
    return comparePluginAttachmentItems(a, b);
  }

  function pluginNetfilterPlacementRows(plugin) {
    const currentID = plugin && plugin.id || '';
    if (!currentID) return [];
    const all = pluginRuntimeAttachmentItems().filter((item) => String(item && item.attachment && item.attachment.engine || '').toLowerCase() === 'netfilter');
    const current = all.filter((item) => item.pluginID === currentID);
    if (!current.length) return [];
    const relevantKeys = new Set(current.map(netfilterPlacementKey));
    const groups = [];
    const groupMap = new Map();
    all.forEach((item) => {
      const key = netfilterPlacementKey(item);
      if (!relevantKeys.has(key)) return;
      let group = groupMap.get(key);
      if (!group) {
        group = { key, sample: item, items: [] };
        groupMap.set(key, group);
        groups.push(group);
      }
      group.items.push(item);
    });
    groups.sort((a, b) => {
      const al = netfilterPlacementLabel(a.sample);
      const bl = netfilterPlacementLabel(b.sample);
      return al < bl ? -1 : al > bl ? 1 : 0;
    });
    return groups.map((group) => ({
      kind: app.t('plugins.link.netfilterPlacement'),
      label: netfilterPlacementLabel(group.sample),
      segments: group.items.sort(compareNetfilterAttachmentItems).map((item) => pluginAttachmentSegment(item, currentID))
    }));
  }

  function hookDirection(hook) {
    const stage = String(hook && hook.stage || '').toLowerCase();
    if (stage.indexOf('reply') >= 0) return 'reply';
    return 'forward';
  }

  function hookIsPostCore(hook, corePriority) {
    const stage = String(hook && hook.stage || '').toLowerCase();
    const priority = typeof (hook && hook.priority) === 'number' ? hook.priority : 0;
    const direction = hookDirection(hook);
    if (direction === 'reply') return stage === 'post_reply' || priority > corePriority;
    return stage === 'post_lookup' || stage === 'next_forward' || priority > corePriority;
  }

  function declaredHookPipelineStage(hook, corePriority) {
    const stage = String(hook && hook.stage || '').toLowerCase();
    const priority = typeof (hook && hook.priority) === 'number' ? hook.priority : 0;
    if (stage === 'pre_forward' || stage === 'post_lookup' || stage === 'pre_reply' || stage === 'post_reply') return stage;
    if (stage === 'forward') {
      if (priority < corePriority) return 'pre_forward';
      if (priority > corePriority) return 'post_lookup';
      return '';
    }
    if (stage === 'reply') {
      if (priority < corePriority) return 'pre_reply';
      if (priority > corePriority) return 'post_reply';
      return '';
    }
    return '';
  }

  function isDeclaredVeerPipelineHook(hook, corePriority) {
    const engine = String(hook && hook.engine || 'tc').toLowerCase();
    const attach = String(hook && hook.attach || 'ingress').toLowerCase();
    const mode = String(hook && hook.mode || '').toLowerCase();
    if (engine !== 'tc' || attach === 'egress' || attach === 'none' || mode === 'control') return false;
    return !!declaredHookPipelineStage(hook, corePriority);
  }

  function pluginHookSegment(plugin, hook, currentPluginID) {
    const label = plugin && plugin.id || hook && hook.id || app.t('common.dash');
    return {
      text: label,
      title: [
        plugin && (plugin.name || plugin.id),
        hook && hook.id,
        hook && hook.stage,
        hook && hook.mode,
        hook && hook.program,
        hook && Array.isArray(hook.interfaces) && hook.interfaces.length ? 'if=' + hook.interfaces.join(',') : app.t('plugins.link.unbound')
      ].filter(Boolean).join(' | '),
      current: plugin && plugin.id === currentPluginID,
      detailTitle: [plugin && plugin.id, hook && hook.id].filter(Boolean).join('.') || label,
      detailRows: [
        detailRow(app.t('plugins.field.plugin'), plugin && (plugin.name || plugin.id)),
        detailRow(app.t('plugins.field.hook'), hook && hook.id),
        detailRow(app.t('plugins.field.engine'), hook && hook.engine ? String(hook.engine).toUpperCase() : ''),
        detailRow(app.t('plugins.field.attach'), hook && hook.attach),
        detailRow(app.t('plugins.field.stage'), hook && hook.stage),
        detailRow(app.t('plugins.field.mode'), hook && hook.mode),
        detailRow(app.t('plugins.field.interfaces'), hook && Array.isArray(hook.interfaces) && hook.interfaces.length ? hook.interfaces.join(', ') : app.t('plugins.link.unbound')),
        detailRow(app.t('plugins.field.program'), hook && hook.program),
        detailRow(app.t('plugins.field.priority'), typeof (hook && hook.priority) === 'number' ? String(hook.priority) : ''),
        detailRow(app.t('plugins.field.before'), hook && Array.isArray(hook.before) && hook.before.length ? hook.before.join(', ') : ''),
        detailRow(app.t('plugins.field.after'), hook && Array.isArray(hook.after) && hook.after.length ? hook.after.join(', ') : ''),
        detailRow(app.t('plugins.field.packetMetadata'), pluginPacketMetadataDetail(hook && hook.packet_metadata)),
        detailRow(app.t('plugins.field.context'), hook && Array.isArray(hook.context) && hook.context.length ? hook.context.join(', ') : '')
      ].filter(Boolean)
    };
  }

  function comparePluginHookItems(a, b) {
    const ah = a && a.hook ? a.hook : {};
    const bh = b && b.hook ? b.hook : {};
    const ap = typeof ah.priority === 'number' ? ah.priority : 0;
    const bp = typeof bh.priority === 'number' ? bh.priority : 0;
    if (ap !== bp) return ap - bp;
    const aid = a && a.plugin && a.plugin.id || '';
    const bid = b && b.plugin && b.plugin.id || '';
    if (aid !== bid) return aid < bid ? -1 : 1;
    const ahid = ah.id || '';
    const bhid = bh.id || '';
    return ahid < bhid ? -1 : ahid > bhid ? 1 : 0;
  }

  function hookGroupKey(item) {
    const hook = item && item.hook ? item.hook : {};
    const interfaces = Array.isArray(hook.interfaces) && hook.interfaces.length ? hook.interfaces.slice().sort().join(',') : '*';
    return [
      String(hook.engine || 'tc').toLowerCase(),
      String(hook.attach || 'ingress').toLowerCase(),
      hookDirection(hook),
      interfaces
    ].join('\x1f');
  }

  function hookGroupLabel(item) {
    const hook = item && item.hook ? item.hook : {};
    const engine = hook.engine ? String(hook.engine).toUpperCase() : 'TC';
    return [engine, hook.attach || 'ingress', hookDirection(hook)].filter(Boolean).join(' ');
  }

  function pluginDeclaredHookChainRows(plugin) {
    const currentID = plugin && plugin.id || '';
    if (!currentID) return [];
    const data = Array.isArray(app.state.plugins.data) ? app.state.plugins.data : [];
    const corePriority = pluginPipelineCorePriority();
    const all = [];
    data.forEach((candidate) => {
      const hooks = Array.isArray(candidate && candidate.hooks) ? candidate.hooks : [];
      hooks.forEach((hook) => {
        if (!isDeclaredVeerPipelineHook(hook, corePriority)) return;
        all.push({ plugin: candidate, hook });
      });
    });
    const current = all.filter((item) => item.plugin && item.plugin.id === currentID);
    if (!current.length) return [];
    const relevantKeys = new Set(current.map(hookGroupKey));
    const groups = [];
    const groupMap = new Map();
    all.forEach((item) => {
      const key = hookGroupKey(item);
      if (!relevantKeys.has(key)) return;
      let group = groupMap.get(key);
      if (!group) {
        group = { key, sample: item, items: [] };
        groupMap.set(key, group);
        groups.push(group);
      }
      group.items.push(item);
    });
    groups.sort((a, b) => {
      const al = hookGroupLabel(a.sample);
      const bl = hookGroupLabel(b.sample);
      return al < bl ? -1 : al > bl ? 1 : 0;
    });
    return groups.map((group) => {
      const direction = hookDirection(group.sample.hook);
      const pre = group.items.filter((item) => !hookIsPostCore(item.hook, corePriority)).sort(comparePluginHookItems);
      const post = group.items.filter((item) => hookIsPostCore(item.hook, corePriority)).sort(comparePluginHookItems);
      return {
        kind: app.t('plugins.link.declaredChain'),
        label: hookGroupLabel(group.sample),
        segments: [pluginInterfaceSegment(
          Array.isArray(group.sample.hook && group.sample.hook.interfaces) ? group.sample.hook.interfaces : [],
          '',
          group.sample.hook && group.sample.hook.attach,
          direction
        )].concat(pre.map((item) => pluginHookSegment(item.plugin, item.hook, currentID)))
          .concat([pluginCoreSegment(direction, corePriority)])
          .concat(post.map((item) => pluginHookSegment(item.plugin, item.hook, currentID)))
          .concat([pluginApplySegment(direction)])
      };
    });
  }

  function pluginVirtualLinkItems(plugin) {
    const item = plugin || {};

    const chains = pluginAttachmentChainRows(item);
    const netfilterPlacements = pluginNetfilterPlacementRows(item);
    if (chains.length || netfilterPlacements.length) return chains.concat(netfilterPlacements);
    const declaredChains = pluginDeclaredHookChainRows(item);
    if (declaredChains.length) return declaredChains;

    return [];
  }

  function pluginHasVirtualLinkCard(plugin) {
    return pluginVirtualLinkItems(plugin).length > 0;
  }

  function pluginLinkSegmentFlags(segment) {
    const item = segment && typeof segment === 'object' ? segment : { text: String(segment || '') };
    return [
      item.current ? app.t('plugins.link.current') : '',
      item.core ? app.t('plugins.link.core') : '',
      item.apply ? app.t('plugins.link.apply') : '',
      item.error ? app.t('plugins.error') : ''
    ].filter(Boolean);
  }

  function pluginLinkSegmentDetailSections(row, segment, index) {
    const item = segment && typeof segment === 'object' ? segment : { text: String(segment || '') };
    const flags = pluginLinkSegmentFlags(item);
    const rows = Array.isArray(item.detailRows) ? item.detailRows : [];
    return [
      {
        title: app.t('plugins.detail.runtime'),
        rows: [
          detailRow(app.t('plugins.link.type'), row && row.kind),
          detailRow(app.t('plugins.link.scope'), row && row.label),
          detailRow(app.t('plugins.link.stepIndex'), String((index || 0) + 1)),
          detailRow(app.t('plugins.link.flags'), flags.join(', '))
        ].filter(Boolean)
      },
      {
        title: item.detailTitle || item.text || app.t('plugins.details'),
        rows: rows.length ? rows : [
          detailRow(app.t('plugins.link.node'), item.text),
          detailRow(app.t('plugins.detail.description'), item.title)
        ].filter(Boolean)
      }
    ].filter((section) => section.rows && section.rows.length);
  }

  function pluginLinkSegmentDetailContent(row, segment, index) {
    const item = segment && typeof segment === 'object' ? segment : { text: String(segment || '') };
    const sections = pluginLinkSegmentDetailSections(row, item, index);
    return [
      app.popoverHeader({
        className: 'plugin-detail-header',
        title: item.detailTitle || item.text || app.t('plugins.link.node'),
        meta: [row && row.kind, row && row.label].filter(Boolean).join(' / ') || app.t('common.dash'),
        aside: app.createNode('span', {
          className: 'plugin-meta-badge is-ok',
          text: app.t('plugins.link.step', { index: (index || 0) + 1 })
        }),
        closeClassName: 'plugin-detail-close',
        onClose: () => hidePluginPopover({ restoreFocus: true })
      }),
      sections.length
        ? app.createNode('div', {
            className: 'popover-sections plugin-detail-sections',
            children: sections.map(pluginDetailSectionNode)
          })
        : app.createNode('p', {
            className: 'popover-empty',
            text: app.t('plugins.detail.empty')
          })
    ];
  }

  function togglePluginLinkPopover(trigger, row, segment, index) {
    if (!trigger || !row) return;
    const layer = pluginPopoverLayer();
    if (layer.isOpenFor(trigger) && layer.pinned) {
      hidePluginPopover();
      return;
    }
    layer.show(trigger, pluginLinkSegmentDetailContent(row, segment, index), {
      pinned: true,
      label: (segment && (segment.detailTitle || segment.text)) || app.t('plugins.link.node')
    });
  }

  function createPluginVirtualLinkCard(page) {
    const rows = pluginVirtualLinkItems(page && page.plugin);
    if (!rows.length) return null;
    const rowTitle = (row) => {
      const parts = row.segments && row.segments.length
        ? row.segments.map((segment) => segment.text || '').filter(Boolean)
        : (row.steps || []);
      return [row.kind, row.label].filter(Boolean).join(': ') + (parts.length ? ' -> ' + parts.join(' -> ') : '');
    };
    const stepNode = (step, row, index) => {
      const segment = step && typeof step === 'object' ? step : { text: String(step || '') };
      const classes = [
        'plugin-link-step',
        segment.current ? 'is-current' : '',
        segment.core ? 'is-core' : '',
        segment.apply ? 'is-apply' : '',
        segment.error ? 'is-error' : ''
      ].filter(Boolean).join(' ');
      return app.createNode('button', {
        className: classes,
        text: segment.text || app.t('common.dash'),
        title: segment.detailTitle || segment.title || segment.text || '',
        attrs: { type: 'button', 'aria-expanded': 'false' },
        on: {
          click: (e) => {
            e.preventDefault();
            e.stopPropagation();
            togglePluginLinkPopover(e.currentTarget, row, segment, index);
          }
        }
      });
    };
    const rowNode = (row) => {
      return app.createNode('div', {
        className: 'plugin-link-row',
        title: rowTitle(row),
        children: [
          app.createNode('span', { className: 'plugin-link-kind', text: row.kind || app.t('common.dash') }),
          app.createNode('span', { className: 'plugin-link-name', text: row.label || app.t('common.dash') }),
          app.createNode('div', {
            className: 'plugin-link-path',
            children: (row.segments && row.segments.length ? row.segments : (row.steps && row.steps.length ? row.steps : [app.t('common.dash')])).reduce((nodes, step, index) => {
              if (nodes.length) nodes.push(app.createNode('span', { className: 'plugin-link-inline-arrow', text: '>' }));
              nodes.push(stepNode(step, row, index));
              return nodes;
            }, [])
          })
        ]
      });
    };
    return app.createNode('section', {
      className: 'plugin-link-card',
      children: [
        app.createNode('div', {
          className: 'plugin-link-card-head',
          children: [
            app.createNode('div', {
            children: [
              app.createNode('h3', { text: app.t('plugins.link.title') }),
              app.createNode('p', {
                  className: 'plugin-link-desc',
                  text: app.t('plugins.link.desc')
                })
            ]
          }),
            app.createNode('span', {
              className: 'plugin-meta-badge is-ok',
              text: app.t('plugins.link.count', { count: rows.length })
            })
          ]
        }),
        app.createNode('div', {
          className: 'plugin-link-list',
          children: rows.map(rowNode)
        })
      ]
    });
  }

  function updatePluginPageLinkCard(panel, page) {
    if (!panel || !page) return;
    const current = panel.querySelector ? panel.querySelector('.plugin-link-card') : null;
    const next = createPluginVirtualLinkCard(page);
    if (!next) {
      if (current) {
        if (typeof current.remove === 'function') current.remove();
        else if (current.parentNode && typeof current.parentNode.removeChild === 'function') current.parentNode.removeChild(current);
      }
      return;
    }
    if (current) {
      app.patchChildren(current, Array.from(next.childNodes));
      return;
    }
    const pageSection = panel.querySelector ? panel.querySelector('.plugin-page-section') : null;
    if (pageSection && pageSection.parentNode) {
      if (pageSection.nextSibling) pageSection.parentNode.insertBefore(next, pageSection.nextSibling);
      else pageSection.parentNode.appendChild(next);
    } else {
      panel.appendChild(next);
    }
  }

  // The plugin pages in the sidebar, on the overview and in every list made
  // from the sidebar: from the uplink to the clients, then what works on the
  // traffic, then what looks at it. Other plugins follow, by page.
  const pluginPageOrder = [
    'router_wizard', 'wan_core', 'pppoe_client', 'multiwan', 'lan_core', 'dns_core', 'firewall',
    'vpn_core', 'qos', 'upnp', 'ddns', 'vtolocal', 'packet_observer'
  ];
  function pluginPageRank(page) {
    const rank = pluginPageOrder.indexOf(page.pluginID);
    return rank < 0 ? pluginPageOrder.length : rank;
  }

  function pluginPages() {
    const data = Array.isArray(app.state.plugins.data) ? app.state.plugins.data : [];
    const pages = [];
    const seen = new Set();
    data.forEach((plugin) => {
      const page = pluginPageInfo(plugin);
      if (!page || seen.has(page.tabID)) return;
      seen.add(page.tabID);
      pages.push(page);
    });
    pages.sort((a, b) => pluginPageRank(a) - pluginPageRank(b) || (a.page < b.page ? -1 : a.page > b.page ? 1 : 0));
    return pages;
  }

  function bindPluginTabButton(button) {
    if (!button || button.dataset.boundPluginTab === '1') return;
    button.dataset.boundPluginTab = '1';
    button.addEventListener('click', () => app.activateTab(button.dataset.tab));
    button.addEventListener('keydown', (e) => {
      const tabs = Array.from(document.querySelectorAll('.tab')).filter((item) => item && !item.hidden);
      const index = tabs.indexOf(button);
      if (index < 0) return;
      let nextIndex = index;
      if ((e.key === 'ArrowRight' || e.key === 'ArrowDown')) nextIndex = (index + 1) % tabs.length;
      else if ((e.key === 'ArrowLeft' || e.key === 'ArrowUp')) nextIndex = (index - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') nextIndex = 0;
      else if (e.key === 'End') nextIndex = tabs.length - 1;
      else return;
      e.preventDefault();
      app.activateTab(tabs[nextIndex].dataset.tab, { focus: true });
    });
  }

  function pluginUINode(plugin) {
    if (!plugin.asset_base_path && (!plugin.ui || !plugin.ui.entry)) return null;
    const text = plugin.ui && plugin.ui.entry ? plugin.ui.entry : app.t('plugins.ui.assets');
    if (!plugin.asset_base_path || !(plugin.ui && plugin.ui.entry)) {
      return app.createNode('span', {
        className: 'worker-route',
        text: text,
        title: plugin.asset_base_path || ''
      });
    }
    return app.createNode('button', {
      className: 'mini-btn btn-open-plugin-ui',
      text: app.t('plugins.open'),
      title: plugin.asset_base_path + plugin.ui.entry,
      dataset: { pluginId: plugin.id || '' }
    });
  }

  function pendingPluginUpdates(status) {
    const item = status && typeof status === 'object' ? status : {};
    return Array.isArray(item.updates) ? item.updates.filter((update) => update && update.plugin_id) : [];
  }

  function pluginUpdateMap(status) {
    const updates = new Map();
    pendingPluginUpdates(status).forEach((update) => updates.set(String(update.plugin_id), update));
    return updates;
  }

  function pluginRowsWithPendingUpdates(data, status) {
    const updates = pluginUpdateMap(status);
    const seen = new Set();
    const rows = data.map((plugin) => {
      const id = String(plugin && plugin.id || '');
      seen.add(id);
      const update = updates.get(id);
      return update ? Object.assign({}, plugin, { _pendingUpdate: update }) : plugin;
    });
    updates.forEach((update, id) => {
      if (seen.has(id)) return;
      rows.push({
        id: id,
        name: update.name || id,
        kind: update.kind || '',
        version: update.detected_version || '',
        source: update.source || '',
        status: 'pending',
        enabled: false,
        runtime: { mode: 'pending', attachable: false, attached: false },
        _pendingOnly: true,
        _pendingUpdate: update
      });
    });
    return rows;
  }

  // A change on disk waits for root on the host: veer plugin reload.
  function pluginUpdateChoiceTitle(update) {
    const applied = update && update.applied_version || app.t('common.dash');
    const detected = update && update.detected_version || app.t('common.dash');
    return app.t('plugins.update.rowDetail', { applied, detected, id: update && update.plugin_id || '' });
  }

  function pluginActionsNode(plugin) {
    if (!plugin || plugin.builtin || plugin.id === 'veer_core' || plugin._pendingOnly) return null;
    const id = String(plugin.id || '').trim();
    if (!id) return null;
    const pending = app.isRowPending && app.isRowPending('plugin', id);
    const enabled = plugin.enabled !== false && String(plugin.status || '').toLowerCase() !== 'disabled';
    const willEnable = !enabled;
    return app.createNode('button', {
      className: 'mini-btn btn-toggle-plugin ' + (enabled ? 'btn-disable' : 'btn-enable') + (pending ? ' is-busy' : ''),
      text: pending ? app.t('common.processing') : app.t(enabled ? 'common.disable' : 'common.enable'),
      attrs: {
        type: 'button',
        disabled: pending ? 'disabled' : null,
        'aria-busy': pending ? 'true' : 'false'
      },
      dataset: {
        pluginId: id,
        enabled: willEnable ? '1' : '0'
      }
    });
  }

  function pluginControlsNode(plugin) {
    const controls = [pluginUINode(plugin), pluginActionsNode(plugin)].filter(Boolean);
    if (!controls.length) return '';
    if (controls.length === 1) return controls[0];
    return app.createNode('div', {
      className: 'plugin-table-actions',
      children: controls
    });
  }

  function pluginHostTheme() {
    const mapping = {
      surface: 'surface', 'surface-soft': 'surface-2', 'surface-tint': 'accent-soft',
      text: 'ink', muted: 'ink-2', soft: 'ink-2', border: 'line', 'border-strong': 'line-strong',
      primary: 'accent', 'primary-hover': 'accent-hover', 'primary-soft': 'accent-soft', 'on-primary': 'on-accent',
      focus: 'focus', 'success-bg': 'live-soft', 'success-border': 'live-soft', 'success-text': 'live',
      danger: 'danger', 'danger-hover': 'danger', 'danger-soft': 'danger-bg',
      warn: 'warn', 'warn-bg': 'warn-bg', off: 'off', 'off-bg': 'off-bg',
      live: 'live', 'live-soft': 'live-soft', mono: 'font-mono', sans: 'font-ui',
      radius: 'r-md', 'radius-sm': 'r-sm', 'radius-lg': 'r-lg', 'radius-pill': 'r-pill',
      'fs-xs': 'fs-xs', 'fs-sm': 'fs-sm', 'fs-md': 'fs-md', 'fs-base': 'fs-base',
      'fs-lg': 'fs-lg', 'fs-xl': 'fs-xl', 'fs-2xl': 'fs-2xl', 'fs-kpi': 'fs-kpi',
      'f-blue': 'f-blue', 'f-violet': 'f-violet', 'f-green': 'f-green',
      'f-brown': 'f-brown', 'f-slate': 'f-slate', 'f-rose': 'f-rose'
    };
    const variables = { '--veer-bg': 'transparent', '--veer-shadow': 'none' };
    const style = typeof window.getComputedStyle === 'function' ? window.getComputedStyle(document.documentElement) : null;
    Object.keys(mapping).forEach((key) => {
      const value = style && style.getPropertyValue('--' + mapping[key]).trim();
      if (value) variables['--veer-' + key] = value;
    });
    return { mode: app.state.resolvedTheme === 'dark' ? 'dark' : 'light', variables };
  }

  function pluginHostComponentCSS() {
    return `
:root { font-family: var(--veer-sans); }
* {
  box-sizing: border-box;
}
body.veer-plugin-body,
body {
  margin: 0;
  background: var(--veer-bg);
  color: var(--veer-text);
  font-size: var(--veer-fs-md);
}
.veer-page { padding: 20px; }
.veer-hosted-action { display: none !important; }
.veer-context { padding: 0 0 16px; border-bottom: 1px solid var(--veer-border); }
.veer-context .veer-badge { display: none; }
.veer-grid:has(> .veer-stat) { gap: 0; padding: 12px 0; border-bottom: 1px solid var(--veer-border); }
.veer-grid > .veer-stat { border: 0; border-right: 1px solid var(--veer-border); border-radius: 0; background: transparent; padding: 0 16px; }
.veer-grid > .veer-stat:last-child { border-right: 0; }
.veer-section-title { color: var(--veer-muted); font-size: 11px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; }
.veer-route { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; font-family: var(--veer-mono); }
.veer-port { padding: 4px 8px; border: 1px solid var(--veer-border-strong); border-radius: var(--veer-radius); background: var(--veer-surface-soft); overflow-wrap: anywhere; }
.veer-pill { display: inline-flex; align-items: center; gap: 6px; padding: 3px 8px; border-radius: 999px; color: var(--veer-muted); background: var(--veer-surface-soft); font-size: 11px; }
.veer-empty { padding: 32px 16px; text-align: center; color: var(--veer-muted); }
.veer-stack { display: grid; gap: 8px; }
.veer-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 8px; }
.veer-card {
  min-width: 0;
  padding: 16px;
  border: 1px solid var(--veer-border);
  border-radius: var(--veer-radius-lg);
  background: var(--veer-surface);
  box-shadow: none;
}
.veer-card + .veer-card { margin-top: 0; }
.veer-card > * + * { margin-top: 8px; }
.veer-card > .veer-toolbar + * { margin-top: 10px; }
.veer-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 7px; flex-wrap: wrap; }
.veer-title { margin: 0; font-size: var(--veer-fs-lg); line-height: 1.28; font-weight: 600; letter-spacing: -0.01em; }
.veer-desc { margin: 3px 0 0; color: var(--veer-muted); line-height: 1.42; font-size: var(--veer-fs-sm); }
.veer-muted { color: var(--veer-muted); }
.veer-stat {
  display: grid;
  gap: 3px;
  min-width: 0;
  padding: 8px 10px;
  border: 1px solid var(--veer-border);
  border-radius: var(--veer-radius);
  background: var(--veer-surface-soft);
}
.veer-stat-label { color: var(--veer-soft); font-size: var(--veer-fs-xs); font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }
.veer-stat-value {
  color: var(--veer-text); font-size: var(--veer-fs-base); font-weight: 600; line-height: 1.22;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.veer-button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 32px;
  padding: 0 11px;
  border: 1px solid var(--veer-primary);
  border-radius: var(--veer-radius);
  background: var(--veer-primary);
  color: var(--veer-on-primary);
  font-size: var(--veer-fs-sm);
  font-weight: 600;
  line-height: 1.2;
  white-space: nowrap;
  cursor: pointer;
  transition: transform 0.16s ease, box-shadow 0.16s ease;
}
.veer-button.secondary {
  border-color: var(--veer-border);
  background: var(--veer-surface);
  color: var(--veer-primary);
}
.veer-button.is-danger {
  border-color: var(--veer-danger);
  background: var(--veer-danger);
  color: var(--veer-on-primary);
}
.veer-button.secondary.is-danger {
  border-color: color-mix(in srgb, var(--veer-danger) 42%, var(--veer-border));
  background: var(--veer-surface);
  color: var(--veer-danger);
}
.veer-button:hover, .veer-button:focus {
  transform: none;
  border-color: var(--veer-primary-hover);
  background: var(--veer-primary-hover);
  box-shadow: none;
}
.veer-button.secondary:hover, .veer-button.secondary:focus {
  background: var(--veer-primary-soft);
  color: var(--veer-primary-hover);
}
.veer-button.is-danger:hover, .veer-button.is-danger:focus {
  border-color: var(--veer-danger-hover);
  background: var(--veer-danger-hover);
  box-shadow: none;
}
.veer-button.secondary.is-danger:hover, .veer-button.secondary.is-danger:focus {
  border-color: var(--veer-danger);
  background: var(--veer-danger-soft);
  color: var(--veer-danger-hover);
}
.veer-button:active { transform: translateY(1px); box-shadow: none; }
.veer-button:disabled { opacity: 0.52; cursor: not-allowed; transform: none; box-shadow: none; }
.veer-button.is-busy:disabled { opacity: 0.76; cursor: wait; }
.veer-button.is-busy::after {
  width: 11px;
  height: 11px;
  margin-left: 7px;
  border: 2px solid currentColor;
  border-right-color: transparent;
  border-radius: 50%;
  content: "";
  animation: veer-button-spin 0.7s linear infinite;
}
@keyframes veer-button-spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) {
  .veer-button.is-busy::after { animation: none; }
}
.veer-badge {
  display: inline-flex; align-items: center; min-height: 21px; padding: 0 8px;
  border-radius: var(--veer-radius-pill); border: 1px solid var(--veer-border);
  background: var(--veer-surface-soft); color: var(--veer-muted); font-size: var(--veer-fs-xs); font-weight: 600;
  white-space: nowrap;
}
.veer-status {
  display: inline-flex;
  align-items: center;
  min-height: 21px;
  padding: 0 8px;
  border: 1px solid var(--veer-success-border);
  border-radius: var(--veer-radius-pill);
  background: var(--veer-success-bg);
  color: var(--veer-success-text);
  font-size: var(--veer-fs-xs);
  font-weight: 600;
  white-space: nowrap;
}
.veer-toast-stack {
  position: fixed; right: 12px; bottom: 12px; z-index: 20;
  display: grid; gap: 7px; max-width: min(340px, calc(100vw - 24px));
}
.veer-toast {
  padding: 9px 11px; border: 1px solid var(--veer-border); border-radius: var(--veer-radius-lg);
  background: var(--veer-surface); color: var(--veer-text); box-shadow: none;
  font-size: var(--veer-fs-sm); line-height: 1.45; opacity: 0; transform: translateY(6px) scale(0.98);
  transition: opacity 0.16s ease, transform 0.16s ease;
}
.veer-toast.is-visible { opacity: 1; transform: translateY(0) scale(1); }
.veer-table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  overflow: hidden;
  border: 1px solid var(--veer-border);
  border-radius: var(--veer-radius-lg);
  background: var(--veer-surface);
}
.veer-table th, .veer-table td { padding: 8px 10px; border-bottom: 1px solid var(--veer-border); text-align: left; font-size: var(--veer-fs-sm); }
.veer-table tr:last-child td { border-bottom: 0; }
.veer-table th { color: var(--veer-soft); background: var(--veer-surface-soft); font-weight: 600; }
.veer-table td { overflow-wrap: anywhere; }
.veer-field { display: grid; gap: 6px; min-width: 0; }
.veer-field label,
.veer-field > span:first-child { color: var(--veer-muted); font-size: var(--veer-fs-xs); font-weight: 600; }
.veer-record-picker { display: grid; gap: 6px; min-width: 0; }
.veer-record-picker > [hidden] { display: none; }
.veer-collection-editor { display: grid; gap: 8px; min-width: 0; }
.veer-collection-rows { display: grid; gap: 7px; min-width: 0; }
.veer-collection-row {
  position: relative;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(112px, 1fr));
  gap: 7px;
  min-width: 0;
  padding: 8px 42px 8px 8px;
  border: 1px solid var(--veer-border);
  border-radius: var(--veer-radius);
  background: var(--veer-surface-soft);
}
.veer-collection-field { display: grid; gap: 4px; min-width: 0; }
.veer-collection-field > span {
  overflow: hidden;
  color: var(--veer-muted);
  font-size: var(--veer-fs-xs);
  font-weight: 600;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.veer-collection-field.wide { grid-column: span 2; }
.veer-collection-remove {
  position: absolute;
  top: 8px;
  right: 8px;
  width: 28px;
  min-width: 28px;
  min-height: 28px;
  padding: 0;
  font-size: var(--veer-fs-lg);
  line-height: 1;
}
.veer-collection-empty {
  margin: 0;
  padding: 9px 10px;
  border: 1px dashed var(--veer-border);
  border-radius: var(--veer-radius);
  color: var(--veer-soft);
  font-size: var(--veer-fs-xs);
}
.veer-collection-actions { display: flex; justify-content: flex-start; }
.veer-input {
  width: 100%;
  min-height: 32px;
  padding: 5px 9px;
  border: 1px solid var(--veer-border);
  border-radius: var(--veer-radius);
  background: var(--veer-surface);
  color: var(--veer-text);
  font: inherit;
  font-size: var(--veer-fs-sm);
  outline: none;
  transition: box-shadow 0.16s ease;
}
.veer-input::placeholder { color: var(--veer-muted); opacity: 1; }
textarea.veer-input {
  min-height: 70px;
  padding-top: 7px;
  line-height: 1.45;
  resize: vertical;
}
.veer-input:hover {
  border-color: var(--veer-border-strong);
}
/* A field that cannot be changed does not look like one that can: a soft
   ground, no hover border, and a no-entry cursor when it is disabled. A
   read-only value keeps its text colour and stays selectable. */
.veer-input:disabled, .veer-input[readonly] { background-color: var(--veer-surface-soft); }
.veer-input:disabled { color: var(--veer-muted); cursor: not-allowed; }
.veer-input:disabled:hover, .veer-input[readonly]:hover { border-color: var(--veer-border); }
.veer-input[readonly]:focus { border-color: var(--veer-border-strong); background-color: var(--veer-surface-soft); }
/* A label around a disabled box or list is not a click target either. */
label:has(input:disabled), label:has(select:disabled), label:has(textarea:disabled) { cursor: not-allowed; }
.veer-input:focus {
  border-color: var(--veer-primary);
  box-shadow: none;
  background: var(--veer-surface);
}
select.veer-input {
  appearance: none;
  padding-right: 30px;
  background-image:
    linear-gradient(45deg, transparent 50%, var(--veer-soft) 50%),
    linear-gradient(135deg, var(--veer-soft) 50%, transparent 50%);
  background-position:
    calc(100% - 16px) 14px,
    calc(100% - 11px) 14px;
  background-size: 5px 5px, 5px 5px;
  background-repeat: no-repeat;
}
.veer-input[type="checkbox"] {
  appearance: none;
  width: 34px;
  min-width: 34px;
  height: 20px;
  min-height: 20px;
  padding: 0;
  border-radius: var(--veer-radius-pill);
  background: var(--veer-surface-soft);
  cursor: pointer;
  position: relative;
  vertical-align: middle;
}
.veer-input[type="checkbox"]::before {
  content: "";
  position: absolute;
  width: 14px;
  height: 14px;
  left: 2px;
  top: 2px;
  border-radius: 50%;
  background: var(--veer-soft);
  transition: transform 0.16s ease;
}
.veer-input[type="checkbox"]:checked {
  border-color: var(--veer-primary);
  background: var(--veer-primary);
}
.veer-input[type="checkbox"]:checked::before {
  transform: translateX(14px);
  background: var(--veer-on-primary);
}
.veer-input[type="checkbox"]:focus {
  background: var(--veer-primary-soft);
}
.veer-input[type="checkbox"]:checked:focus {
  background: var(--veer-primary);
}
/* Patchbay page grammar: top-level cards are panels on the host canvas; anything nested inside a panel is flat. */
.veer-page { padding: 0 0 4px; }
.veer-stack { gap: 16px; }
.veer-context { display: flex; align-items: center; gap: 12px; padding: 0; border: 0; }
.veer-context .veer-desc { margin: 0; font-size: var(--veer-fs-md); }
.veer-card { padding: 20px; border-radius: var(--veer-radius-lg); }
.veer-card > * + * { margin-top: 14px; }
.veer-card > .veer-title:first-child, .veer-card > .veer-toolbar:first-child { padding-bottom: 12px; border-bottom: 1px solid var(--veer-border); }
.veer-card .veer-card { padding: 0; border: 0; border-radius: 0; background: transparent; }
.veer-card .veer-card + .veer-card { padding-top: 16px; border-top: 1px solid var(--veer-border); }
.veer-title { font-size: var(--veer-fs-lg); font-weight: 600; letter-spacing: -0.01em; }
.veer-desc { color: var(--veer-muted); font-size: var(--veer-fs-sm); line-height: 1.55; }
.veer-field { gap: 6px; }
.veer-field label, .veer-field > span:first-child { color: var(--veer-muted); font-size: var(--veer-fs-sm); font-weight: 500; letter-spacing: 0; text-transform: none; }
.veer-grid:has(> .veer-stat) { gap: 16px 24px; padding: 0; border: 0; }
.veer-grid > .veer-stat { padding: 0; gap: 4px; border: 0; }
.veer-stat-label { color: var(--veer-muted); font-size: var(--veer-fs-xs); font-weight: 600; letter-spacing: .08em; }
.veer-stat-value { font-family: var(--veer-sans); font-size: var(--veer-fs-base); font-weight: 600; font-variant-numeric: tabular-nums; }
.veer-record-picker { grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); align-items: end; }
:root .veer-toolbar .veer-button { flex: 0 0 auto; }
/* Disclosure defaults. :where() keeps them at zero specificity, so any rule
   a plugin writes for its own <details> (a bordered box's padding) wins. */
:where(details) { border-top: 1px solid var(--veer-border); padding: 0; }
:where(details > summary) { display: flex; align-items: center; gap: 10px; min-height: 44px; padding: 0; color: var(--veer-text); font-size: var(--veer-fs-md); font-weight: 500; list-style: none; cursor: pointer; }
:where(details > summary)::-webkit-details-marker { display: none; }
:where(details > summary)::before { content: ""; flex: none; width: 6px; height: 6px; margin: 0 2px; border-right: 1.5px solid var(--veer-muted); border-bottom: 1.5px solid var(--veer-muted); transform: rotate(-45deg); transition: transform .15s ease; }
:where(details[open] > summary)::before { transform: rotate(45deg); }
:where(details > summary:hover)::before { border-color: var(--veer-text); }
:where(details[open] > summary) { margin-bottom: 4px; }
:where(details[open]) { padding-bottom: 16px; }
.veer-badge { min-height: 20px; padding: 0 6px; border-radius: var(--veer-radius); background: transparent; color: var(--veer-muted); font: 500 var(--veer-fs-xs) var(--veer-mono); }
.veer-status { gap: 6px; min-height: 22px; border: 0; font-family: var(--veer-sans); }
.veer-status::before { content: ""; width: 5px; height: 5px; border-radius: 50%; background: currentColor; }
.veer-status[data-tone="off"] { background: var(--veer-off-bg); color: var(--veer-muted); }
.veer-status[data-tone="warn"] { background: var(--veer-warn-bg); color: var(--veer-warn); }
.veer-status[data-tone="error"] { background: var(--veer-danger-soft); color: var(--veer-danger); }
.veer-table { border: 0; border-radius: 0; background: transparent; }
.veer-table th.veer-cell-actions { text-align: right; }
.veer-table th { padding: 10px; background: transparent; color: var(--veer-muted); font-size: var(--veer-fs-xs); font-weight: 600; letter-spacing: .08em; text-transform: uppercase; }
.veer-table td { padding: 12px 10px; font-size: var(--veer-fs-md); }
.veer-table tbody tr:hover td { background: var(--veer-surface-soft); }
.veer-collection-row { padding: 12px 44px 12px 12px; background: transparent; }
.veer-empty { padding: 40px 16px; }
.veer-collection-empty { padding: 4px 0; border: 0; border-radius: 0; background: transparent; color: var(--veer-muted); font-size: var(--veer-fs-sm); }
.veer-button { font-family: inherit; font-weight: 500; font-size: var(--veer-fs-md); padding: 0 12px; }
.veer-button.secondary { color: var(--veer-text); border-color: var(--veer-border-strong); }
.veer-button.secondary:hover, .veer-button.secondary:focus { color: var(--veer-text); }
.veer-input { font-size: var(--veer-fs-md); border-color: var(--veer-border-strong); }
/* An example is paler than a value, and a locked list as dark as a locked field. */
.veer-input::placeholder { opacity: .7; }
.veer-input:disabled { opacity: 1; }
.veer-input:focus { border-color: var(--veer-muted); box-shadow: 0 0 0 3px var(--veer-primary-soft); }
@media (max-width: 720px) {
  .veer-page { padding: 0 0 4px; }
  .veer-card { padding: 16px; }

  .veer-grid { grid-template-columns: 1fr; }
  .veer-grid:has(> .veer-stat) { grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); }
  .veer-toolbar { align-items: flex-start; }
  .veer-collection-field.wide { grid-column: span 1; }
}
/* Page layout shared by every plugin page (docs/ui/DESIGN.md §5, §6). */
.veer-page [hidden] { display: none !important; }
.veer-page > .veer-stack { gap: 20px; }
.veer-context > .veer-toolbar { align-items: center; justify-content: space-between; gap: 8px 16px; }
.veer-context .veer-desc { max-width: 84ch; line-height: 1.6; }
/* KPI strip (§5.6): not a card; hairlines above and below, dividers between items. */
.veer-page > .veer-stack > .veer-grid:has(> .veer-stat) {
  grid-template-columns: none; grid-auto-flow: column; grid-auto-columns: minmax(0, 1fr);
  gap: 0; padding: 12px 0; border-top: 1px solid var(--veer-border); border-bottom: 1px solid var(--veer-border);
}
.veer-page > .veer-stack > .veer-grid > .veer-stat { padding: 0 16px; border-left: 1px solid var(--veer-border); }
.veer-page > .veer-stack > .veer-grid > .veer-stat:first-child { padding-left: 0; border-left: 0; }
.veer-page > .veer-stack > .veer-grid .veer-stat-value { font-size: var(--veer-fs-lg); }
/* A neighbour with more lines does not pull a label and its value apart. */
.veer-stat { align-content: start; }
/* Values are addresses, interfaces and numbers: monospace, and never cut off. */
.veer-stat-value {
  font-family: var(--veer-mono); font-weight: 500; font-variant-numeric: tabular-nums;
  white-space: normal; overflow: visible; text-overflow: clip; overflow-wrap: anywhere;
}
.veer-mono, .veer-input.veer-mono { font-family: var(--veer-mono); font-variant-numeric: tabular-nums; }
/* Cards: a heading (title and one line of description), content, then a footer of actions. */
.veer-card > * + * { margin-top: 16px; }
.veer-card > .veer-title:first-child, .veer-card > .veer-toolbar:first-child { padding-bottom: 0; border-bottom: 0; }
.veer-card > .veer-toolbar:first-child > div:first-child { flex: 1 1 260px; min-width: 0; }
.veer-card > .veer-title:first-child + .veer-desc, .veer-card > .veer-toolbar:first-child .veer-desc { margin-top: 4px; }
.veer-card > .veer-toolbar:first-child + *, .veer-card > .veer-title:first-child + .veer-desc + * { margin-top: 20px; }
.veer-card > .veer-toolbar:last-child:not(:first-child) {
  justify-content: flex-end; gap: 8px; margin-top: 24px; padding-top: 16px; border-top: 1px solid var(--veer-border);
}
.veer-section-title { margin: 0; }
.veer-record-picker { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 8px; }
.veer-record-picker:has(> [hidden]) { grid-template-columns: minmax(0, 1fr); }
textarea.veer-input { min-height: 88px; line-height: 1.6; }
/* An empty result reads as a dashed box, not a stray line. */
.veer-card .veer-stack > .veer-desc:only-child, .veer-card p.veer-empty {
  padding: 16px; border: 1px dashed var(--veer-border-strong); border-radius: var(--veer-radius); text-align: center;
}
/* Checkboxes (§6.3): settings that take effect on save use a plain checkbox. */
.veer-input[type="checkbox"] {
  width: 16px; min-width: 16px; height: 16px; min-height: 16px; margin: 0; padding: 0; flex: 0 0 auto;
  border: 1px solid var(--veer-border-strong); border-radius: var(--veer-radius-sm); background: var(--veer-surface);
}
.veer-input[type="checkbox"]::before {
  top: 1px; left: 4px; width: 5px; height: 9px; border: solid var(--veer-on-primary); border-width: 0 2px 2px 0;
  border-radius: 0; background: transparent; transform: rotate(45deg) scale(0); transition: transform .12s ease;
}
.veer-input[type="checkbox"]:checked { border-color: var(--veer-primary); background: var(--veer-primary); }
.veer-input[type="checkbox"]:checked::before { background: transparent; transform: rotate(45deg) scale(1); }
.veer-input[type="checkbox"]:focus { background: var(--veer-surface); box-shadow: none; }
.veer-input[type="checkbox"]:checked:focus { background: var(--veer-primary); }
.veer-input[type="checkbox"]:focus-visible { outline: 2px solid var(--veer-muted); outline-offset: 2px; }
.veer-input[type="checkbox"]:disabled { opacity: .45; cursor: not-allowed; }
/* Routes (§5.1): port labels joined by a cable; set --veer-cable for its color. */
.veer-route { gap: 8px 0; }
.veer-port {
  display: inline-flex; align-items: baseline; min-width: 0; padding: 4px 8px;
  border: 1px solid var(--veer-border-strong); border-radius: var(--veer-radius-sm); background: var(--veer-surface-soft);
  color: var(--veer-muted); font: 400 var(--veer-fs-sm)/1.5 var(--veer-mono);
}
.veer-route > .veer-port + .veer-port { position: relative; margin-left: 36px; }
.veer-route > .veer-port + .veer-port::before {
  position: absolute; top: 50%; left: -32px; width: 28px; height: 2px; margin-top: -1px;
  background: var(--veer-cable, var(--veer-f-blue)); content: "";
}
.veer-route > .veer-port + .veer-port::after {
  position: absolute; top: 50%; left: -9px; margin-top: -3px; border-top: 3px solid transparent;
  border-bottom: 3px solid transparent; border-left: 5px solid var(--veer-cable, var(--veer-f-blue)); content: "";
}
/* Tables keep cells on one line; their container scrolls. */
.veer-table { min-width: 100%; }
.veer-table th, .veer-table td { white-space: nowrap; }
.veer-table td { overflow-wrap: normal; word-break: normal; }
/* Free text (errors, descriptions) wraps in its cell instead of widening the table. */
.veer-table td.veer-cell-wrap { min-width: 14em; white-space: normal; overflow-wrap: anywhere; }
div:has(> .veer-table) { max-width: 100%; overflow-x: auto; }
@media (max-width: 859px) {
  .veer-page > .veer-stack > .veer-grid:has(> .veer-stat) { grid-auto-flow: row; grid-template-columns: repeat(2, minmax(0, 1fr)); row-gap: 12px; }
  .veer-page > .veer-stack > .veer-grid > .veer-stat:nth-child(odd) { padding-left: 0; border-left: 0; }
}
@media (max-width: 720px) {
  .veer-card > .veer-toolbar:last-child:not(:first-child) .veer-button { flex: 1 1 calc(50% - 4px); }
  .veer-record-picker { grid-template-columns: minmax(0, 1fr); }
  .veer-card > .veer-toolbar:first-child > div:first-child { flex-basis: 120px; }
}
/* Below 680px a table becomes stacked cards (§3.1): the first cell and the status
   cell head the card, the labelled cells follow, the actions close it. */
@media (max-width: 679px) {
  div:has(> .veer-table) { overflow-x: visible; }
  .veer-table, .veer-table tbody { display: block; min-width: 0; }
  .veer-table thead { display: none; }
  .veer-table tr { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px 12px; padding: 12px 0; border-bottom: 1px solid var(--veer-border); }
  .veer-table tbody tr:last-child { border-bottom: 0; }
  .veer-table tbody tr:hover td { background: transparent; }
  .veer-table td {
    display: grid; grid-template-columns: minmax(88px, 36%) minmax(0, 1fr); gap: 8px; grid-column: 1 / -1;
    padding: 0; border: 0; white-space: normal; overflow-wrap: anywhere;
  }
  .veer-table td::before { color: var(--veer-muted); content: attr(data-label); font-family: var(--veer-sans); font-size: var(--veer-fs-xs); font-weight: 600; letter-spacing: .06em; text-transform: uppercase; }
  .veer-table td:not([data-label]), .veer-table td[data-label=""] { display: block; }
  .veer-table td:not([data-label])::before, .veer-table td[data-label=""]::before,
  .veer-table td:first-child::before, .veer-table td.veer-cell-status::before, .veer-table td.veer-cell-actions::before { content: none; }
  .veer-table td:first-child { display: block; grid-row: 1; grid-column: 1; font-weight: 600; }
  .veer-table td.veer-cell-status { display: block; grid-row: 1; grid-column: 2; justify-self: end; }
  .veer-table td.veer-cell-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }
}
/* Help tip: the "?" beside a label or title; its text shows on hover, focus or tap. */
/* A 24 px touch target with the 16 px ring drawn in its middle: nothing reaches past its own box,
   so a tip at the page edge never makes the page scroll sideways. The negative margins keep rows
   as tall as their text. */
.veer-tip {
  --veer-tip-ring: var(--veer-border-strong);
  position: relative; display: inline-flex; flex: 0 0 auto; align-items: center; justify-content: center;
  width: 24px; height: 24px; margin: -4px -2px; padding: 0; vertical-align: middle;
  border: 0; border-radius: var(--veer-radius-pill);
  background: radial-gradient(circle closest-side, transparent 6px, var(--veer-tip-ring) 6.5px, var(--veer-tip-ring) 7.5px, transparent 8px);
  color: var(--veer-muted); font: 500 11px/1 var(--veer-sans, inherit); letter-spacing: 0; text-transform: none; cursor: help;
  transform: scale(0.82);
}
.veer-tip:hover, .veer-tip[aria-describedby] { --veer-tip-ring: var(--veer-text); color: var(--veer-text); }
.veer-tip:focus-visible { outline: 2px solid var(--veer-primary); outline-offset: -2px; }
.veer-tip-box {
  position: absolute; z-index: 60; max-width: 320px; padding: 8px 10px; pointer-events: none;
  border: 1px solid var(--veer-border); border-radius: var(--veer-radius); background: var(--veer-surface); color: var(--veer-text);
  box-shadow: var(--veer-shadow, 0 6px 20px rgba(0, 0, 0, .12)); font-size: var(--veer-fs-sm); font-weight: 400; line-height: 1.5;
  letter-spacing: 0; text-transform: none; white-space: pre-line; overflow-wrap: anywhere; text-align: left;
}
/* Notices (F.notice): a quiet line on the page's own ground. A dot carries the tone, the text keeps
   the secondary ink in both themes, and a close button puts it away. */
.veer-notice {
  display: flex; align-items: flex-start; gap: 8px; box-sizing: border-box; width: fit-content; max-width: 100%;
  padding: 4px 4px 4px 10px; border: 1px solid var(--veer-border); border-radius: var(--veer-radius);
  background: var(--veer-surface-soft); color: var(--veer-muted); font-size: var(--veer-fs-sm); line-height: 1.5;
}
.veer-notice:not(:has(> .veer-notice-close)) { padding-right: 10px; }
.veer-notice[hidden] { display: none; }
.veer-notice::before {
  content: ''; flex: none; width: 6px; height: 6px; margin-top: calc(0.75em + 2px - 3px);
  border-radius: var(--veer-radius-pill); background: var(--veer-warn);
}
.veer-notice[data-tone="danger"]::before { background: var(--veer-danger); }
.veer-notice[data-tone="info"]::before { background: var(--veer-border-strong); }
.veer-notice[data-tone="ok"]::before { background: var(--veer-live); }
.veer-notice-body { flex: 1 1 auto; min-width: 0; padding: 2px 0; overflow-wrap: anywhere; }
.veer-notice-body > * { margin: 0; }
.veer-notice-body > * + * { margin-top: 4px; }
.veer-notice-body strong { color: var(--veer-text); font-weight: 600; }
.veer-notice-body ul { padding-left: 18px; }
/* The cross is drawn, so the notice's text is its message alone. */
/* Two classes, so a page's own button rules do not resize the cross. */
.veer-notice > .veer-notice-close {
  position: relative; flex: none; box-sizing: border-box; width: 24px; height: 24px; min-width: 0; min-height: 0; margin: 0; padding: 0;
  border: 0; border-radius: var(--veer-radius-sm); background: transparent; color: var(--veer-muted); cursor: pointer;
}
.veer-notice-close::before, .veer-notice-close::after {
  content: ''; position: absolute; top: 50%; left: 50%; width: 10px; height: 1.5px; border-radius: 1px; background: currentColor;
}
.veer-notice-close::before { transform: translate(-50%, -50%) rotate(45deg); }
.veer-notice-close::after { transform: translate(-50%, -50%) rotate(-45deg); }
.veer-notice-close:hover { background: var(--veer-surface); color: var(--veer-text); }
.veer-notice-close:focus-visible { outline: 2px solid var(--veer-primary); outline-offset: -2px; }
`;  }

  function pluginHostComponentJS(plugin) {
    const grantedActions = new Set(Array.isArray(plugin && plugin.ui && plugin.ui.actions) ? plugin.ui.actions : []);
    const host = {
      version: 'v1',
      pluginId: plugin && plugin.id || '',
      pluginName: plugin && plugin.name || '',
      navigation: { params: takePendingPluginNavigationParams(plugin && plugin.id) },
      locale: app.state.locale || 'zh-CN',
      readOnly: !!app.state.readOnly,
      theme: pluginHostTheme(),
      rpcLimits: {
        max_inflight: pluginUIRPCMaxInflight,
        max_payload_bytes: pluginUIRPCMaxPayloadBytes,
        max_pending_bytes: pluginUIRPCMaxPendingBytes
      },
      fileAreas: pluginUIFileAreas(plugin).map(function (area) {
        return {
          area: area.area || '',
          description: area.description || '',
          max_bytes: area.max_bytes || 0,
          max_files: area.max_files || 0,
          extensions: Array.isArray(area.extensions) ? area.extensions.slice() : [],
          verified: !!area.verify_action,
          methods: Array.isArray(area.ui) ? area.ui.slice() : []
        };
      }).filter(function (area) { return area.area && area.methods.length > 0; }),
      resources: Array.isArray(plugin && plugin.resources) ? plugin.resources.map(function (resource) {
        const methods = pluginUIOwnResourceMethods(plugin, resource && resource.id);
        return {
          id: resource && resource.id || '',
          description: resource && resource.description || '',
          methods: methods,
          runtime_update: resource && resource.runtime_update || '',
          max_records: resource && resource.max_records || 0,
          max_record_bytes: resource && resource.max_record_bytes || 0,
          schema_version: resource && resource.schema_version || 1,
          schema: resource && resource.schema || null,
          schema_digest: resource && resource.schema_digest || ''
        };
      }).filter(function (resource) { return resource.id && resource.methods.length > 0; }) : [],
      actions: Array.isArray(plugin && plugin.actions) ? plugin.actions.filter(function (action) {
        return action && grantedActions.has(action.id);
      }).map(function (action) {
        return {
          id: action && action.id || '',
          description: action && action.description || '',
          runtime_update: action && action.runtime_update || '',
          max_payload_bytes: action && action.max_payload_bytes || 0,
          request_schema_version: action && action.request_schema_version || 1,
          request_schema: action && action.request_schema || null,
          request_schema_digest: action && action.request_schema_digest || '',
          response_schema_version: action && action.response_schema_version || 1,
          response_schema: action && action.response_schema || null,
          response_schema_digest: action && action.response_schema_digest || '',
          read_only: action && action.read_only || ''
        };
      }) : [],
      classes: {
        page: 'veer-page',
        stack: 'veer-stack',
        grid: 'veer-grid',
        card: 'veer-card',
        toolbar: 'veer-toolbar',
        title: 'veer-title',
        description: 'veer-desc',
        muted: 'veer-muted',
        stat: 'veer-stat',
        statLabel: 'veer-stat-label',
        statValue: 'veer-stat-value',
        status: 'veer-status',
        toastStack: 'veer-toast-stack',
        toast: 'veer-toast',
        button: 'veer-button',
        secondaryButton: 'veer-button secondary',
        badge: 'veer-badge',
        table: 'veer-table',
        field: 'veer-field',
        input: 'veer-input',
        mono: 'veer-mono',
        cellStatus: 'veer-cell-status',
        cellActions: 'veer-cell-actions',
        cellWrap: 'veer-cell-wrap'
      }
    };
    return `
(function () {
  var host = ${JSON.stringify(host).replace(/</g, '\\u003c')};
  var resizeTimer = 0;
  var currentLocale = normalizeLocale(host.locale);
  var localeListeners = [];
  var navigationParams = host.navigation && host.navigation.params && typeof host.navigation.params === 'object' ? host.navigation.params : {};
  var navigationListeners = [];
  var currentReadOnly = host.readOnly === true;
  var readOnlyListeners = [];
  // The browser tells the frame about its own tab only. A page in a panel tab that is not
  // open is as hidden as one in another browser tab, so the document answers for both.
  var hiddenInPanel = false;
  Object.defineProperty(document, 'hidden', { configurable: true, get: function () {
    return hiddenInPanel || Reflect.get(Document.prototype, 'hidden', document);
  } });
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: function () {
    return document.hidden ? 'hidden' : 'visible';
  } });
  function updateVisibility(visible) {
    var before = document.hidden;
    hiddenInPanel = visible === false;
    if (document.hidden !== before) document.dispatchEvent(new Event('visibilitychange', { bubbles: true }));
  }
  function updateReadOnly(value) {
    var next = value === true;
    if (next === currentReadOnly) return;
    currentReadOnly = next;
    readOnlyListeners.slice().forEach(function (listener) {
      try {
        listener(currentReadOnly);
      } catch (e) {
        console.error('plugin read-only listener failed:', e);
      }
    });
  }
  function copyNavigationParams() {
    var out = {};
    Object.keys(navigationParams).forEach(function (key) { out[key] = String(navigationParams[key]); });
    return out;
  }
  function applyHostTheme(theme) {
    if (!theme || !theme.variables || typeof theme.variables !== 'object') return;
    Object.keys(theme.variables).forEach(function (name) {
      var value = theme.variables[name];
      if (/^--veer-[a-z0-9-]+$/.test(name) && typeof value === 'string' && value.length < 2048) document.documentElement.style.setProperty(name, value);
    });
    document.documentElement.style.colorScheme = theme.mode === 'dark' ? 'dark' : 'light';
    document.documentElement.dataset.theme = theme.mode === 'dark' ? 'dark' : 'light';
    scheduleHeight();
  }
  applyHostTheme(host.theme);
  function append(parent, children) {
    (Array.isArray(children) ? children : [children]).forEach(function (child) {
      if (child == null || child === false) return;
      parent.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
    });
  }
  function tableCell(tag, text) {
    return host.h(tag, { text: text == null || text === '' ? '—' : String(text) });
  }
  function normalizeLocale(locale) {
    return locale === 'en-US' ? 'en-US' : 'zh-CN';
  }
  function formatText(text, params) {
    text = text == null ? '' : String(text);
    if (!params) return text;
    return text.replace(/\\{\\{(\\w+)\\}\\}/g, function (_, name) {
      if (!Object.prototype.hasOwnProperty.call(params, name)) return '';
      return params[name] == null ? '' : String(params[name]);
    });
  }
  function updateLocale(locale) {
    var next = normalizeLocale(locale);
    if (next === currentLocale) return;
    currentLocale = next;
    if (document && document.documentElement) document.documentElement.lang = currentLocale;
    if (document && document.querySelectorAll) document.querySelectorAll('.veer-notice-close').forEach(function (button) {
      button.setAttribute('aria-label', noticeCloseLabel());
      button.title = noticeCloseLabel();
    });
    localeListeners.slice().forEach(function (listener) {
      try {
        listener(currentLocale);
      } catch (e) {
        console.error('plugin locale listener failed:', e);
      }
    });
    scheduleHeight();
  }
  function measureHeight() {
    var body = document.body;
    if (!body) return 160;
    var bodyRect = body.getBoundingClientRect ? body.getBoundingClientRect() : { top: 0, height: 0 };
    var bottom = 0;
    var children = body.children || [];
    for (var i = 0; i < children.length; i++) {
      var child = children[i];
      if (!child || !child.getBoundingClientRect) continue;
      // Toasts and other fixed overlays do not contribute to document height.
      // Including a bottom-fixed toast prevents an expanded iframe shrinking.
      if (window.getComputedStyle && window.getComputedStyle(child).position === 'fixed') continue;
      var rect = child.getBoundingClientRect();
      bottom = Math.max(bottom, rect.bottom - bodyRect.top);
    }
    var paddingBottom = 0;
    if (window.getComputedStyle) {
      var style = window.getComputedStyle(body);
      paddingBottom = parseFloat(style && style.paddingBottom || '0') || 0;
    }
    return Math.max(Math.ceil(bottom + paddingBottom), 160);
  }
  function postHeight() {
    if (!window.parent || window.parent === window) return;
    window.parent.postMessage({
      type: 'veer-plugin-ui-height',
      pluginId: host.pluginId,
      height: measureHeight()
    }, '*');
  }
  function scheduleHeight() {
    if (resizeTimer) window.cancelAnimationFrame(resizeTimer);
    resizeTimer = window.requestAnimationFrame(function () {
      resizeTimer = 0;
      postHeight();
    });
  }
  // The frame is as tall as its page, so only the dashboard scrolls: the page says which part
  // of it to bring into view, right after its current height.
  function revealElement(element, options) {
    if (!element || typeof element.getBoundingClientRect !== 'function') return;
    if (!window.parent || window.parent === window) {
      if (element.scrollIntoView) element.scrollIntoView({ block: 'nearest' });
      return;
    }
    var rect = element.getBoundingClientRect();
    var y = window.scrollY || 0;
    // Past the frame's height limit the page scrolls inside its frame: bring the element
    // into the frame first, then say where it shows in the frame.
    if (measureHeight() + 2 > ${PLUGIN_FRAME_MAX_HEIGHT}) {
      var view = window.innerHeight || 0;
      if (rect.top < 0 || rect.bottom > view) {
        window.scrollBy(0, rect.top < 0 || rect.bottom - rect.top > view ? rect.top : rect.bottom - view);
        rect = element.getBoundingClientRect();
      }
      y = 0;
    }
    postHeight();
    window.parent.postMessage({
      type: 'veer-plugin-ui-reveal',
      pluginId: host.pluginId,
      top: rect.top + y,
      bottom: rect.bottom + y,
      block: options && options.block === 'start' ? 'start' : 'nearest'
    }, '*');
  }
  // Help tips: a "?" button whose aria-label shows in one box on hover, focus or tap, kept inside the page.
  var tipBox = null;
  var tipFor = null;
  // The part of the page the window shows, or null until it is known.
  var tipView = null;
  // Where on the screen the pointer last was on the "?" of the open tip. An opening tip may scroll the
  // page, which takes the "?" from under the pointer: one that still rests about there has not left it.
  // Only screen pixels are compared, because those of a zoomed page have another size.
  var tipPoint = null;
  function atTipPoint(event) {
    return !!tipPoint && tipFor.isConnected &&
      Math.abs(event.screenX - tipPoint.x) <= 12 && Math.abs(event.screenY - tipPoint.y) <= 12;
  }
  // The scroll waits until the pointer rests: one that only passes over a "?" scrolls nothing, and
  // one that still moves would leave the tip behind.
  var tipRest = 0;
  function dropTipReveal() {
    clearTimeout(tipRest);
    tipRest = 0;
  }
  function revealTipAtRest() {
    dropTipReveal();
    tipRest = setTimeout(function () {
      tipRest = 0;
      fitTip(true);
    }, 120);
  }
  function tipButton(text) {
    var el = document.createElement('button');
    el.type = 'button';
    el.className = 'veer-tip';
    el.textContent = '?';
    if (text != null) el.setAttribute('aria-label', String(text));
    return el;
  }
  function placeTip() {
    if (!tipFor || !tipBox) return;
    var root = document.documentElement;
    var width = root.clientWidth;
    tipBox.style.maxWidth = Math.max(160, Math.min(320, width - 16)) + 'px';
    tipBox.style.left = '0px';
    tipBox.style.top = '0px';
    var at = tipFor.getBoundingClientRect();
    var box = tipBox.getBoundingClientRect();
    var y = window.scrollY || 0;
    var left = Math.max(8, Math.min(at.left + at.width / 2 - box.width / 2, width - box.width - 8));
    var below = at.bottom + 6;
    var above = at.top - box.height - 6;
    function side(view) {
      if (below + box.height <= view.bottom - 12) return below;
      return above >= view.top + 4 ? above : null;
    }
    var top = tipView ? side(tipView) : null;
    if (top === null) top = side({ top: -y, bottom: Math.max(root.clientHeight, root.scrollHeight) - y });
    if (top === null) top = below;
    tipBox.style.left = Math.round(left + (window.scrollX || 0)) + 'px';
    tipBox.style.top = Math.round(top + y) + 'px';
  }
  // The frame is as tall as its page, so only the browser knows which part of it the window
  // shows. A tip that opens and fits on neither side is scrolled into view; an open one
  // leaves the scroll position to the person.
  function fitTip(opens) {
    var el = tipFor;
    if (!el || !window.IntersectionObserver) return;
    new IntersectionObserver(function (entries, observer) {
      observer.disconnect();
      if (tipFor !== el || !entries[0].isIntersecting) return;
      tipView = entries[0].intersectionRect;
      placeTip();
      if (opens) revealElement(tipBox);
    }).observe(document.documentElement);
  }
  function showTip(el, hovered) {
    var text = el.getAttribute('aria-label') || '';
    if (!text || !document.body) return;
    if (!tipBox) {
      tipBox = document.createElement('div');
      tipBox.className = 'veer-tip-box';
      tipBox.id = 'veer-tip-box';
      tipBox.setAttribute('role', 'tooltip');
    }
    if (tipFor && tipFor !== el) tipFor.removeAttribute('aria-describedby');
    if (tipFor !== el) tipPoint = null;
    if (!tipBox.isConnected) document.body.appendChild(tipBox);
    tipFor = el;
    tipBox.textContent = text;
    tipBox.hidden = false;
    el.setAttribute('aria-describedby', tipBox.id);
    tipView = null;
    placeTip();
    dropTipReveal();
    fitTip(!hovered);
    if (hovered) revealTipAtRest();
  }
  function hideTip() {
    if (tipFor) tipFor.removeAttribute('aria-describedby');
    tipFor = null;
    tipPoint = null;
    dropTipReveal();
    if (tipBox) tipBox.hidden = true;
  }
  function tipOf(target) {
    return target && target.closest ? target.closest('.veer-tip') : null;
  }
  // Where the pointer is now: on a node, or out of the page when there is none. A "?" opens as the
  // pointer enters it, or as it moves on from the point where it held another tip open.
  function pointerOver(event, node, enters) {
    var el = tipOf(node);
    if (!el || el !== tipFor) {
      if (node && atTipPoint(event)) return;
      var held = !!tipPoint;
      tipPoint = null;
      // A selection drawn across a "?" with the button down opens nothing and scrolls nothing.
      if (el && (enters || held) && !event.buttons) showTip(el, true);
      else if (tipFor && document.activeElement !== tipFor) hideTip();
    }
    if (!el || el !== tipFor) return;
    tipPoint = { x: event.screenX, y: event.screenY };
    if (tipRest) revealTipAtRest();
  }
  document.addEventListener('mouseover', function (event) { pointerOver(event, event.target, true); });
  document.addEventListener('mouseout', function (event) { pointerOver(event, event.relatedTarget, false); });
  document.addEventListener('mousemove', function (event) { pointerOver(event, event.target, false); });
  // Scrolling on, the person leaves the tip behind.
  document.addEventListener('wheel', function (event) {
    if (!tipPoint) return;
    tipPoint = null;
    dropTipReveal();
    if (tipOf(event.target) !== tipFor && document.activeElement !== tipFor) hideTip();
  }, { passive: true });
  document.addEventListener('focusin', function (event) {
    var el = tipOf(event.target);
    if (el) showTip(el);
    else if (tipFor) hideTip();
  });
  document.addEventListener('focusout', function (event) {
    if (event.target === tipFor) hideTip();
  });
  // The text field the button went down in: a selection drawn out of a field and let go over the field's
  // own label clicks the label, which says nothing about where the person wants to be.
  var pressedField = null;
  document.addEventListener('pointerdown', function (event) {
    pressedField = event.target && event.target.closest ? event.target.closest('textarea, input:not([type="checkbox"]):not([type="radio"])') : null;
  }, true);
  document.addEventListener('pointerup', function () {
    setTimeout(function () { pressedField = null; }, 0);
  }, true);
  // A click on a label's text goes to the first control in the label; when
  // that is a "?" placed before the field, focus the field instead.
  var labelClickFrom = null;
  document.addEventListener('click', function (event) {
    if (pressedField && event.target !== pressedField && event.target.closest && event.target.closest('label') && event.target.contains(pressedField)) {
      event.preventDefault();
      return;
    }
    var el = tipOf(event.target);
    var label = el && el.closest('label');
    if (label && labelClickFrom && labelClickFrom !== el && label.contains(labelClickFrom)) {
      labelClickFrom = null;
      event.preventDefault();
      event.stopPropagation();
      var control = Array.prototype.find.call(label.querySelectorAll('input, select, textarea, button'), function (node) {
        return !node.classList.contains('veer-tip') && !node.disabled;
      });
      if (!control) return;
      // The focus shows the caret and so scrolls a long text to it: the person reads where it was.
      var top = control.scrollTop;
      control.focus();
      control.scrollTop = top;
      if (control.type === 'checkbox' || control.type === 'radio') control.click();
      return;
    }
    labelClickFrom = el ? null : event.target;
    if (labelClickFrom) setTimeout(function () { labelClickFrom = null; }, 0);
  }, true);
  // A tap shows the tip; inside a label or summary it does not toggle the control.
  document.addEventListener('click', function (event) {
    var el = tipOf(event.target);
    if (el) {
      event.preventDefault();
      showTip(el);
    } else if (tipFor && !atTipPoint(event)) hideTip();
  });
  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape' || !tipFor) return;
    var el = tipFor;
    hideTip();
    if (el.blur) el.blur();
  });
  window.addEventListener('resize', function () {
    placeTip();
    fitTip(false);
  });
  // The panel does not see input inside the frame, so a request says when it follows none:
  // that is the page's own refresh, which does not keep a session alive.
  var inputAt = 0;
  var newInput = false;
  ['pointerdown', 'keydown', 'input', 'wheel', 'touchstart'].forEach(function (type) {
    document.addEventListener(type, function (event) {
      if (!event.isTrusted) return;
      inputAt = Date.now();
      newInput = true;
    }, { capture: true, passive: true });
  });
  function followsNoInput(op) {
    var none = !newInput && Date.now() - inputAt >= ${pluginUIActivityMs};
    // The ui calls end at the panel and leave the input to the next real request.
    if (op.indexOf('ui.') !== 0) newInput = false;
    return none;
  }
  var rpcSeq = 0;
  var rpcEpoch = Date.now().toString(36) + ':' + Math.random().toString(36).slice(2);
  var pendingRPC = Object.create(null);
  var pendingRPCCount = 0;
  var pendingRPCBytes = 0;
  var headerButtons = [];
  var headerObserver = null;
  var headerTimer = 0;
  var headerRevision = 0;
  var headerSignature = '';
  function syncHeaderActions() {
    if (headerTimer) window.clearTimeout(headerTimer);
    headerTimer = window.setTimeout(function () {
      headerTimer = 0;
      var actions = headerButtons.map(function (button, index) {
        return { id: String(index), label: button.textContent.trim().slice(0, 80), primary: !button.classList.contains('secondary'), danger: button.classList.contains('is-danger'), disabled: button.disabled, hidden: button.hidden, title: String(button.title || '').slice(0, 300) };
      });
      var signature = JSON.stringify(actions);
      if (signature === headerSignature) return;
      headerSignature = signature;
      var revision = headerRevision;
      rpc('ui.header', { epoch: rpcEpoch + ':' + revision, actions: actions }).then(function () {
        if (revision === headerRevision) headerButtons.forEach(function (button) { button.classList.add('veer-hosted-action'); });
      }).catch(function () {
        if (revision === headerRevision) { headerSignature = ''; headerButtons.forEach(function (button) { button.classList.remove('veer-hosted-action'); }); }
      });
    }, 40);
  }
  function utf8ByteLength(value) {
    value = String(value == null ? '' : value);
    var bytes = 0;
    for (var i = 0; i < value.length; i++) {
      var code = value.charCodeAt(i);
      if (code < 0x80) bytes += 1;
      else if (code < 0x800) bytes += 2;
      else if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length && value.charCodeAt(i + 1) >= 0xdc00 && value.charCodeAt(i + 1) <= 0xdfff) {
        bytes += 4;
        i++;
      } else bytes += 3;
    }
    return bytes;
  }
  function rpcError(message, status) {
    var error = new Error(message);
    error.status = status || 0;
    return error;
  }
  function releasePendingRPC(id) {
    var pending = pendingRPC[id];
    if (!pending) return null;
    delete pendingRPC[id];
    pendingRPCCount = Math.max(0, pendingRPCCount - 1);
    pendingRPCBytes = Math.max(0, pendingRPCBytes - pending.bytes);
    if (pending.timeout) window.clearTimeout(pending.timeout);
    return pending;
  }
  function rpc(op, payload, options) {
    options = options || {};
    if (!window.parent || window.parent === window) {
      return Promise.reject(new Error('plugin host bridge is unavailable'));
    }
    payload = payload || {};
    var encoded;
    try {
      encoded = JSON.stringify({ op: op, payload: payload });
    } catch (error) {
      return Promise.reject(rpcError('plugin host request must be JSON serializable', 400));
    }
    var bytes = utf8ByteLength(encoded);
    if (bytes > host.rpcLimits.max_payload_bytes) {
      return Promise.reject(rpcError('plugin host request exceeds the payload limit', 413));
    }
    if (pendingRPCCount >= host.rpcLimits.max_inflight || pendingRPCBytes + bytes > host.rpcLimits.max_pending_bytes) {
      return Promise.reject(rpcError('plugin host request queue is full', 429));
    }
    var id = host.pluginId + ':' + rpcEpoch + ':' + (++rpcSeq);
    // A long request (a file upload) waits as long as the host reports
    // progress, a question for as long as a person takes to answer it; any
    // other has 30 seconds.
    var waitMs = options.idleTimeoutMs > 0 ? options.idleTimeoutMs : 30000;
    return new Promise(function (resolve, reject) {
      function arm() {
        return window.setTimeout(function () {
          var pending = releasePendingRPC(id);
          if (!pending) return;
          pending.reject(rpcError('plugin host request timed out', 504));
        }, waitMs);
      }
      pendingRPC[id] = { resolve: resolve, reject: reject, timeout: arm(), bytes: bytes, onProgress: typeof options.onProgress === 'function' ? options.onProgress : null, arm: arm };
      pendingRPCCount++;
      pendingRPCBytes += bytes;
      try {
        window.parent.postMessage({
          type: 'veer-plugin-rpc',
          pluginId: host.pluginId,
          id: id,
          op: op,
          payload: payload,
          background: followsNoInput(op)
        }, '*');
      } catch (error) {
        releasePendingRPC(id);
        reject(error);
      }
    });
  }
  window.addEventListener('message', function (event) {
    if (!window.parent || event.source !== window.parent) return;
    var data = event && event.data && typeof event.data === 'object' ? event.data : null;
    if (data && data.type === 'veer-plugin-locale' && data.pluginId === host.pluginId) {
      updateLocale(data.locale);
      applyHostTheme(data.theme);
      if (typeof data.readOnly === 'boolean') updateReadOnly(data.readOnly);
      if (headerButtons.length) syncHeaderActions();
      return;
    }
    if (data && data.type === 'veer-plugin-visibility' && data.pluginId === host.pluginId) {
      updateVisibility(data.visible);
      return;
    }
    if (data && data.type === 'veer-plugin-navigate' && data.pluginId === host.pluginId) {
      navigationParams = data.params && typeof data.params === 'object' ? data.params : {};
      navigationListeners.slice().forEach(function (callback) {
        try {
          callback(copyNavigationParams());
        } catch (error) {
          if (window.console && typeof window.console.error === 'function') window.console.error(error);
        }
      });
      return;
    }
    if (data && data.type === 'veer-plugin-header-action' && data.pluginId === host.pluginId && data.epoch === rpcEpoch + ':' + headerRevision) {
      var button = headerButtons[Number(data.id)];
      if (button && !button.disabled && !button.hidden) button.click();
      return;
    }
    if (data && data.type === 'veer-plugin-rpc-progress' && data.pluginId === host.pluginId && data.id && pendingRPC[data.id]) {
      var waiting = pendingRPC[data.id];
      window.clearTimeout(waiting.timeout);
      waiting.timeout = waiting.arm();
      if (waiting.onProgress) {
        try {
          waiting.onProgress({ loaded: Number(data.loaded) || 0, total: Number(data.total) || 0 });
        } catch (error) {
          if (window.console && typeof window.console.error === 'function') window.console.error(error);
        }
      }
      return;
    }
    if (!data || data.type !== 'veer-plugin-rpc-result' || data.pluginId !== host.pluginId || !data.id) return;
    var pending = releasePendingRPC(data.id);
    if (!pending) return;
    if (data.ok) {
      pending.resolve(data.result);
    } else {
      var error = new Error(data.error || 'plugin host request failed');
      error.payload = data.error_payload || null;
      error.status = data.status || 0;
      if (error.payload && typeof error.payload === 'object') {
        error.runtime_status = error.payload.runtime_status || null;
        error.runtime_error = error.payload.runtime_error || '';
      }
      pending.reject(error);
    }
  });
  host.h = function (tag, opts, children) {
    var el = document.createElement(tag);
    opts = opts || {};
    if (opts.className) el.className = opts.className;
    if (opts.text != null) el.textContent = String(opts.text);
    if (opts.title) el.title = String(opts.title);
    if (opts.attrs) Object.keys(opts.attrs).forEach(function (key) {
      if (opts.attrs[key] == null || opts.attrs[key] === false) return;
      el.setAttribute(key, opts.attrs[key] === true ? '' : String(opts.attrs[key]));
    });
    if (children != null) append(el, children);
    return el;
  };
  host.stack = function (children, opts) {
    opts = opts || {};
    opts.className = [host.classes.stack, opts.className || ''].filter(Boolean).join(' ');
    return host.h('div', opts, children);
  };
  host.card = function (children, opts) {
    opts = opts || {};
    opts.className = [host.classes.card, opts.className || ''].filter(Boolean).join(' ');
    return host.h('section', opts, children);
  };
  host.button = function (text, onClick, secondary) {
    var btn = host.h('button', { className: secondary ? host.classes.secondaryButton : host.classes.button, text: text, attrs: { type: 'button' } });
    if (typeof onClick === 'function') btn.onclick = onClick;
    return btn;
  };
  // host.patch(parent, nodes): like parent.replaceChildren(...nodes), but in place (dom.js).
  host.patch = (${app.createDOMPatcher})().patch;
  host.setButtonState = function (button, state) {
    if (!button) return button;
    state = state || {};
    var busy = state.busy === true;
    var disabled = busy || state.disabled === true;
    var busyWidth = 0;
    if (busy && button.dataset && !button.dataset.veerBusyWidth && typeof button.getBoundingClientRect === 'function') {
      busyWidth = Math.ceil(Number(button.getBoundingClientRect().width) || 0);
    }
    if (state.label != null && button.textContent !== String(state.label)) button.textContent = String(state.label);
    if (button.dataset) {
      if (busy && !button.dataset.veerBusyWidth && busyWidth > 0) {
        button.dataset.veerBusyWidth = String(busyWidth);
        if (button.style) button.style.minWidth = busyWidth + 'px';
      } else if (!busy && button.dataset.veerBusyWidth) {
        delete button.dataset.veerBusyWidth;
        if (button.style) button.style.minWidth = '';
      }
      button.dataset.state = String(state.state || (busy ? 'busy' : (disabled ? 'disabled' : 'ready')));
    }
    button.disabled = disabled;
    button.hidden = state.hidden === true;
    button.title = state.title == null ? '' : String(state.title);
    if (typeof button.setAttribute === 'function') {
      button.setAttribute('aria-busy', busy ? 'true' : 'false');
      button.setAttribute('aria-disabled', disabled ? 'true' : 'false');
    }
    function toggleClass(name, enabled) {
      if (button.classList && typeof button.classList.toggle === 'function') {
        button.classList.toggle(name, enabled);
        return;
      }
      var classes = String(button.className || '').split(/\\s+/).filter(Boolean).filter(function (item) { return item !== name; });
      if (enabled) classes.push(name);
      button.className = classes.join(' ');
    }
    toggleClass('is-busy', busy);
    toggleClass('is-danger', state.tone === 'danger');
    return button;
  };
  host.badge = function (text, title) {
    return host.h('span', { className: host.classes.badge, text: text, title: title || '' });
  };
  // The pill's tone follows its text, and keeps following it when a page rewrites the label later.
  // A page that knows the tone gives it: 'live', 'off', 'warn' or 'error'.
  function statusTone(value) {
    var text = String(value || '').toLowerCase();
    if (/error|fail|invalid|conflict|失败|错误|异常|冲突/.test(text)) return 'error';
    if (/warn|degrad|retry|partial|partly|incomplete|redial|no result|leftover|警告|降级|重试|部分|不完整|重拨|没有收到|残留/.test(text)) return 'warn';
    if (/(^|[ _])not[ _]|unsaved|idle|disabled|disconnected|stopped|inactive|pending|unknown|deleted|removed|torn down|^(tearing|saving|installing)|ing$|空闲|未|已停止|已禁用|已断开|已拆除|已删除|中$/.test(text)) return 'off';
    return 'live';
  }
  host.status = function (text, tone) {
    var node = host.h('span', { className: host.classes.status, text: String(text || '').replace(/_/g, ' ') });
    // The given tone is an attribute too: F.patch takes it to the pill on the page with the new text.
    if (tone) node.setAttribute('data-tone-set', tone);
    var sync = function () { node.setAttribute('data-tone', node.getAttribute('data-tone-set') || statusTone(node.textContent)); };
    sync();
    if (typeof MutationObserver === 'function') new MutationObserver(sync).observe(node, { childList: true, characterData: true, subtree: true });
    return node;
  };
  Object.defineProperty(host, 'locale', {
    enumerable: true,
    get: function () {
      return currentLocale;
    }
  });
  host.t = function (messages, key, params) {
    key = String(key == null ? '' : key);
    if (!messages || typeof messages !== 'object') return formatText(key, params);
    var dict = messages[currentLocale] && typeof messages[currentLocale] === 'object' ? messages[currentLocale] : null;
    var fallback = messages['en-US'] && typeof messages['en-US'] === 'object'
      ? messages['en-US']
      : (messages['zh-CN'] && typeof messages['zh-CN'] === 'object' ? messages['zh-CN'] : {});
    var text = dict && Object.prototype.hasOwnProperty.call(dict, key) ? dict[key]
      : (fallback && Object.prototype.hasOwnProperty.call(fallback, key) ? fallback[key] : key);
    return formatText(text, params);
  };
  host.onLocaleChange = function (callback) {
    if (typeof callback !== 'function') return function () {};
    localeListeners.push(callback);
    return function unsubscribe() {
      localeListeners = localeListeners.filter(function (item) { return item !== callback; });
    };
  };
  host.toast = function (message, timeout) {
    var stack = document.querySelector('.' + host.classes.toastStack);
    if (!stack) {
      stack = host.h('div', { className: host.classes.toastStack, attrs: { role: 'status', 'aria-live': 'polite' } });
      document.body.appendChild(stack);
    }
    var toast = host.h('div', { className: host.classes.toast, text: message || '' });
    stack.appendChild(toast);
    window.requestAnimationFrame(function () { toast.classList.add('is-visible'); });
    window.setTimeout(function () {
      toast.classList.remove('is-visible');
      window.setTimeout(function () {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
        scheduleHeight();
      }, 180);
    }, timeout || 2200);
    scheduleHeight();
    return toast;
  };
  host.errorText = function (error, fallback) {
    if (!error) return fallback || 'Unknown error';
    if (typeof error === 'string') return error;
    var payload = error.payload && typeof error.payload === 'object' ? error.payload : null;
    var runtimeStatus = error.runtime_status || (payload && payload.runtime_status) || null;
    var message = error.runtime_error || (payload && payload.runtime_error) || '';
    if (!message && runtimeStatus && typeof runtimeStatus === 'object') {
      message = runtimeStatus.last_error || runtimeStatus.error || '';
    }
    if (!message && payload) message = payload.error || payload.message || '';
    if (!message && error.message) message = error.message;
    if (!message) message = String(error);
    return String(message || fallback || 'Unknown error');
  };
  host.toastError = function (error, timeout) {
    return host.toast(host.errorText(error), timeout || 4200);
  };
  // Legacy toast() keeps its DOM return value; new pages use host notifications.
  host.notify = function (message, timeout, tone) {
    return rpc('ui.toast', { message: String(message || '').slice(0, 2000), timeout: timeout || 2800, tone: tone || 'info' }).then(function () { return true; }, function () { return false; });
  };
  host.notifyError = function (error, timeout) { return host.notify(host.errorText(error), timeout || 4200, 'error'); };
  host.headerActions = function (buttons) {
    if (!Array.isArray(buttons) || buttons.length > 2 || buttons.some(function (button) { return !button || button.tagName !== 'BUTTON'; })) throw new Error('headerActions expects at most two buttons');
    if (buttons.filter(function (button) { return !button.classList.contains('secondary'); }).length > 1) throw new Error('headerActions accepts one primary button');
    if (headerObserver) headerObserver.disconnect();
    headerButtons.forEach(function (button) { button.classList.remove('veer-hosted-action'); });
    headerButtons = buttons.slice();
    headerRevision++;
    headerSignature = '';
    if (window.MutationObserver) {
      headerObserver = new MutationObserver(syncHeaderActions);
      headerButtons.forEach(function (button) { headerObserver.observe(button, { attributes: true, attributeFilter: ['disabled', 'hidden', 'class', 'title'], childList: true, characterData: true, subtree: true }); });
    }
    syncHeaderActions();
  };
  host.stat = function (label, value, detail) {
    return host.h('div', { className: host.classes.stat, title: detail || '' }, [
      host.h('span', { className: host.classes.statLabel, text: label }),
      host.h('span', { className: host.classes.statValue, text: value == null || value === '' ? '—' : String(value) })
    ]);
  };
  host.table = function (headers, rows) {
    var labels = (headers || []).map(function (header) { return header == null ? '' : String(header); });
    return host.h('table', { className: host.classes.table }, [
      host.h('thead', null, host.h('tr', null, labels.map(function (header) { return tableCell('th', header); }))),
      host.h('tbody', null, (rows || []).map(function (row) {
        return host.h('tr', null, (row || []).map(function (cell, index) {
          var node = tableCell('td', cell);
          // A narrow page stacks each row into a card and labels its cells.
          if (labels[index]) node.setAttribute('data-label', labels[index]);
          return node;
        }));
      }))
    ]);
  };
  host.recordPicker = function (options) {
    options = options || {};
    var newValue = options.newValue || '__veer_new_record__';
    var keys = [];
    var listeners = [];
    var select = host.h('select', { className: host.classes.input });
    var input = host.h('input', {
      className: host.classes.input,
      attrs: { type: 'text', placeholder: labelValue(options.newPlaceholder) }
    });
    var root = host.h('div', { className: 'veer-record-picker' }, [select, input]);

    function labelValue(value) {
      return typeof value === 'function' ? String(value() || '') : String(value || '');
    }
    function uniqueKeys(values) {
      var seen = {};
      return (Array.isArray(values) ? values : []).map(function (value) {
        return String(value == null ? '' : value).trim();
      }).filter(function (value) {
        if (!value || value === newValue || seen[value]) return false;
        seen[value] = true;
        return true;
      }).sort();
    }
    function render(selected, forceNew) {
      selected = String(selected == null ? '' : selected).trim();
      select.replaceChildren();
      keys.forEach(function (key) {
        select.appendChild(host.h('option', { text: key, attrs: { value: key } }));
      });
      select.appendChild(host.h('option', {
        text: labelValue(options.newLabel) || 'New...',
        attrs: { value: newValue }
      }));
      if (!forceNew && selected && keys.indexOf(selected) >= 0) {
        select.value = selected;
        input.value = selected;
        input.hidden = true;
      } else {
        select.value = newValue;
        input.value = selected || labelValue(options.defaultKey);
        input.hidden = false;
      }
      scheduleHeight();
    }
    function notifyChange() {
      var detail = { key: api.value(), isNew: api.isNew() };
      listeners.slice().forEach(function (listener) { listener(detail); });
      scheduleHeight();
    }
    select.addEventListener('change', function () {
      if (select.value === newValue) {
        input.value = '';
        input.hidden = false;
        input.focus();
      } else {
        input.value = select.value;
        input.hidden = true;
      }
      notifyChange();
    });
    input.addEventListener('input', scheduleHeight);

    var api = {
      element: root,
      select: select,
      input: input,
      value: function () {
        return select.value === newValue ? input.value.trim() : String(select.value || '').trim();
      },
      isNew: function () { return select.value === newValue; },
      keys: function () { return keys.slice(); },
      setKeys: function (values, selected, forceNew) {
        keys = uniqueKeys(values);
        render(selected, forceNew === true);
      },
      selectKey: function (key) {
        key = String(key == null ? '' : key).trim();
        render(key, keys.indexOf(key) < 0);
      },
      resetNew: function (suggestedKey) {
        render(String(suggestedKey || ''), true);
      },
      refreshLabels: function () {
        input.placeholder = labelValue(options.newPlaceholder);
        render(api.value(), api.isNew());
      },
      onChange: function (listener) {
        if (typeof listener === 'function') listeners.push(listener);
        return api;
      }
    };
    render(labelValue(options.defaultKey), true);
    return api;
  };
  host.collectionEditor = function (options) {
    options = options || {};
    var columns = Array.isArray(options.columns) ? options.columns : [];
    var entries = [];
    var rows = host.h('div', { className: 'veer-collection-rows' });
    var empty = host.h('p', { className: 'veer-collection-empty' });
    var addButton = host.button('', function () { add({}); }, true);
    var root = host.h('div', { className: 'veer-collection-editor' }, [
      rows,
      empty,
      host.h('div', { className: 'veer-collection-actions' }, [addButton])
    ]);

    function labelValue(value) {
      return typeof value === 'function' ? String(value() || '') : String(value || '');
    }
    function updateEmpty() {
      empty.hidden = entries.length > 0;
      empty.textContent = labelValue(options.emptyLabel) || 'No entries.';
      addButton.textContent = labelValue(options.addLabel) || 'Add';
      scheduleHeight();
    }
    function add(value) {
      value = value && typeof value === 'object' ? value : {};
      var inputs = {};
      var fields = columns.map(function (column) {
        var attrs = {
          type: column.type || 'text',
          value: value[column.key] == null ? '' : value[column.key],
          placeholder: labelValue(column.placeholder),
          'aria-label': labelValue(column.label) || column.key
        };
        ['min', 'max', 'step', 'inputmode'].forEach(function (name) {
          if (column[name] != null) attrs[name] = column[name];
        });
        var input = host.h('input', { className: host.classes.input, attrs: attrs });
        inputs[column.key] = input;
        return host.h('label', {
          className: 'veer-collection-field' + (column.wide ? ' wide' : '')
        }, [
          host.h('span', { text: labelValue(column.label) || column.key, title: labelValue(column.label) || column.key }),
          input
        ]);
      });
      var remove = host.button(labelValue(options.removeText) || 'x', null, true);
      remove.className += ' veer-collection-remove';
      remove.title = labelValue(options.removeLabel) || 'Remove';
      remove.setAttribute('aria-label', remove.title);
      var row = host.h('div', { className: 'veer-collection-row' }, fields.concat([remove]));
      var entry = { row: row, inputs: inputs, original: Object.assign({}, value), labels: fields, remove: remove };
      remove.addEventListener('click', function () {
        entries = entries.filter(function (item) { return item !== entry; });
        if (row.parentNode) row.parentNode.removeChild(row);
        updateEmpty();
      });
      entries.push(entry);
      rows.appendChild(row);
      updateEmpty();
      return entry;
    }
    function values() {
      return entries.map(function (entry) {
        var out = Object.assign({}, entry.original);
        var populated = false;
        columns.forEach(function (column) {
          var raw = String(entry.inputs[column.key].value == null ? '' : entry.inputs[column.key].value).trim();
          if (!raw) {
            delete out[column.key];
            return;
          }
          populated = true;
          out[column.key] = column.type === 'number' ? Number(raw) : raw;
        });
        return populated ? out : null;
      }).filter(Boolean);
    }
    function setValues(next) {
      entries = [];
      rows.replaceChildren();
      (Array.isArray(next) ? next : []).forEach(add);
      updateEmpty();
    }
    function refreshLabels() {
      entries.forEach(function (entry) {
        columns.forEach(function (column, index) {
          var label = labelValue(column.label) || column.key;
          var span = entry.labels[index] && entry.labels[index].querySelector('span');
          if (span) {
            span.textContent = label;
            span.title = label;
          }
          entry.inputs[column.key].placeholder = labelValue(column.placeholder);
          entry.inputs[column.key].setAttribute('aria-label', label);
        });
        entry.remove.textContent = labelValue(options.removeText) || 'x';
        entry.remove.title = labelValue(options.removeLabel) || 'Remove';
        entry.remove.setAttribute('aria-label', entry.remove.title);
      });
      updateEmpty();
    }
    var api = {
      element: root,
      add: add,
      setValues: setValues,
      values: values,
      refreshLabels: refreshLabels,
      count: function () { return entries.length; }
    };
    updateEmpty();
    return api;
  };
  host.data = Object.freeze({
    list: function (resource, options) {
      options = options || {};
      return rpc('data.list', { resource: resource, limit: options.limit, offset: options.offset });
    },
    get: function (resource, key) {
      return rpc('data.get', { resource: resource, key: key });
    },
    create: function (resource, data, options) {
      options = options || {};
      return rpc('data.create', { resource: resource, key: options.key || '', data: data, enabled: options.enabled });
    },
    update: function (resource, key, data, options) {
      options = options || {};
      return rpc('data.update', { resource: resource, key: key, data: data, enabled: options.enabled });
    },
    upsert: function (resource, key, data, options) {
      options = options || {};
      return host.data.update(resource, key, data, options).catch(function (error) {
        if (!error || error.status !== 404) throw error;
        return host.data.create(resource, data, Object.assign({}, options, { key: key }));
      });
    },
    delete: function (resource, key) {
      return rpc('data.delete', { resource: resource, key: key });
    }
  });
  host.plugins = Object.freeze({
    resources: Object.freeze({
      list: function (plugin, resource, options) {
        options = options || {};
        return rpc('plugins.resources.list', {
          plugin: plugin,
          resource: resource,
          limit: options.limit,
          offset: options.offset
        });
      },
      get: function (plugin, resource, key) {
        return rpc('plugins.resources.get', { plugin: plugin, resource: resource, key: key });
      }
    })
  });
  function appendAssetElement(element) {
    var parent = document.head || document.body || document.documentElement;
    if (!parent || !parent.appendChild) throw new Error('plugin document cannot attach an asset');
    parent.appendChild(element);
    scheduleHeight();
    return element;
  }
  host.assets = Object.freeze({
    text: function (path) {
      return rpc('asset.text', { path: path });
    },
    json: function (path) {
      return rpc('asset.json', { path: path });
    },
    style: function (path, options) {
      options = options || {};
      return rpc('asset.style', { path: path }).then(function (source) {
        var element = document.createElement('style');
        element.setAttribute('data-veer-plugin-asset', String(path));
        if (options.media) element.setAttribute('media', String(options.media));
        element.textContent = String(source || '');
        return appendAssetElement(element);
      });
    },
    script: function (path) {
      return rpc('asset.script', { path: path }).then(function (source) {
        var element = document.createElement('script');
        element.setAttribute('data-veer-plugin-asset', String(path));
        element.textContent = String(source || '') + '\\n//# sourceURL=veer-plugin://' + host.pluginId + '/' + String(path);
        return appendAssetElement(element);
      });
    },
    dataURL: function (path) {
      return rpc('asset.data_url', { path: path });
    }
  });
  host.action = function (name, payload) {
    return rpc('action', { action: name, payload: payload || {} });
  };
  // File areas (control.files.v1): the data travels as a Blob to the
  // panel, which streams it to the host; nothing is JSON-encoded.
  function fileData(data) {
    if (typeof Blob !== 'undefined' && data instanceof Blob) return data;
    if (typeof data === 'string' || data instanceof ArrayBuffer || ArrayBuffer.isView(data)) return new Blob([data]);
    throw rpcError('file data must be a File, a Blob, an ArrayBuffer or text', 400);
  }
  host.files = {
    areas: Array.isArray(host.fileAreas) ? host.fileAreas.slice() : [],
    list: function (area) {
      return rpc('files.list', area ? { area: area } : {});
    },
    text: function (area, name) {
      return rpc('files.text', { area: area, name: name });
    },
    get: function (area, name) {
      return rpc('files.blob', { area: area, name: name });
    },
    download: function (area, name) {
      return rpc('files.download', { area: area, name: name });
    },
    put: function (area, name, data, options) {
      options = options || {};
      var body;
      try {
        body = fileData(data);
      } catch (error) {
        return Promise.reject(error);
      }
      return rpc('files.put', { area: area, name: name, data: body, sha256: options.sha256 || '' }, { onProgress: options.onProgress, idleTimeoutMs: 120000 });
    },
    remove: function (area, name) {
      return rpc('files.delete', { area: area, name: name });
    }
  };
  host.confirm = function (options) {
    options = options || {};
    return rpc('ui.confirm', {
      title: options.title,
      message: options.message,
      confirmText: options.confirmText,
      cancelText: options.cancelText,
      danger: options.danger === true
    }, { idleTimeoutMs: 24 * 3600 * 1000 }).then(function (confirmed) { return confirmed === true; });
  };
  host.requestResize = scheduleHeight;
  host.scrollIntoView = revealElement;
  host.tip = tipButton;
  // Notices: content (text or nodes) with a tone dot and a close button. A
  // notice closed once stays closed while the page lives, as long as its key
  // (by default its text) is the same, so a redraw does not bring it back.
  // remember: false only hides this one (an action error: the page clears it
  // in onClose, and the next failure shows again).
  var closedNotices = {};
  function noticeCloseLabel() { return currentLocale === 'en-US' ? 'Dismiss' : '\u5173\u95ed\u63d0\u793a'; }
  host.notice = function (content, options) {
    options = options || {};
    var tone = options.tone === 'danger' || options.tone === 'error' ? 'danger' : options.tone === 'info' || options.tone === 'ok' ? options.tone : 'warn';
    var el = host.h('div', {
      className: 'veer-notice' + (options.className ? ' ' + options.className : ''),
      attrs: { 'data-tone': tone, role: tone === 'danger' ? 'alert' : 'status' }
    });
    var body = host.h('div', { className: 'veer-notice-body' }, content);
    el.appendChild(body);
    if (options.dismissible === false) return el;
    var id = (options.key != null ? String(options.key) : '') + '\\u0000' + body.textContent;
    el.patchKey = 'notice' + id;
    var close = host.h('button', { className: 'veer-notice-close', attrs: { type: 'button', 'aria-label': noticeCloseLabel(), title: noticeCloseLabel() } });
    close.onclick = function (event) {
      var closed = event.currentTarget.parentNode;
      if (options.remember !== false) closedNotices[id] = true;
      // The same error shown again gets a new notice.
      else closed.patchKey = 'closed' + id;
      closed.hidden = true;
      if (typeof options.onClose === 'function') options.onClose();
      scheduleHeight();
    };
    el.appendChild(close);
    if (options.remember !== false && closedNotices[id]) el.hidden = true;
    return el;
  };
  delete host.readOnly;
  Object.defineProperty(host, 'readOnly', {
    enumerable: true,
    get: function () { return currentReadOnly; }
  });
  host.onReadOnlyChange = function (callback) {
    if (typeof callback !== 'function') return function () {};
    readOnlyListeners.push(callback);
    return function unsubscribe() {
      readOnlyListeners = readOnlyListeners.filter(function (item) { return item !== callback; });
    };
  };
  delete host.navigation;
  Object.defineProperty(host, 'navigation', {
    enumerable: true,
    get: function () { return Object.freeze({ params: Object.freeze(copyNavigationParams()) }); }
  });
  host.navigate = function (target, options) {
    var params = options && options.params != null ? options.params : {};
    return rpc('ui.navigate', { target: String(target == null ? '' : target), params: params }).then(function (result) { return result === true; });
  };
  host.onNavigate = function (callback) {
    if (typeof callback !== 'function') return function () {};
    navigationListeners.push(callback);
    return function unsubscribe() {
      navigationListeners = navigationListeners.filter(function (item) { return item !== callback; });
    };
  };
  // Interaction: a field or list in use, or a menu or dialog open. The panel
  // holds its background refresh while the page in focus reports one, so a
  // poll does not change the page around an open list or menu. Reported on
  // change only.
  var interactionActive = false;
  var interactionTimer = 0;
  function interacting() {
    var active = document.activeElement;
    if (active && active !== document.body && active !== document.documentElement) {
      var tag = String(active.tagName || '').toUpperCase();
      if (tag === 'SELECT' || tag === 'TEXTAREA' || active.isContentEditable) return true;
      if (tag === 'INPUT' && !/^(button|submit|reset|checkbox|radio|range|color|file|image|hidden)$/i.test(String(active.type || ''))) return true;
    }
    return !!document.querySelector('dialog[open], [role="menu"]:not([hidden]), [role="listbox"]:not([hidden]), [aria-haspopup][aria-expanded="true"]');
  }
  function reportInteraction() {
    interactionTimer = 0;
    var now = interacting();
    if (now === interactionActive) return;
    interactionActive = now;
    if (!window.parent || window.parent === window) return;
    window.parent.postMessage({ type: 'veer-plugin-ui-interaction', pluginId: host.pluginId, active: now }, '*');
  }
  function scheduleInteraction() {
    if (!interactionTimer) interactionTimer = window.setTimeout(reportInteraction, 0);
  }
  document.addEventListener('focusin', scheduleInteraction);
  document.addEventListener('focusout', scheduleInteraction);
  document.addEventListener('toggle', scheduleInteraction, true);
  window.VeerPluginHost = Object.freeze(host);
  if (document && document.documentElement) document.documentElement.lang = currentLocale;
  document.addEventListener('DOMContentLoaded', function () {
    document.body.classList.add('veer-plugin-body');
    scheduleHeight();
    window.setTimeout(scheduleHeight, 80);
    window.setTimeout(scheduleHeight, 300);
    if (window.ResizeObserver) {
      new ResizeObserver(scheduleHeight).observe(document.body);
    }
    if (window.MutationObserver) {
      new MutationObserver(function () {
        scheduleHeight();
        scheduleInteraction();
      }).observe(document.documentElement, {
        attributes: true,
        childList: true,
        subtree: true,
        characterData: true
      });
    }
  });
  window.addEventListener('load', scheduleHeight);
  window.addEventListener('resize', scheduleHeight);
})();`;
  }

  const pluginFrameSandbox = 'allow-scripts';
  const pluginFrameCSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; manifest-src 'none'; form-action 'none'; base-uri 'none'";
  const pluginFrameCSPAttribute = pluginFrameCSP.replace(/&/g, '&amp;').replace(/"/g, '&quot;');

  function decoratePluginHTML(html, plugin) {
    const securityPrefix = [
      '<meta http-equiv="Content-Security-Policy" content="' + pluginFrameCSPAttribute + '">',
      '<meta name="referrer" content="no-referrer">'
    ].join('');
    const injection = [
      '<style data-veer-plugin-host>',
      pluginHostComponentCSS(),
      '</style>',
      '<script data-veer-plugin-host>',
      pluginHostComponentJS(plugin).replace(/<\/script/gi, '<\\/script'),
      '</script>'
    ].join('');
    let decorated;
    if (/<head(\s[^>]*)?>/i.test(html)) {
      decorated = html.replace(/<head(\s[^>]*)?>/i, (match) => match + injection);
    } else if (/<html(\s[^>]*)?>/i.test(html)) {
      decorated = html.replace(/<html(\s[^>]*)?>/i, (match) => match + '<head>' + injection + '</head>');
    } else {
      decorated = '<head>' + injection + '</head>' + html;
    }
    const doctype = decorated.match(/^(\uFEFF?\s*<!doctype[^>]*>)/i);
    if (doctype) {
      return doctype[1] + securityPrefix + decorated.slice(doctype[1].length);
    }
    return securityPrefix + decorated;
  }

  function setPluginUIPanelLoading(plugin, entry) {
    const panel = app.el.pluginUIPanel;
    if (!panel) return false;
    panel.hidden = false;
    if (app.el.pluginUITitle) app.el.pluginUITitle.textContent = plugin.name || plugin.id || app.t('plugins.ui.emptyTitle');
    if (app.el.pluginUIMeta) app.el.pluginUIMeta.textContent = app.t('plugins.opening');
    if (app.el.pluginUIFrame) {
      app.el.pluginUIFrame.title = plugin.name || plugin.id || 'Plugin UI';
      preparePluginFrame(app.el.pluginUIFrame, plugin, entry);
      app.el.pluginUIFrame.src = 'about:blank';
    }
    if (typeof panel.scrollIntoView === 'function') panel.scrollIntoView({ block: 'nearest' });
    return true;
  }

  function setPluginUIPanelLoaded(plugin, entry, html) {
    if (!app.el.pluginUIPanel || !app.el.pluginUIFrame) return false;
    app.state.plugins.activePluginId = plugin.id || '';
    app.el.pluginUIPanel.hidden = false;
    if (app.el.pluginUITitle) app.el.pluginUITitle.textContent = plugin.name || plugin.id || app.t('plugins.ui.emptyTitle');
    if (app.el.pluginUIMeta) {
      app.el.pluginUIMeta.textContent = app.t('plugins.ui.loadedMeta', {
        id: plugin.id || '',
        entry
      });
    }
    preparePluginFrame(app.el.pluginUIFrame, plugin, entry);
    app.el.pluginUIFrame.src = 'about:blank';
    app.el.pluginUIFrame.srcdoc = html;
    return true;
  }

  async function fetchDecoratedPluginHTML(plugin, entry) {
    const basePath = String(plugin && plugin.asset_base_path || '').trim();
    const entryPath = normalizePluginUIAssetPath(entry);
    const url = basePath + entryPath.encoded;
    const resp = await app.authFetch(url);
    if (!resp.ok) throw new Error(resp.statusText || String(resp.status));
    const raw = await resp.text();
    return decoratePluginHTML(raw, plugin);
  }

  function preparePluginFrame(iframe, plugin, entry) {
    if (!iframe) return;
    cancelPluginFrameConfirm(iframe);
    pluginFrameRPCStates.delete(iframe);
    const header = iframe.closest && iframe.closest('.plugin-page-tab-content');
    const actions = header && header.querySelector && header.querySelector('.plugin-header-actions');
    if (actions) actions.replaceChildren();
    updatePluginPageNotice(iframe, null);
    securePluginFrame(iframe);
    // The frame keeps the height of the page it had until the new one
    // measures: emptied, it would shorten the dashboard and pull its scroll
    // position up.
    if (iframe.dataset) {
      iframe.dataset.interacting = '';
      iframe.dataset.pluginFrame = '1';
      iframe.dataset.pluginId = plugin && plugin.id || '';
      iframe.dataset.pluginEntry = entry || '';
    }
    iframe.onload = function () {
      postPluginFrameLocale(iframe);
      postPluginFrameVisibility(iframe);
    };
  }

  function securePluginFrame(iframe) {
    if (!iframe || typeof iframe.setAttribute !== 'function') return;
    iframe.setAttribute('sandbox', pluginFrameSandbox);
    iframe.setAttribute('referrerpolicy', 'no-referrer');
    iframe.setAttribute('csp', pluginFrameCSP);
    iframe.setAttribute('allow', "camera 'none'; microphone 'none'; geolocation 'none'; payment 'none'; usb 'none'; serial 'none'; bluetooth 'none'; clipboard-read 'none'; clipboard-write 'none'");
  }

  // A frame grows with its page up to this height (a guard against pages that grow with
  // their frame); a longer page scrolls inside it. The frame helper knows it too.
  const PLUGIN_FRAME_MAX_HEIGHT = 20000;
  // A page loaded again into a frame that shows one: the frame keeps the old
  // height (and the dashboard where it was scrolled) until the new page is as
  // tall, or for PLUGIN_FRAME_HOLD_MS after it was loaded. A new page measures
  // before its data comes: shrunk to that, the frame would pull the dashboard
  // up to the top.
  const PLUGIN_FRAME_HOLD_MS = 2000;
  const pluginFrameHolds = new WeakMap();
  function holdPluginFrame(iframe) {
    const height = parseFloat(iframe.style.height) || 0;
    if (height > 0) pluginFrameHolds.set(iframe, { height, scrollY: window.scrollY || 0, report: 0 });
  }
  function releasePluginFrame(iframe) {
    const hold = pluginFrameHolds.get(iframe);
    if (!hold) return;
    pluginFrameHolds.delete(iframe);
    if (hold.report > 0) setPluginFrameHeight(iframe, hold.report);
  }
  function pluginFrameHeight(value) {
    return Math.min(Math.max(value + 2, 180), PLUGIN_FRAME_MAX_HEIGHT);
  }
  function setPluginFrameHeight(iframe, height) {
    const value = Math.ceil(Number(height) || 0);
    if (!iframe || value <= 0) return;
    // The first height report means the page has rendered; the host placeholder can step aside.
    if (iframe.dataset) iframe.dataset.ready = '1';
    const hold = pluginFrameHolds.get(iframe);
    if (hold) {
      if (pluginFrameHeight(value) < hold.height) {
        hold.report = value;
        return;
      }
      pluginFrameHolds.delete(iframe);
    }
    iframe.style.height = pluginFrameHeight(value) + 'px';
    if (hold && typeof window.scrollTo === 'function' && window.scrollY < hold.scrollY) window.scrollTo(window.scrollX, hold.scrollY);
  }

  // VeerPluginHost.scrollIntoView: scrolls the dashboard by the least amount that shows the
  // given part of a visible plugin page below the sticky top bar (its top when it does not fit).
  function revealPluginFrameArea(frame, data) {
    const top = Number(data.top), bottom = Number(data.bottom);
    if (!Number.isFinite(top) || !Number.isFinite(bottom) || bottom < top || !frame.getClientRects().length) return;
    const rect = frame.getBoundingClientRect();
    const bar = document.querySelector('.topbar');
    const barBottom = bar ? Math.max(0, bar.getBoundingClientRect().bottom) : 0;
    const viewTop = barBottom + 12, viewBottom = window.innerHeight - 12;
    const areaTop = rect.top + Math.max(0, top), areaBottom = rect.top + Math.min(bottom, rect.height);
    let delta = 0;
    if (data.block === 'start' || areaTop < viewTop || areaBottom - areaTop > viewBottom - viewTop) delta = areaTop - viewTop;
    else if (areaBottom > viewBottom) delta = areaBottom - viewBottom;
    if (Math.abs(delta) < 1) return;
    const reduce = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    window.scrollBy({ top: delta, behavior: reduce ? 'auto' : 'smooth' });
  }

  function findPluginFrameBySource(source) {
    if (!source || typeof document.querySelectorAll !== 'function') return null;
    const frames = Array.from(document.querySelectorAll('iframe[data-plugin-frame="1"]'));
    for (let i = 0; i < frames.length; i++) {
      try {
        if (frames[i].contentWindow === source) return frames[i];
      } catch (e) {
        // Cross-origin access can throw for plugin popups; ignore and keep scanning.
      }
    }
    return null;
  }

  // Neither in a panel tab that is not open nor behind the sign-in form.
  function pluginFrameDrawn(frame) {
    return typeof frame.getClientRects !== 'function' || frame.getClientRects().length > 0;
  }

  function pluginFrameCanPrompt(frame) {
    // An inline plugin panel may remain open inside an inactive ancestor tab.
    if (!frame || !pluginFrameDrawn(frame)) return false;
    if (frame === app.el.pluginUIFrame) {
      return !!(app.el.pluginUIPanel && !app.el.pluginUIPanel.hidden);
    }
    if (typeof frame.closest !== 'function') return false;
    const panel = frame.closest('.plugin-page-tab-content');
    return !!(panel && !panel.hidden && panel.classList && panel.classList.contains('active'));
  }

  function cancelPluginFrameConfirm(frame) {
    if (!frame || pluginUIConfirmFrame !== frame) return;
    if (typeof app.closeConfirmModal === 'function') app.closeConfirmModal(false);
  }

  function currentPluginLocale() {
    const locale = app.state && app.state.locale ? app.state.locale : 'zh-CN';
    return typeof app.normalizeLocale === 'function' ? app.normalizeLocale(locale) : (locale === 'en-US' ? 'en-US' : 'zh-CN');
  }

  function postPluginFrameLocale(iframe) {
    if (!iframe || !iframe.contentWindow || !iframe.dataset) return;
    const pluginId = iframe.dataset.pluginId || '';
    if (!pluginId) return;
    try {
      iframe.contentWindow.postMessage({
        type: 'veer-plugin-locale',
        pluginId,
        locale: currentPluginLocale(),
        readOnly: !!(app.state && app.state.readOnly),
        theme: pluginHostTheme()
      }, '*');
    } catch (e) {
      console.error('plugin locale message:', e);
    }
  }

  function postAllPluginFrameLocales() {
    if (typeof document.querySelectorAll !== 'function') return;
    Array.from(document.querySelectorAll('iframe[data-plugin-frame="1"]')).forEach(postPluginFrameLocale);
  }

  app.syncPluginTheme = postAllPluginFrameLocales;

  // Pages rest while nobody can see them and refresh when they are shown again.
  function postPluginFrameVisibility(iframe) {
    const pluginId = iframe && iframe.contentWindow && iframe.dataset && iframe.dataset.pluginId || '';
    if (pluginId) iframe.contentWindow.postMessage({ type: 'veer-plugin-visibility', pluginId, visible: pluginFrameDrawn(iframe) }, '*');
  }

  app.syncPluginVisibility = function syncPluginVisibility() {
    document.querySelectorAll('iframe[data-plugin-frame="1"]').forEach(postPluginFrameVisibility);
  };

  function postPluginRPCResult(source, pluginId, id, ok, result, error, errorPayload, status) {
    if (!source || !id) return;
    try {
      source.postMessage({
        type: 'veer-plugin-rpc-result',
        pluginId: pluginId || '',
        id,
        ok: !!ok,
        result: ok ? result : undefined,
        error: ok ? undefined : (error || 'plugin request failed'),
        error_payload: ok ? undefined : (errorPayload || null),
        status: ok ? undefined : (status || 0)
      }, '*');
    } catch (e) {
      console.error('plugin rpc response:', e);
    }
  }

  function pluginRPCString(value, label) {
    const text = String(value == null ? '' : value).trim();
    if (!text) throw new Error(label + ' is required');
    return text;
  }

  function pluginUTF8ByteLength(value) {
    value = String(value == null ? '' : value);
    let bytes = 0;
    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);
      if (code < 0x80) bytes += 1;
      else if (code < 0x800) bytes += 2;
      else if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length && value.charCodeAt(i + 1) >= 0xdc00 && value.charCodeAt(i + 1) <= 0xdfff) {
        bytes += 4;
        i++;
      } else bytes += 3;
    }
    return bytes;
  }

  function pluginRPCFailure(message, status, code) {
    const error = new Error(message);
    error.status = status || 0;
    error.payload = { error: message, code: code || 'plugin_ui_rpc_error' };
    return error;
  }

  function pluginUIConfirmText(value, label, maxLength, fallback, required) {
    if (value == null || value === '') {
      if (required && !fallback) {
        throw pluginRPCFailure(label + ' is required', 400, 'plugin_ui_confirm_invalid');
      }
      return fallback || '';
    }
    if (typeof value !== 'string') {
      throw pluginRPCFailure(label + ' must be a string', 400, 'plugin_ui_confirm_invalid');
    }
    const text = value.trim();
    if ((required && !text) || text.length > maxLength) {
      throw pluginRPCFailure(label + ' is invalid', 400, 'plugin_ui_confirm_invalid');
    }
    return text || fallback || '';
  }

  async function showPluginUIConfirm(pluginId, frame, payload) {
    if (!pluginFrameCanPrompt(frame)) {
      throw pluginRPCFailure('plugin UI confirmation requires a visible plugin page', 409, 'plugin_ui_confirm_hidden');
    }
    if (pluginUIConfirmFrame || (app.state && app.state.confirmResolver)) {
      throw pluginRPCFailure('another confirmation is already open', 409, 'plugin_ui_confirm_busy');
    }
    if (typeof app.confirmAction !== 'function') {
      throw pluginRPCFailure('plugin UI confirmation is unavailable', 503, 'plugin_ui_confirm_unavailable');
    }
    const plugin = pluginUIByID(pluginId);
    const fallbackTitle = String(plugin && (plugin.name || plugin.id) || pluginId || 'Plugin');
    const options = {
      title: pluginUIConfirmText(payload.title, 'confirmation title', 120, fallbackTitle, false),
      message: pluginUIConfirmText(payload.message, 'confirmation message', 1000, '', true),
      confirmText: pluginUIConfirmText(payload.confirmText, 'confirmation button', 64, app.t('common.confirm'), false),
      cancelText: pluginUIConfirmText(payload.cancelText, 'cancel button', 64, app.t('common.cancel'), false),
      danger: payload.danger === true
    };
    pluginUIConfirmFrame = frame;
    try {
      return !!(await app.confirmAction(options));
    } finally {
      if (pluginUIConfirmFrame === frame) pluginUIConfirmFrame = null;
    }
  }

  function pluginFrameRPCState(frame) {
    let state = pluginFrameRPCStates.get(frame);
    if (!state) {
      state = { inflight: 0, pendingBytes: 0, ids: new Set(), calls: [], reads: new Map(), workAt: Date.now() };
      pluginFrameRPCStates.set(frame, state);
    }
    return state;
  }

  function admitPluginFrameRPC(frame, data) {
    let encoded;
    try {
      encoded = JSON.stringify({ op: data.op, payload: data.payload || {} });
    } catch (error) {
      throw pluginRPCFailure('plugin UI request must be JSON serializable', 400, 'plugin_ui_rpc_invalid');
    }
    const bytes = pluginUTF8ByteLength(encoded);
    if (bytes > pluginUIRPCMaxPayloadBytes) {
      throw pluginRPCFailure('plugin UI request exceeds the payload limit', 413, 'plugin_ui_rpc_payload_limit');
    }
    const state = pluginFrameRPCState(frame);
    if (state.ids.has(data.id)) {
      throw pluginRPCFailure('duplicate plugin UI request id', 409, 'plugin_ui_rpc_duplicate');
    }
    const now = Date.now();
    state.calls = state.calls.filter((at) => now - at < pluginUIRPCRateWindowMs);
    if (state.calls.length >= pluginUIRPCRateLimit) {
      throw pluginRPCFailure('plugin UI request rate limit reached', 429, 'plugin_ui_rpc_rate_limit');
    }
    if (state.inflight >= pluginUIRPCMaxInflight || state.pendingBytes + bytes > pluginUIRPCMaxPendingBytes) {
      throw pluginRPCFailure('plugin UI request queue is full', 429, 'plugin_ui_rpc_queue_full');
    }
    state.calls.push(now);
    state.inflight++;
    state.pendingBytes += bytes;
    state.ids.add(data.id);
    let released = false;
    return function release() {
      if (released) return;
      released = true;
      state.inflight = Math.max(0, state.inflight - 1);
      state.pendingBytes = Math.max(0, state.pendingBytes - bytes);
      state.ids.delete(data.id);
    };
  }

  // Whether an RPC may change what is stored or running, as against reading it.
  function pluginRPCChanges(pluginId, data) {
    if (data.op !== 'action') return /^(data\.(create|update|delete)|files\.(put|delete))$/.test(data.op);
    const plugin = pluginUIByID(pluginId);
    const action = (Array.isArray(plugin && plugin.actions) ? plugin.actions : []).find((item) => item && item.id === (data.payload && data.payload.action));
    return !!action && action.runtime_update !== 'runtime_query';
  }

  // The page's word can only make a request a background one, never the other
  // way, and a change always counts as activity.
  function pluginRPCInBackground(state, data, changes) {
    return data.background === true && !changes &&
      Date.now() - Math.max(state.workAt, app.state.lastActivityAt) >= pluginUIActivityMs;
  }

  // A page fills its form from its own records. Until the first read of a
  // resource has an answer the form shows defaults, and saving those would
  // replace what is stored, so the panel refuses the write whatever the page
  // does. An answer of "no such record" counts as read.
  function pluginFrameReadResource(data) {
    if (data.op !== 'data.list' && data.op !== 'data.get') return '';
    return String(data.payload && data.payload.resource || '');
  }

  function pluginFrameReadAnswered(error) {
    const status = Number(error && error.status) || 0;
    return status >= 400 && status < 500 && ![401, 408, 425, 429].includes(status);
  }

  function notePluginFrameRead(frame, state, resource, result) {
    if (!resource || state.reads.get(resource) === 'loaded') return;
    state.reads.set(resource, result);
    // A reply to a page that was reloaded meanwhile says nothing about the new one.
    if (pluginFrameRPCStates.get(frame) === state) updatePluginPageNotice(frame, state);
  }

  function updatePluginPageNotice(frame, state) {
    const panel = frame && typeof frame.closest === 'function' ? frame.closest('.plugin-page-tab-content') : null;
    const notice = panel && typeof panel.querySelector === 'function' ? panel.querySelector('.plugin-page-notice') : null;
    if (notice) notice.hidden = !(state && Array.from(state.reads.values()).includes('failed'));
  }

  function requirePluginFrameReads(state, data, changes) {
    const payload = data.payload && typeof data.payload === 'object' ? data.payload : {};
    let reads = [];
    if (data.op === 'data.create' || data.op === 'data.update' || data.op === 'data.delete') {
      reads = [state.reads.get(String(payload.resource || ''))];
    } else if (data.op === 'action' && changes) {
      reads = Array.from(state.reads.values());
    }
    if (reads.includes('failed')) throw pluginRPCFailure(app.t('plugins.page.notLoaded'), 409, 'plugin_ui_not_loaded');
    if (reads.includes('pending')) throw pluginRPCFailure(app.t('plugins.page.stillLoading'), 409, 'plugin_ui_not_loaded');
  }

  function normalizePluginUIAssetPath(value) {
    const assetPath = pluginRPCString(value, 'asset path');
    if (assetPath.length > 1024 || assetPath.includes('\\') || assetPath.startsWith('/') || /[\u0000-\u001f\u007f]/.test(assetPath)) {
      throw pluginRPCFailure('asset path must be a bounded plugin-relative path', 400, 'plugin_ui_asset_path');
    }
    const segments = assetPath.split('/');
    if (segments.some((segment) => !segment || segment === '.' || segment === '..')) {
      throw pluginRPCFailure('asset path must not contain empty or traversal segments', 400, 'plugin_ui_asset_path');
    }
    return {
      value: assetPath,
      encoded: segments.map((segment) => encodeURIComponent(segment)).join('/'),
      extension: segments[segments.length - 1].toLowerCase().split('.').pop()
    };
  }

  function pluginUIAssetMIME(response) {
    return String(response.headers && response.headers.get ? response.headers.get('Content-Type') || '' : '')
      .split(';')[0].trim().toLowerCase();
  }

  function pluginUIAssetTypeAllowed(op, mime, extension) {
    if (op === 'asset.text') {
      return mime.startsWith('text/') || ['json', 'js', 'mjs', 'css', 'svg', 'xml'].includes(extension) ||
        ['application/json', 'application/javascript', 'application/xml', 'image/svg+xml'].includes(mime);
    }
    if (op === 'asset.json') return extension === 'json' && (!mime || mime === 'application/json' || mime === 'text/json' || mime === 'text/plain');
    if (op === 'asset.style') return extension === 'css' && (!mime || mime === 'text/css' || mime === 'text/plain');
    if (op === 'asset.script') {
      return ['js', 'mjs'].includes(extension) && (!mime || ['text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript', 'text/plain'].includes(mime));
    }
    if (op === 'asset.data_url') return mime.startsWith('image/');
    return false;
  }

  function pluginUIAssetContentLength(response) {
    const raw = String(response.headers && response.headers.get ? response.headers.get('Content-Length') || '' : '').trim();
    if (!/^\d+$/.test(raw)) return 0;
    return Number(raw);
  }

  function pluginArrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += 32768) {
      const chunk = bytes.subarray(offset, Math.min(offset + 32768, bytes.length));
      for (let i = 0; i < chunk.length; i++) binary += String.fromCharCode(chunk[i]);
    }
    return btoa(binary);
  }

  async function fetchPluginUIAsset(pluginId, op, rawPath) {
    const plugin = (app.state.plugins.data || []).find((item) => item && item.id === pluginId);
    const expectedBase = '/api/plugins/' + encodeURIComponent(pluginId) + '/assets/';
    const basePath = String(plugin && plugin.asset_base_path || '').trim();
    if (!plugin || basePath !== expectedBase) {
      throw pluginRPCFailure('plugin UI assets are unavailable', 404, 'plugin_ui_asset_unavailable');
    }
    const assetPath = normalizePluginUIAssetPath(rawPath);
    let response;
    try {
      response = await app.authFetch(basePath + assetPath.encoded);
    } catch (err) {
      if (err && err.message === 'unauthorized') throw pluginRPCFailure('unauthorized', 401, 'unauthorized');
      throw err;
    }
    if (!response.ok) {
      throw pluginRPCFailure(response.statusText || 'plugin UI asset request failed', response.status || 500, 'plugin_ui_asset_fetch');
    }
    const mime = pluginUIAssetMIME(response);
    if (!pluginUIAssetTypeAllowed(op, mime, assetPath.extension)) {
      throw pluginRPCFailure('plugin UI asset type is not allowed for ' + op, 415, 'plugin_ui_asset_type');
    }
    const maxBytes = op === 'asset.data_url' ? pluginUIAssetDataMaxBytes : pluginUIAssetTextMaxBytes;
    const contentLength = pluginUIAssetContentLength(response);
    if (contentLength > maxBytes) {
      throw pluginRPCFailure('plugin UI asset exceeds the size limit', 413, 'plugin_ui_asset_size');
    }
    if (op === 'asset.data_url') {
      if (typeof response.arrayBuffer !== 'function') {
        throw pluginRPCFailure('plugin UI asset response is not readable', 500, 'plugin_ui_asset_response');
      }
      const buffer = await response.arrayBuffer();
      if (buffer.byteLength > maxBytes) {
        throw pluginRPCFailure('plugin UI asset exceeds the size limit', 413, 'plugin_ui_asset_size');
      }
      return 'data:' + mime + ';base64,' + pluginArrayBufferToBase64(buffer);
    }
    const source = await response.text();
    if (pluginUTF8ByteLength(source) > maxBytes) {
      throw pluginRPCFailure('plugin UI asset exceeds the size limit', 413, 'plugin_ui_asset_size');
    }
    if (op === 'asset.json') {
      try {
        return JSON.parse(source);
      } catch (error) {
        throw pluginRPCFailure('plugin UI JSON asset is invalid', 422, 'plugin_ui_asset_json');
      }
    }
    return source;
  }

  function pluginUIByID(pluginID) {
    return (app.state.plugins.data || []).find((plugin) => plugin && plugin.id === pluginID) || null;
  }

  function pluginUIOwnResourceMethods(plugin, resourceID) {
    const ui = plugin && plugin.ui && typeof plugin.ui === 'object' ? plugin.ui : null;
    const grants = ui && Array.isArray(ui.resources) ? ui.resources : [];
    const grant = grants.find((item) => item && item.resource === resourceID);
    const resources = Array.isArray(plugin && plugin.resources) ? plugin.resources : [];
    const resource = resources.find((item) => item && item.id === resourceID);
    const exposed = resource && Array.isArray(resource.methods) ? resource.methods : [];
    return grant && Array.isArray(grant.methods) ? grant.methods.filter((method) => exposed.includes(method)) : [];
  }

  function pluginUIOwnResourceAccessAllowed(pluginID, resourceID, method) {
    return pluginUIOwnResourceMethods(pluginUIByID(pluginID), resourceID).includes(method);
  }

  // File areas (control.files.v1) the plugin declares, with the methods
  // its own page may use (`ui`).
  function pluginUIFileAreas(plugin) {
    const control = plugin && plugin.control && typeof plugin.control === 'object' ? plugin.control : null;
    return control && Array.isArray(control.files) ? control.files.filter((area) => area && typeof area === 'object') : [];
  }

  function pluginUIFileArea(pluginID, areaID, method) {
    const area = pluginUIFileAreas(pluginUIByID(pluginID)).find((item) => item.area === areaID);
    if (!area || !Array.isArray(area.ui) || !area.ui.includes(method)) {
      throw pluginRPCFailure('plugin UI file capability denied', 403, 'plugin_ui_capability_denied');
    }
    return area;
  }

  const pluginFileNamePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
  // The most a page opens as text (an editor holds it in memory).
  const pluginFileTextMaxBytes = 8 * 1024 * 1024;

  function pluginFilePath(pluginID, payload, method) {
    const areaID = pluginRPCString(payload.area, 'file area');
    const area = pluginUIFileArea(pluginID, areaID, method);
    const name = pluginRPCString(payload.name, 'file name');
    if (!pluginFileNamePattern.test(name)) throw pluginRPCFailure('file name must be 1-128 of A-Z a-z 0-9 . _ - and start with a letter or digit', 400, 'plugin_ui_invalid');
    return { area, name, path: '/api/plugins/' + encodeURIComponent(pluginID) + '/files/' + encodeURIComponent(area.area) + '/' + encodeURIComponent(name) };
  }

  async function pluginFileResponseError(resp) {
    const payload = await resp.json().catch(() => null);
    const error = new Error(payload && payload.error || resp.statusText || 'request failed');
    error.payload = payload;
    error.status = resp.status;
    return error;
  }

  // A raw PUT through XHR, for upload progress (fetch has none), with the
  // panel's credentials and its handling of sign-out and read-only mode.
  function uploadPluginFile(path, body, sha256, onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('PUT', path);
      xhr.withCredentials = true;
      const headers = app.authHeaders('PUT', { 'Content-Type': 'application/octet-stream' });
      if (sha256) headers['X-Veer-File-Sha256'] = sha256;
      Object.keys(headers).forEach((key) => xhr.setRequestHeader(key, headers[key]));
      if (xhr.upload && onProgress) {
        xhr.upload.onprogress = (event) => onProgress(event.loaded || 0, event.lengthComputable ? event.total : 0);
      }
      xhr.onerror = () => reject(pluginRPCFailure('upload failed: the connection to the router was lost', 0, 'plugin_file_network'));
      xhr.onabort = () => reject(pluginRPCFailure('upload was cancelled', 0, 'plugin_file_aborted'));
      xhr.onload = () => {
        const readOnly = xhr.getResponseHeader('X-Veer-Read-Only');
        if (readOnly === '1' || readOnly === '0') app.setReadOnly(readOnly === '1');
        let payload = null;
        try {
          payload = JSON.parse(xhr.responseText || 'null');
        } catch (e) {
          payload = null;
        }
        const response = { status: xhr.status, headers: { get: (key) => xhr.getResponseHeader(key) } };
        if (xhr.status === 401 || (xhr.status === 403 && payload && (payload.code === 'csrf' || payload.code === 'cross_origin'))) {
          app.handleUnauthorized(response);
          reject(new Error('unauthorized'));
          return;
        }
        if (xhr.status < 200 || xhr.status >= 300) {
          const error = new Error(payload && payload.error || xhr.statusText || 'upload failed');
          error.payload = payload;
          error.status = xhr.status;
          reject(error);
          return;
        }
        resolve(payload);
      };
      xhr.send(body);
    });
  }

  async function callPluginFileRPC(pluginId, op, payload, progress, options) {
    const id = encodeURIComponent(pluginId);
    if (op === 'files.list') {
      if (payload.area != null && payload.area !== '') {
        const area = pluginUIFileArea(pluginId, pluginRPCString(payload.area, 'file area'), 'list');
        return app.apiCall('GET', '/api/plugins/' + id + '/files/' + encodeURIComponent(area.area), undefined, options);
      }
      const listed = await app.apiCall('GET', '/api/plugins/' + id + '/files', undefined, options);
      const allowed = new Set(pluginUIFileAreas(pluginUIByID(pluginId)).filter((area) => Array.isArray(area.ui) && area.ui.includes('list')).map((area) => area.area));
      if (listed && Array.isArray(listed.areas)) listed.areas = listed.areas.filter((area) => area && allowed.has(area.area));
      return listed;
    }
    if (op === 'files.text' || op === 'files.blob' || op === 'files.download') {
      const target = pluginFilePath(pluginId, payload, 'get');
      const resp = await app.authFetch(target.path, { method: 'GET' }, options);
      if (!resp.ok) throw await pluginFileResponseError(resp);
      const sha256 = resp.headers.get('X-Veer-File-Sha256') || '';
      const bytes = Number(resp.headers.get('Content-Length')) || 0;
      if (op === 'files.text') {
        if (bytes > pluginFileTextMaxBytes) throw pluginRPCFailure('the file is too large to open as text', 413, 'plugin_file_too_large');
        return { name: target.name, text: await resp.text(), sha256, bytes };
      }
      const blob = await resp.blob();
      if (op === 'files.blob') return { name: target.name, blob, sha256, bytes: blob.size };
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = target.name;
      link.rel = 'noopener';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      return true;
    }
    if (op === 'files.put') {
      const target = pluginFilePath(pluginId, payload, 'put');
      const body = payload.data;
      if (typeof Blob === 'undefined' || !(body instanceof Blob)) throw pluginRPCFailure('file data must be a Blob', 400, 'plugin_ui_invalid');
      if (target.area.max_bytes > 0 && body.size > target.area.max_bytes) throw pluginRPCFailure('the file is larger than the area allows', 413, 'plugin_file_too_large');
      const sha256 = typeof payload.sha256 === 'string' && /^[0-9a-f]{64}$/.test(payload.sha256) ? payload.sha256 : '';
      return uploadPluginFile(target.path, body, sha256, progress);
    }
    if (op === 'files.delete') {
      const target = pluginFilePath(pluginId, payload, 'delete');
      return app.apiCall('DELETE', target.path);
    }
    throw new Error('unsupported plugin operation');
  }

  function pluginUIActionAccessAllowed(pluginID, actionID) {
    const plugin = pluginUIByID(pluginID);
    const ui = plugin && plugin.ui && typeof plugin.ui === 'object' ? plugin.ui : null;
    const registered = Array.isArray(plugin && plugin.actions) ? plugin.actions : [];
    return !!(ui && Array.isArray(ui.actions) && ui.actions.includes(actionID) &&
      registered.some((action) => action && action.id === actionID));
  }

  function pluginUICrossResourceAccessAllowed(sourcePluginID, targetPluginID, resourceID, method) {
    const source = pluginUIByID(sourcePluginID);
    const ui = source && source.ui && typeof source.ui === 'object' ? source.ui : null;
    const uiGrants = ui && Array.isArray(ui.resource_access) ? ui.resource_access : [];
    const uiAllowed = uiGrants.some((grant) => {
      if (!grant || grant.plugin !== targetPluginID || grant.resource !== resourceID) return false;
      return Array.isArray(grant.methods) && grant.methods.includes(method);
    });
    if (!uiAllowed) return false;
    const target = pluginUIByID(targetPluginID);
    const targetResources = Array.isArray(target && target.resources) ? target.resources : [];
    const targetResource = targetResources.find((resource) => resource && resource.id === resourceID);
    if (!targetResource || !Array.isArray(targetResource.methods) || !targetResource.methods.includes(method)) return false;
    const control = source && source.control && typeof source.control === 'object' ? source.control : null;
    const grants = control && Array.isArray(control.resource_access) ? control.resource_access : [];
    return grants.some((grant) => {
      if (!grant || grant.plugin !== targetPluginID || grant.resource !== resourceID) return false;
      return Array.isArray(grant.methods) && grant.methods.includes(method);
    });
  }

  // ui.navigate.v1: deep links to core pages and plugin pages the source
  // page lists in ui.navigate; parameters reach the target page only.
  const pluginNavigateCorePages = new Set(['rules', 'sites', 'ranges', 'managed-networks', 'egress-nats', 'ipv6-assignments', 'plugins', 'diagnostics']);
  const pluginNavigateTargetPattern = /^(core|plugin):([a-z0-9][a-z0-9_-]{0,63})$/;
  const pluginNavigateParamKeyPattern = /^[A-Za-z0-9_-]{1,64}$/;
  const pluginNavigateIntervalMS = 1000;
  const pluginFrameNavigateTimes = new WeakMap();
  const pendingPluginNavigationParams = new Map();

  function takePendingPluginNavigationParams(pluginID) {
    const params = pendingPluginNavigationParams.get(pluginID) || {};
    pendingPluginNavigationParams.delete(pluginID);
    return params;
  }

  function pluginNavigateParams(params) {
    if (params == null) return {};
    if (typeof params !== 'object' || Array.isArray(params)) throw pluginRPCFailure('navigation params must be an object', 400, 'plugin_ui_invalid');
    const keys = Object.keys(params);
    if (keys.length > 16) throw pluginRPCFailure('navigation params have more than 16 keys', 400, 'plugin_ui_invalid');
    const out = {};
    keys.forEach((key) => {
      const value = params[key];
      if (!pluginNavigateParamKeyPattern.test(key) || typeof value !== 'string' || value.length > 256) {
        throw pluginRPCFailure('invalid navigation param ' + key.slice(0, 64), 400, 'plugin_ui_invalid');
      }
      out[key] = value;
    });
    return out;
  }

  function navigatePluginUI(pluginId, frame, payload) {
    if (!pluginFrameCanPrompt(frame)) throw pluginRPCFailure('plugin UI requires a visible page', 409, 'plugin_ui_hidden');
    const target = typeof payload.target === 'string' ? payload.target.trim() : '';
    const match = pluginNavigateTargetPattern.exec(target);
    if (!match) throw pluginRPCFailure('invalid navigation target', 400, 'plugin_ui_invalid');
    const params = pluginNavigateParams(payload.params);
    const source = pluginUIByID(pluginId);
    const allowed = target === 'plugin:' + pluginId || !!(source && source.ui && Array.isArray(source.ui.navigate) && source.ui.navigate.includes(target));
    if (!allowed) throw pluginRPCFailure('plugin UI navigation target is not allowed', 403, 'plugin_ui_capability_denied');
    const now = Date.now();
    const last = pluginFrameNavigateTimes.get(frame) || 0;
    if (last && now - last < pluginNavigateIntervalMS) throw pluginRPCFailure('plugin UI navigation is rate limited', 429, 'plugin_ui_busy');
    if (match[1] === 'core') {
      if (!pluginNavigateCorePages.has(match[2])) throw pluginRPCFailure('navigation target is unavailable', 404, 'plugin_ui_navigate_unavailable');
      pluginFrameNavigateTimes.set(frame, now);
      app.activateTab(match[2]);
      return true;
    }
    const page = pluginPages().find((item) => item.pluginID === match[2] && String(item.plugin && item.plugin.status || '').toLowerCase() === 'active');
    if (!page) throw pluginRPCFailure('navigation target is unavailable', 404, 'plugin_ui_navigate_unavailable');
    pluginFrameNavigateTimes.set(frame, now);
    pendingPluginNavigationParams.set(page.pluginID, params);
    if (app.state.activeTab !== page.tabID) app.activateTab(page.tabID);
    const panel = typeof document.getElementById === 'function' ? document.getElementById('tab-' + page.tabID) : null;
    const targetFrame = panel && typeof panel.querySelector === 'function' ? panel.querySelector('.plugin-page-frame') : null;
    // A loaded page gets the parameters now; one still to load reads them
    // from VeerPluginHost.navigation.
    if (panel && panel.dataset && panel.dataset.loaded === '1' && targetFrame && targetFrame.contentWindow) {
      pendingPluginNavigationParams.delete(page.pluginID);
      targetFrame.contentWindow.postMessage({ type: 'veer-plugin-navigate', pluginId: page.pluginID, params }, '*');
    }
    return true;
  }

  async function callPluginRPCAPI(pluginId, op, payload, frame, progress, options) {
    payload = payload && typeof payload === 'object' ? payload : {};
    const id = encodeURIComponent(pluginRPCString(pluginId, 'plugin id'));
    if (op.startsWith('files.')) return callPluginFileRPC(pluginId, op, payload, progress, options);
    if (op === 'ui.confirm') return showPluginUIConfirm(pluginId, frame, payload);
    if (op === 'ui.navigate') return navigatePluginUI(pluginId, frame, payload);
    if (op === 'ui.toast' || op === 'ui.header') {
      if (!pluginFrameCanPrompt(frame)) throw pluginRPCFailure('plugin UI requires a visible page', 409, 'plugin_ui_hidden');
      if (op === 'ui.toast') {
        if (typeof payload.message !== 'string' || !payload.message.trim() || payload.message.length > 2000 || !['info', 'success', 'error', 'warning'].includes(payload.tone) || !Number.isFinite(payload.timeout) || payload.timeout < 1000 || payload.timeout > 10000) throw pluginRPCFailure('invalid notification', 400, 'plugin_ui_invalid');
        if (app.el.toastStack && app.el.toastStack.childNodes.length >= 5) throw pluginRPCFailure('notification queue is full', 429, 'plugin_ui_busy');
        const plugin = pluginUIByID(pluginId);
        app.notify(payload.tone, (plugin && plugin.name || pluginId) + ': ' + payload.message, payload.timeout);
        return true;
      }
      const actions = payload.actions;
      if (!Array.isArray(actions) || actions.length > 2 || typeof payload.epoch !== 'string' || payload.epoch.length > 160 || actions.some((action, index) => !action || action.id !== String(index) || typeof action.label !== 'string' || !action.label.trim() || action.label.length > 80 || typeof action.primary !== 'boolean' || (action.danger != null && typeof action.danger !== 'boolean') || typeof action.disabled !== 'boolean' || typeof action.hidden !== 'boolean' || (action.title != null && (typeof action.title !== 'string' || action.title.length > 300))) || actions.filter((action) => action.primary).length > 1) throw pluginRPCFailure('invalid header actions', 400, 'plugin_ui_invalid');
      const panel = frame.closest && frame.closest('.plugin-page-tab-content');
      const container = panel && panel.querySelector('.plugin-header-actions');
      if (!container) throw pluginRPCFailure('plugin header is unavailable', 409, 'plugin_ui_unavailable');
      app.patchChildren(container, actions.map((action) => {
        const button = app.createNode('button', {
          className: action.danger ? 'mini-btn mini-btn-danger' : action.primary ? 'primary-button' : 'mini-btn',
          text: action.label,
          attrs: { type: 'button' },
          on: {
            click: () => {
              if (pluginFrameCanPrompt(frame)) frame.contentWindow.postMessage({ type: 'veer-plugin-header-action', pluginId, epoch: payload.epoch, id: action.id }, '*');
            }
          }
        });
        button.disabled = action.disabled;
        button.hidden = action.hidden;
        if (action.title) button.title = action.title;
        return button;
      }));
      return true;
    }
    if (op === 'asset.text' || op === 'asset.json' || op === 'asset.style' || op === 'asset.script' || op === 'asset.data_url') {
      return fetchPluginUIAsset(pluginId, op, payload.path);
    }
    const resourceText = payload.resource != null ? pluginRPCString(payload.resource, 'resource') : '';
    const resource = resourceText ? encodeURIComponent(resourceText) : '';
    const key = payload.key != null && payload.key !== '' ? encodeURIComponent(pluginRPCString(payload.key, 'key')) : '';
    if (op === 'data.list') {
      if (!pluginUIOwnResourceAccessAllowed(pluginId, resourceText, 'list')) {
        throw pluginRPCFailure('plugin UI resource capability denied', 403, 'plugin_ui_capability_denied');
      }
      const query = [];
      if (payload.limit != null && payload.limit !== '') query.push('limit=' + encodeURIComponent(String(payload.limit)));
      if (payload.offset != null && payload.offset !== '') query.push('offset=' + encodeURIComponent(String(payload.offset)));
      return app.apiCall('GET', '/api/plugins/' + id + '/resources/' + resource + (query.length ? '?' + query.join('&') : ''), undefined, options);
    }
    if (op === 'data.get') {
      if (!pluginUIOwnResourceAccessAllowed(pluginId, resourceText, 'get')) {
        throw pluginRPCFailure('plugin UI resource capability denied', 403, 'plugin_ui_capability_denied');
      }
      if (!key) throw new Error('key is required');
      return app.apiCall('GET', '/api/plugins/' + id + '/resources/' + resource + '/' + key, undefined, options);
    }
    if (op === 'data.create') {
      if (!pluginUIOwnResourceAccessAllowed(pluginId, resourceText, 'create')) {
        throw pluginRPCFailure('plugin UI resource capability denied', 403, 'plugin_ui_capability_denied');
      }
      const body = { data: payload.data };
      if (payload.key != null && payload.key !== '') body.key = payload.key;
      if (payload.enabled != null) body.enabled = !!payload.enabled;
      return app.apiCall('POST', '/api/plugins/' + id + '/resources/' + resource, body);
    }
    if (op === 'data.update') {
      if (!pluginUIOwnResourceAccessAllowed(pluginId, resourceText, 'update')) {
        throw pluginRPCFailure('plugin UI resource capability denied', 403, 'plugin_ui_capability_denied');
      }
      if (!key) throw new Error('key is required');
      const body = { data: payload.data };
      if (payload.enabled != null) body.enabled = !!payload.enabled;
      return app.apiCall('PUT', '/api/plugins/' + id + '/resources/' + resource + '/' + key, body);
    }
    if (op === 'data.delete') {
      if (!pluginUIOwnResourceAccessAllowed(pluginId, resourceText, 'delete')) {
        throw pluginRPCFailure('plugin UI resource capability denied', 403, 'plugin_ui_capability_denied');
      }
      if (!key) throw new Error('key is required');
      return app.apiCall('DELETE', '/api/plugins/' + id + '/resources/' + resource + '/' + key);
    }
    if (op === 'plugins.resources.list' || op === 'plugins.resources.get') {
      const targetPluginText = pluginRPCString(payload.plugin, 'target plugin id');
      const targetResourceText = pluginRPCString(payload.resource, 'target resource id');
      const method = op === 'plugins.resources.list' ? 'list' : 'get';
      if (!pluginUICrossResourceAccessAllowed(pluginId, targetPluginText, targetResourceText, method)) {
        throw pluginRPCFailure('plugin UI cross-plugin resource capability denied', 403, 'plugin_ui_capability_denied');
      }
      const targetPlugin = encodeURIComponent(targetPluginText);
      const targetResource = encodeURIComponent(targetResourceText);
      if (method === 'list') {
        const query = [];
        if (payload.limit != null && payload.limit !== '') query.push('limit=' + encodeURIComponent(String(payload.limit)));
        if (payload.offset != null && payload.offset !== '') query.push('offset=' + encodeURIComponent(String(payload.offset)));
        return app.apiCall('GET', '/api/plugins/' + targetPlugin + '/resources/' + targetResource + (query.length ? '?' + query.join('&') : ''), undefined, options);
      }
      const targetKey = encodeURIComponent(pluginRPCString(payload.key, 'target resource key'));
      return app.apiCall('GET', '/api/plugins/' + targetPlugin + '/resources/' + targetResource + '/' + targetKey, undefined, options);
    }
    if (op === 'action') {
      const actionText = pluginRPCString(payload.action, 'action');
      if (!pluginUIActionAccessAllowed(pluginId, actionText)) {
        throw pluginRPCFailure('plugin UI action capability denied', 403, 'plugin_ui_capability_denied');
      }
      const action = encodeURIComponent(actionText);
      return app.apiCall('POST', '/api/plugins/' + id + '/actions/' + action, { payload: payload.payload || {} }, options);
    }
    throw new Error('unsupported plugin operation');
  }

  async function handlePluginFrameRPC(event, frame, data) {
    const pluginId = frame && frame.dataset ? frame.dataset.pluginId : '';
    if (!pluginId || data.pluginId !== pluginId) return;
    if (typeof data.id !== 'string' || data.id.length < 1 || data.id.length > 128) return;
    if (typeof data.op !== 'string' || data.op.length < 1 || data.op.length > 64) return;
    let release;
    const state = pluginFrameRPCState(frame);
    const read = pluginFrameReadResource(data);
    const changes = pluginRPCChanges(pluginId, data);
    try {
      release = admitPluginFrameRPC(frame, data);
      requirePluginFrameReads(state, data, changes);
      if (read && !state.reads.has(read)) state.reads.set(read, 'pending');
      let lastProgress = 0;
      const progress = (loaded, total) => {
        const now = Date.now();
        if (now - lastProgress < 200 && loaded < total) return;
        lastProgress = now;
        try {
          event.source.postMessage({ type: 'veer-plugin-rpc-progress', pluginId, id: data.id, loaded, total }, '*');
        } catch (e) {
          // The page went away; the upload finishes or fails on its own.
        }
      };
      const result = await callPluginRPCAPI(pluginId, data.op, data.payload, frame, progress, { background: pluginRPCInBackground(state, data, changes) });
      notePluginFrameRead(frame, state, read, 'loaded');
      postPluginRPCResult(event.source, pluginId, data.id, true, result, '');
    } catch (e) {
      notePluginFrameRead(frame, state, read, pluginFrameReadAnswered(e) ? 'loaded' : 'failed');
      postPluginRPCResult(event.source, pluginId, data.id, false, null, e.message || String(e), e.payload || null, e.status || 0);
    } finally {
      if (release) release();
      if (changes) state.workAt = Date.now();
    }
  }

  function handlePluginFrameMessage(event) {
    const data = event && event.data && typeof event.data === 'object' ? event.data : null;
    if (!data) return;
    const frame = findPluginFrameBySource(event.source);
    if (!frame) return;
    if (frame.dataset && data.pluginId && frame.dataset.pluginId && data.pluginId !== frame.dataset.pluginId) return;
    if (data.type === 'veer-plugin-ui-height') {
      setPluginFrameHeight(frame, data.height);
      return;
    }
    if (data.type === 'veer-plugin-ui-reveal') {
      revealPluginFrameArea(frame, data);
      return;
    }
    if (data.type === 'veer-plugin-ui-interaction') {
      if (frame.dataset) frame.dataset.interacting = data.active === true ? '1' : '';
      return;
    }
    if (data.type === 'veer-plugin-rpc') {
      handlePluginFrameRPC(event, frame, data);
    }
  }

  function pluginPageByTabID(tabID) {
    return pluginPages().find((page) => page.tabID === tabID) || null;
  }

  function createPluginTabPanel(page) {
    const panel = document.createElement('div');
    panel.id = 'tab-' + page.tabID;
    panel.className = 'tab-content plugin-page-tab-content';
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', 'tab-' + page.tabID + '-button');
    panel.hidden = true;

    const children = [
      app.createNode('div', {
        className: 'plugin-page-toolbar',
        children: [
          app.createNode('div', {
            className: 'plugin-page-title-block',
            children: [
              app.createNode('h1', { text: page.title }),
              app.createNode('p', {
                className: 'section-desc',
                text: page.plugin && page.plugin.description || page.pluginID
              }),
              app.createNode('div', { className: 'plugin-header-meta' })
            ]
          }),
          app.createNode('div', { className: 'plugin-header-actions' }),
          app.createNode('button', {
            className: 'mini-btn btn-reload-plugin-page',
            text: app.t('plugins.refresh'),
            dataset: { pluginTab: page.tabID, i18n: 'plugins.refresh' }
          })
        ]
      }),
      app.createNode('div', {
        className: 'plugin-page-notice',
        attrs: { role: 'alert', hidden: '' },
        children: [
          app.createNode('span', { text: app.t('plugins.page.notLoaded'), dataset: { i18n: 'plugins.page.notLoaded' } }),
          app.createNode('button', {
            className: 'mini-btn btn-reload-plugin-page',
            text: app.t('plugins.page.reload'),
            dataset: { pluginTab: page.tabID, i18n: 'plugins.page.reload' }
          })
        ]
      })
    ];
    children.push(app.createNode('iframe', {
      className: 'plugin-page-frame',
      title: page.title,
      dataset: {
        pluginFrame: '1',
        pluginId: page.pluginID,
        pluginEntry: page.entry
      },
      attrs: { sandbox: pluginFrameSandbox, referrerpolicy: 'no-referrer', csp: pluginFrameCSP }
    }));

    const section = app.createNode('section', {
      className: 'plugin-page-section',
      children
    });
    panel.appendChild(section);
    updatePluginHeaderMeta(panel, page);
    const linkCard = pluginHasVirtualLinkCard(page.plugin) ? createPluginVirtualLinkCard(page) : null;
    if (linkCard) panel.appendChild(linkCard);
    return panel;
  }

  function updatePluginHeaderMeta(panel, page) {
    const meta = panel.querySelector && panel.querySelector('.plugin-header-meta');
    if (!meta) return;
    const status = pluginStatusInfo(page.plugin);
    app.patchChildren(meta, [app.createNode('span', { className: 'badge badge-' + status.badge, text: status.text }), app.createNode('span', { text: page.plugin.version || '—' }), app.createNode('span', { text: page.pluginID })]);
  }

  function setPluginPageLoadingState(tabID, loading) {
    const selector = '.btn-reload-plugin-page[data-plugin-tab="' + String(tabID || '').replace(/"/g, '\\"') + '"]';
    if (typeof document.querySelectorAll !== 'function') return;
    Array.from(document.querySelectorAll(selector)).forEach((button) => {
      button.disabled = !!loading;
      if (button.classList && typeof button.classList.toggle === 'function') button.classList.toggle('is-busy', !!loading);
      button.setAttribute('aria-busy', loading ? 'true' : 'false');
    });
  }

  function pluginTabShown(tabID) {
    const panel = document.getElementById('tab-' + tabID);
    const button = document.querySelector('.tab[data-tab="' + tabID + '"]');
    return !!(panel && !panel.hidden && panel.classList && panel.classList.contains('active') &&
      button && button.classList && button.classList.contains('active'));
  }

  function renderPluginPageTabs() {
    if (typeof document.querySelector !== 'function') return;
    const tabs = document.querySelector('.tabs');
    const pluginsPanel = document.getElementById('tab-plugins');
    const main = pluginsPanel && pluginsPanel.parentNode ? pluginsPanel.parentNode : (document.querySelector('.app-shell') || document.querySelector('main') || document.body);
    if (!tabs || !main) return;
    const pages = pluginPages();
    const pageIDs = new Set(pages.map((page) => page.tabID));

    Array.from(document.querySelectorAll('.plugin-page-tab')).forEach((tab) => {
      if (!pageIDs.has(tab.dataset.tab)) tab.remove();
    });
    Array.from(document.querySelectorAll('.plugin-page-tab-content')).forEach((panel) => {
      const tabID = String(panel.id || '').replace(/^tab-/, '');
      if (!pageIDs.has(tabID)) {
        const frame = typeof panel.querySelector === 'function' ? panel.querySelector('iframe[data-plugin-frame="1"]') : null;
        cancelPluginFrameConfirm(frame);
        panel.remove();
      }
    });

    const tabAnchor = document.querySelector('.tab[data-tab="diagnostics"]');
    const diagnosticsPanel = document.getElementById('tab-diagnostics');
    const tabButton = (page) => document.querySelector('.tab[data-tab="' + page.tabID + '"]');
    pages.forEach((page, index) => {
      let button = tabButton(page);
      if (!button) {
        button = document.createElement('button');
        button.id = 'tab-' + page.tabID + '-button';
        button.className = 'tab plugin-page-tab';
        button.type = 'button';
        button.dataset.tab = page.tabID;
        button.setAttribute('role', 'tab');
        button.setAttribute('aria-selected', 'false');
        button.setAttribute('aria-controls', 'tab-' + page.tabID);
        button.setAttribute('tabindex', '-1');
        button.textContent = page.title;
        // Before the next page that is there: a tab that is there never moves.
        const next = pages.slice(index + 1).map(tabButton).find(Boolean) || tabAnchor;
        if (next && next.parentNode === tabs) tabs.insertBefore(button, next);
        else tabs.appendChild(button);
      }
      // The sidebar draws the label from this (patchbay.js, renderNav). Writing
      // the button's text here would drop a click whose press came before it.
      button.dataset.pageTitle = page.title;
      button.title = page.pluginID;
      bindPluginTabButton(button);

      if (!document.getElementById('tab-' + page.tabID)) {
        const panel = createPluginTabPanel(page);
        if (diagnosticsPanel && diagnosticsPanel.parentNode === main) main.insertBefore(panel, diagnosticsPanel);
        else if (pluginsPanel && pluginsPanel.parentNode === main && pluginsPanel.nextSibling) main.insertBefore(panel, pluginsPanel.nextSibling);
        else main.appendChild(panel);
      } else {
        updatePluginHeaderMeta(document.getElementById('tab-' + page.tabID), page);
        updatePluginPageLinkCard(document.getElementById('tab-' + page.tabID), page);
      }
    });

    if (pageIDs.has(app.state.activeTab)) {
      // A reload can restore a plugin tab before its panel exists: show it
      // once the panel is there. A poll that finds it shown leaves the tab,
      // its open menus and the sidebar alone.
      if (!pluginTabShown(app.state.activeTab)) app.activateTab(app.state.activeTab, { persist: false, skipLoad: true });
      app.loadPluginPageForTab(app.state.activeTab);
    }
    renderPluginDashboardWidgets();
  }

  // ui.dashboard_widgets.v1: summaries of active plugin pages on the
  // overview. The host reads them (a record or a runtime query action),
  // renders text only and refreshes while the page is visible.
  const pluginWidgetTones = new Set(['ok', 'warn', 'error', 'off']);
  const pluginWidgetTickMS = 5000;
  const pluginWidgetMaxTotal = 16;
  const pluginWidgetStates = new Map();
  let pluginWidgetTimer = 0;

  function pluginDashboardWidgetItems() {
    const out = [];
    pluginPages().forEach((page) => {
      const plugin = page.plugin || {};
      if (String(plugin.status || '').toLowerCase() !== 'active') return;
      const widgets = Array.isArray(plugin.ui && plugin.ui.dashboard_widgets) ? plugin.ui.dashboard_widgets.slice(0, 4) : [];
      widgets.forEach((widget) => {
        if (!widget || typeof widget.id !== 'string' || !widget.id || !widget.source || typeof widget.source !== 'object') return;
        out.push({ key: page.pluginID + ':' + widget.id, page, widget });
      });
    });
    return out.slice(0, pluginWidgetMaxTotal);
  }

  function pluginWidgetText(value, maxLength) {
    if (value == null) return '';
    const text = typeof value === 'string' ? value : (typeof value === 'number' || typeof value === 'boolean' ? String(value) : '');
    return text.length > maxLength ? text.slice(0, maxLength - 1) + '…' : text;
  }

  function normalizePluginWidgetData(data) {
    const source = data && typeof data === 'object' && !Array.isArray(data) ? data : {};
    const items = Array.isArray(source.items) ? source.items.slice(0, 6).map((item) => {
      const value = item && typeof item === 'object' ? item : {};
      return {
        label: pluginWidgetText(value.label, 48),
        value: pluginWidgetText(value.value, 48),
        tone: pluginWidgetTones.has(value.tone) ? value.tone : ''
      };
    }).filter((item) => item.label || item.value) : [];
    return { items, note: pluginWidgetText(source.note, 200) };
  }

  function pluginWidgetRefreshMS(widget) {
    const seconds = Number(widget && widget.refresh_seconds) || 30;
    return Math.min(300, Math.max(10, seconds)) * 1000;
  }

  async function refreshPluginWidget(item) {
    const state = pluginWidgetStates.get(item.key) || {};
    state.inflight = true;
    pluginWidgetStates.set(item.key, state);
    const source = item.widget.source;
    const id = encodeURIComponent(item.page.pluginID);
    const options = { background: true };
    try {
      let data;
      if (source.action) {
        const actions = Array.isArray(item.page.plugin && item.page.plugin.actions) ? item.page.plugin.actions : [];
        const action = actions.find((entry) => entry && entry.id === source.action);
        if (!action || action.runtime_update !== 'runtime_query') throw new Error('action ' + source.action + ' is not a runtime query');
        const resp = await app.apiCall('POST', '/api/plugins/' + id + '/actions/' + encodeURIComponent(source.action), { payload: {} }, options);
        data = resp && resp.result;
      } else {
        const resp = await app.apiCall('GET', '/api/plugins/' + id + '/resources/' + encodeURIComponent(String(source.resource || '')) + '/' + encodeURIComponent(String(source.key || '')), undefined, options);
        data = resp && resp.data;
      }
      state.data = normalizePluginWidgetData(data);
      state.error = '';
    } catch (e) {
      state.error = e && e.message ? e.message : String(e);
    } finally {
      state.inflight = false;
      state.nextAt = Date.now() + pluginWidgetRefreshMS(item.widget);
    }
  }

  function createPluginWidgetCard(item) {
    const state = pluginWidgetStates.get(item.key) || {};
    const title = pluginWidgetText(item.widget.title || item.widget.id, 64);
    const children = [app.createNode('p', { className: 'overview-label', text: item.page.title + ' · ' + title })];
    if (state.data && state.data.items.length) {
      children.push(app.createNode('ul', {
        className: 'overview-plugin-widget-items',
        children: state.data.items.map((entry) => app.createNode('li', {
          className: 'overview-plugin-widget-item' + (entry.tone ? ' tone-' + entry.tone : ''),
          children: [app.createNode('span', { text: entry.label }), app.createNode('span', { text: entry.value })]
        }))
      }));
    }
    if (state.data && state.data.note) children.push(app.createNode('p', { className: 'overview-plugin-widget-note', text: state.data.note }));
    if (state.error) {
      children.push(app.createNode('p', { className: 'overview-plugin-widget-status is-error', text: app.t('overview.pluginWidgetFailed', { message: pluginWidgetText(state.error, 160) }) }));
    } else if (!state.data) {
      children.push(app.createNode('p', { className: 'overview-plugin-widget-status', text: app.t('overview.pluginWidgetLoading') }));
    } else if (!state.data.items.length && !state.data.note) {
      children.push(app.createNode('p', { className: 'overview-plugin-widget-status', text: app.t('overview.pluginWidgetEmpty') }));
    }
    const card = app.createNode('button', {
      className: 'overview-card overview-plugin-widget',
      attrs: { type: 'button', 'data-plugin-widget': item.key, title: app.t('overview.pluginWidgetOpen', { name: item.page.title }) },
      children,
      on: { click: () => app.activateTab(item.page.tabID) }
    });
    card.patchKey = item.key;
    return card;
  }

  function paintPluginDashboardWidgets(items) {
    const container = typeof document.getElementById === 'function' ? document.getElementById('overviewPluginWidgets') : null;
    if (!container) return;
    container.hidden = items.length === 0;
    app.patchChildren(container, items.map(createPluginWidgetCard));
  }

  function pluginWidgetsVisible() {
    if (typeof document !== 'undefined' && document && document.hidden) return false;
    if (app.state.pageVisible === false) return false;
    return typeof app.isAuthenticated !== 'function' || app.isAuthenticated();
  }

  async function runPluginWidgetRefresh() {
    pluginWidgetTimer = 0;
    const items = pluginDashboardWidgetItems();
    if (!items.length) return;
    const paused = typeof app.shouldPauseAutoRefresh === 'function' && app.shouldPauseAutoRefresh();
    if (pluginWidgetsVisible() && !paused) {
      const now = Date.now();
      const due = items.filter((item) => {
        const state = pluginWidgetStates.get(item.key);
        return !state || (!state.inflight && (state.nextAt || 0) <= now);
      });
      if (due.length) {
        await Promise.all(due.map(refreshPluginWidget));
        paintPluginDashboardWidgets(pluginDashboardWidgetItems());
      }
    }
    if (!pluginWidgetTimer && typeof setTimeout === 'function') pluginWidgetTimer = setTimeout(runPluginWidgetRefresh, pluginWidgetTickMS);
  }

  function renderPluginDashboardWidgets() {
    const items = pluginDashboardWidgetItems();
    const keys = new Set(items.map((item) => item.key));
    Array.from(pluginWidgetStates.keys()).forEach((key) => { if (!keys.has(key)) pluginWidgetStates.delete(key); });
    paintPluginDashboardWidgets(items);
    if (!items.length) {
      if (pluginWidgetTimer && typeof clearTimeout === 'function') clearTimeout(pluginWidgetTimer);
      pluginWidgetTimer = 0;
      return;
    }
    if (!pluginWidgetTimer && typeof setTimeout === 'function') pluginWidgetTimer = setTimeout(runPluginWidgetRefresh, 0);
  }

  function renderPluginCatalogMeta() {
    const el = app.el.pluginsCatalogMeta;
    const catalog = app.state.plugins.catalog || {};
    const runtime = catalog.runtime || {};
    const hotReload = catalog.hot_reload || null;
    if (!el) return;
    const hotReloadInfo = pluginHotReloadInfo(hotReload);
    const enabled = catalog.external_plugins_enabled !== false;
    const attach = !!runtime.external_dataplane_attach;
    const attachEngines = pluginRuntimeEngineList(runtime.external_dataplane_engines);
    const registrationOnlyEngines = pluginRuntimeEngineList(runtime.registration_only_engines);
    const titleParts = [app.t('plugins.catalog.meta', {
      dir: catalog.directory || '',
      enabled: enabled ? app.t('common.yes') : app.t('common.no'),
      attach: attach ? app.t('common.yes') : app.t('common.no')
    })];
    if (hotReload) titleParts.push(app.t('plugins.catalog.hotReloadDetail', { status: hotReloadInfo.detail }));
    el.title = titleParts.join('; ');
    const heading = app.createNode('div', {
      className: 'plugin-meta-heading',
      children: [
        app.createNode('span', { className: 'plugin-meta-title', text: app.t('plugins.catalog.title') }),
        app.createNode('span', {
          className: 'plugin-meta-badge ' + (enabled ? 'is-ok' : 'is-muted'),
          text: enabled ? app.t('plugins.catalog.scanOn') : app.t('plugins.catalog.scanOff')
        })
      ]
    });
    const items = [
      pluginMetaItem(app.t('plugins.catalog.dir'), catalog.directory || app.t('common.dash'), 'mono'),
      pluginMetaItem(app.t('plugins.catalog.scan'), enabled ? app.t('common.yes') : app.t('common.no'), enabled ? 'ok' : 'muted'),
      pluginMetaItem(app.t('plugins.catalog.dataplane'), attach ? (attachEngines || app.t('common.yes')) : app.t('common.no'), attach ? 'ok' : 'muted')
    ];
    if (registrationOnlyEngines) {
      items.push(pluginMetaItem(app.t('plugins.catalog.registrationOnly'), registrationOnlyEngines, 'muted', app.t('plugins.catalog.registrationOnlyDetail', { engines: registrationOnlyEngines })));
    }
    if (hotReload) {
      items.push(pluginMetaItem(app.t('plugins.catalog.hotReload'), hotReloadInfo.text, hotReloadInfo.tone, hotReloadInfo.detail));
      items.push(pluginMetaItem(app.t('plugins.catalog.lastCheck'), formatPluginHotReloadTimestamp(hotReload.last_check_at), hotReload.last_check_error ? 'warning' : 'muted'));
      if (hotReload.last_reload_at) {
        items.push(pluginMetaItem(app.t('plugins.catalog.lastReload'), formatPluginHotReloadTimestamp(hotReload.last_reload_at), hotReload.last_reload_error ? 'warning' : 'muted'));
      }
      const appliedHash = hotReload.applied_fingerprint_short_hash || hotReload.fingerprint_short_hash || '';
      if (appliedHash) {
        items.push(pluginMetaItem(app.t('plugins.catalog.appliedFingerprint'), appliedHash, 'mono', hotReload.applied_fingerprint || hotReload.catalog_fingerprint || appliedHash));
      }
      if (hotReload.update_available && hotReload.detected_fingerprint_short_hash) {
        items.push(pluginMetaItem(app.t('plugins.catalog.detectedFingerprint'), hotReload.detected_fingerprint_short_hash, 'warning', hotReload.detected_fingerprint || hotReload.detected_fingerprint_short_hash));
      }
    }
    app.patchChildren(el, [heading, app.createNode('div', { className: 'plugin-meta-items', children: items })]);
  }

  function pluginMetaItem(label, value, tone, title) {
    return app.createNode('span', {
      className: 'plugin-meta-item' + (tone ? ' is-' + tone : ''),
      title: title || '',
      children: [
        app.createNode('span', { className: 'plugin-meta-item-label', text: label }),
        app.createNode('span', { className: 'plugin-meta-item-value', text: value })
      ]
    });
  }

  function pluginHotReloadInfo(status) {
    const item = status && typeof status === 'object' ? status : null;
    if (!item || item.enabled === false) {
      return {
        text: app.t('plugins.catalog.hotReloadOff'),
        tone: 'muted',
        detail: app.t('plugins.catalog.hotReloadOff')
      };
    }
    const checkError = String(item.last_check_error || '').trim();
    const reloadError = String(item.last_reload_error || '').trim();
    const reloadResult = String(item.last_reload_result || '').trim().toLowerCase();
    const checkResult = String(item.last_check_result || '').trim().toLowerCase();
    if (checkError || reloadError || checkResult === 'error') {
      const detail = reloadError || checkError || app.t('plugins.catalog.hotReloadError');
      return {
        text: app.t('plugins.catalog.hotReloadError'),
        tone: 'warning',
        detail
      };
    }
    if (reloadResult === 'partial') {
      return {
        text: app.t('plugins.catalog.hotReloadPartial'),
        tone: 'warning',
        detail: app.t('plugins.catalog.hotReloadPartial')
      };
    }
    if (item.update_available === true || checkResult === 'update_available') {
      return {
        text: app.t('plugins.catalog.updateAvailable'),
        tone: 'warning',
        detail: app.t('plugins.catalog.updateAvailable')
      };
    }
    if (reloadResult === 'success') {
      return {
        text: app.t('plugins.catalog.hotReloadReloaded'),
        tone: 'ok',
        detail: app.t('plugins.catalog.hotReloadReloaded')
      };
    }
    if (checkResult === 'unchanged' || checkResult === 'success') {
      return {
        text: app.t('plugins.catalog.hotReloadWatching'),
        tone: 'ok',
        detail: app.t('plugins.catalog.hotReloadWatching')
      };
    }
    return {
      text: app.t('plugins.catalog.hotReloadIdle'),
      tone: 'muted',
      detail: app.t('plugins.catalog.hotReloadIdle')
    };
  }

  function formatPluginHotReloadTimestamp(value) {
    const text = String(value || '').trim();
    if (!text) return app.t('common.dash');
    const date = new Date(text);
    if (Number.isNaN(date.getTime())) return text;
    try {
      return new Intl.DateTimeFormat(app.state.locale || undefined, {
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

  function pluginRuntimeEngineList(value) {
    if (!Array.isArray(value)) return '';
    return value
      .map((item) => String(item || '').trim().toUpperCase())
      .filter(Boolean)
      .join('/');
  }

  function pluginPipelineChip(text, tone, title) {
    return app.createNode('span', {
      className: 'plugin-pipeline-chip' + (tone ? ' is-' + tone : ''),
      text,
      title: title || text
    });
  }

  function pluginPipelineArrow() {
    return app.createNode('span', {
      className: 'plugin-pipeline-arrow',
      text: '>'
    });
  }

  function appendPipelineNode(nodes, node) {
    if (nodes.length) nodes.push(pluginPipelineArrow());
    nodes.push(node);
  }

  function pluginChainItemText(item) {
    const name = [item.pluginID, item.hookID].filter(Boolean).join('.');
    const slot = item.slot > 0 ? 's' + item.slot : '';
    return [slot, name, 'p' + item.priority].filter(Boolean).join(' ');
  }

  function renderPluginChainMeta() {
    const el = app.el.pluginsChainMeta;
    if (!el) return;
    const data = Array.isArray(app.state.plugins.data) ? app.state.plugins.data : [];
    const corePriority = pluginPipelineCorePriority();
    const chain = [];
    data.forEach((plugin) => {
      const attachments = plugin && plugin.runtime && Array.isArray(plugin.runtime.attachments) ? plugin.runtime.attachments : [];
      attachments.forEach((attachment) => {
        const slot = attachmentChainSlot(attachment);
        const status = String(attachment.status || '').toLowerCase();
        if (slot <= 0 && status !== 'chained') return;
        chain.push({
          slot,
          priority: typeof attachment.priority === 'number' ? attachment.priority : 0,
          pluginID: plugin.id || '',
          hookID: attachment.hook_id || '',
          program: attachment.program || '',
          stage: attachment.stage || ''
        });
      });
    });
    chain.sort((a, b) => {
      if (a.slot !== b.slot) {
        if (a.slot === 0) return 1;
        if (b.slot === 0) return -1;
        return a.slot - b.slot;
      }
      if (a.priority !== b.priority) return a.priority - b.priority;
      if (a.pluginID !== b.pluginID) return a.pluginID < b.pluginID ? -1 : 1;
      return a.hookID < b.hookID ? -1 : a.hookID > b.hookID ? 1 : 0;
    });
    const formatItems = (items) => items.map((item) => {
      const name = [item.pluginID, item.hookID].filter(Boolean).join('.');
      const slot = item.slot > 0 ? app.t('plugins.chain.slot', { slot: item.slot }) + ' ' : '';
      const priority = 'priority=' + item.priority;
      return slot + name + ' (' + priority + ')';
    });
    const isReplyStage = (item) => item.stage === 'pre_reply' || item.stage === 'post_reply' || item.stage === 'reply' || item.slot >= 29;
    const isForwardPostCore = (item) => item.stage === 'post_lookup' || item.stage === 'next_forward' || (item.stage === 'forward' && item.priority > corePriority) || (item.slot >= 18 && item.slot < 26);
    const isReplyPostCore = (item) => item.stage === 'post_reply' || (item.stage === 'reply' && item.priority > corePriority) || item.slot >= 37;
    const forwardChain = chain.filter((item) => !isReplyStage(item));
    const replyChain = chain.filter((item) => isReplyStage(item));
    const preForward = forwardChain.filter((item) => !isForwardPostCore(item));
    const postLookup = forwardChain.filter((item) => isForwardPostCore(item));
    const preReply = replyChain.filter((item) => !isReplyPostCore(item));
    const postReply = replyChain.filter((item) => isReplyPostCore(item));
    const parts = [];
    const forwardParts = [];
    if (preForward.length) forwardParts.push(app.t('plugins.chain.preForward', { chain: formatItems(preForward).join(' -> ') }));
    forwardParts.push(app.t('plugins.chain.core', { priority: corePriority }));
    if (postLookup.length) forwardParts.push(app.t('plugins.chain.postLookup', { chain: formatItems(postLookup).join(' -> ') }));
    forwardParts.push(app.t('plugins.chain.apply'));
    parts.push(app.t('plugins.chain.forwardPath', { chain: forwardParts.join(' -> ') }));
    if (replyChain.length) {
      const replyParts = [];
      if (preReply.length) replyParts.push(app.t('plugins.chain.preReply', { chain: formatItems(preReply).join(' -> ') }));
      replyParts.push(app.t('plugins.chain.replyCore', { priority: corePriority }));
      if (postReply.length) replyParts.push(app.t('plugins.chain.postReply', { chain: formatItems(postReply).join(' -> ') }));
      replyParts.push(app.t('plugins.chain.replyApply'));
      parts.push(app.t('plugins.chain.replyPath', { chain: replyParts.join(' -> ') }));
    }
    const detail = chain.length ? app.t('plugins.chain.meta', { chain: parts.join(' | ') }) : app.t('plugins.chain.empty');
    const nodes = [];
    if (!chain.length) appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.legacy'), 'muted', detail));
    if (preForward.length) {
      appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.preCompact', { count: preForward.length }), 'pre', preForward.map(pluginChainItemText).join('\n')));
    }
    appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.coreCompact', { priority: corePriority }), 'core', app.t('plugins.chain.core', { priority: corePriority })));
    if (postLookup.length) {
      appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.postCompact', { count: postLookup.length }), 'post', postLookup.map(pluginChainItemText).join('\n')));
    }
    appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.applyCompact'), 'apply', app.t('plugins.chain.apply')));
    if (preReply.length) {
      appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.preReplyCompact', { count: preReply.length }), 'pre', preReply.map(pluginChainItemText).join('\n')));
    }
    if (replyChain.length) {
      appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.replyCoreCompact', { priority: corePriority }), 'core', app.t('plugins.chain.replyCore', { priority: corePriority })));
    }
    if (postReply.length) {
      appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.postReplyCompact', { count: postReply.length }), 'post', postReply.map(pluginChainItemText).join('\n')));
    }
    if (replyChain.length) {
      appendPipelineNode(nodes, pluginPipelineChip(app.t('plugins.chain.replyApplyCompact'), 'apply', app.t('plugins.chain.replyApply')));
    }

    el.title = detail;
    app.patchChildren(el, [
      app.createNode('div', {
        className: 'plugin-meta-heading',
        children: [
          app.createNode('span', { className: 'plugin-meta-title', text: app.t('plugins.chain.title') }),
          app.createNode('span', {
            className: 'plugin-meta-badge ' + (chain.length ? 'is-ok' : 'is-muted'),
            text: chain.length ? app.t('plugins.chain.chained', { count: chain.length }) : app.t('plugins.chain.none')
          })
        ]
      }),
      app.createNode('div', { className: 'plugin-pipeline', children: nodes })
    ]);
  }

  app.renderPluginsTable = function renderPluginsTable() {
    const el = app.el;
    const st = app.state.plugins;
    const appliedData = Array.isArray(st.data) ? st.data : [];
    const hotReload = st.catalog && st.catalog.hot_reload;
    const data = pluginRowsWithPendingUpdates(appliedData, hotReload);
    let filteredList = data.slice();
    if (st.searchQuery) {
      filteredList = filteredList.filter((plugin) => app.matchesSearch(st.searchQuery, pluginSearchValues(plugin)));
    }
    filteredList = app.sortByState(filteredList, st, pluginSortValue);
    const list = app.paginateList(st, filteredList).items;

    app.updateSortIndicators('pluginsTable', st);
    app.renderFilterMeta('plugins', filteredList.length, data.length);
    app.renderPagination('plugins', filteredList.length);
    renderPluginCatalogMeta();
    renderPluginChainMeta();

    if (!filteredList.length) {
      app.updateEmptyState(el.noPlugins, {
        message: data.length > 0 && app.hasActiveFilters(st) ? app.t('common.noMatches') : app.t('plugins.empty'),
        filtered: app.hasActiveFilters(st)
      });
      app.renderRows('plugins', el.pluginsBody, []);
      app.toggleTableVisibility('pluginsTable', false);
      return;
    }

    app.hideEmptyState(el.noPlugins);
    app.toggleTableVisibility('pluginsTable', true);

    const rows = list.map((plugin) => {
      const tr = document.createElement('tr');
      tr.patchKey = String(plugin && plugin.id || '');
      const pluginID = String(plugin && plugin.id || '').trim();
      const pending = pluginID && app.isRowPending && app.isRowPending('plugin', pluginID);
      const info = pluginStatusInfo(plugin);
      const detailText = pluginDetailsPlainText(plugin);
      const nameTitle = [
        plugin.source ? app.t('plugins.source') + ': ' + plugin.source : '',
        plugin.description || ''
      ].filter(Boolean).join('\n');
      if (pending) {
        tr.className = 'row-pending';
        tr.setAttribute('aria-busy', 'true');
      }

      tr.appendChild(app.createCell(app.createNode('div', {
        className: 'plugin-identity',
        title: nameTitle,
        children: [
          app.createNode('span', {
            className: 'plugin-identity-name plugin-text-truncate',
            text: plugin.name || plugin.id || app.t('common.dash')
          }),
          plugin.name && plugin.id ? app.createNode('span', {
            className: 'plugin-identity-id stat-mono plugin-text-truncate',
            text: plugin.id
          }) : null
        ].filter(Boolean)
      }), 'plugin-cell-name'));
      tr.appendChild(app.createCell(app.createNode('div', {
        className: 'plugin-status-compact',
        children: [
          app.createStatusBadgeNode(info, ''),
          pluginStabilityBadgeNode(plugin),
          plugin._pendingOnly ? null : app.createNode('button', {
            className: 'kernel-runtime-detail-trigger plugin-detail-trigger',
            text: app.t('plugins.details'),
            attrs: {
              type: 'button',
              'aria-haspopup': 'dialog',
              'aria-expanded': 'false',
              'aria-controls': 'pluginRuntimeTooltip',
              'aria-label': detailText || (app.t('plugins.details') + ': ' + textOrDash(plugin.name || plugin.id))
            },
            dataset: { pluginId: plugin.id || '' }
          })
        ].filter(Boolean)
      }), 'plugin-cell-status'));
      const update = plugin._pendingUpdate;
      const appliedVersion = update && update.applied_version || plugin.version || '';
      const detectedVersion = update && update.detected_version || '';
      const knownVersion = appliedVersion && detectedVersion && appliedVersion !== detectedVersion
        ? appliedVersion + ' -> ' + detectedVersion
        : (detectedVersion || appliedVersion);
      const versionText = knownVersion === 'builtin' ? app.t('plugins.status.builtin') : knownVersion;
      tr.appendChild(app.createCell(versionText ? app.createNode('span', {
        className: 'plugin-text-truncate',
        text: versionText,
        title: update ? pluginUpdateChoiceTitle(update) : versionText
      }) : app.emptyCellNode('stat-muted'), 'plugin-cell-tight'));
      tr.appendChild(app.createCell(pluginControlsNode(plugin), 'plugin-cell-tight'));
      return tr;
    });

    app.renderRows('plugins', el.pluginsBody, rows);
  };

  app.loadPlugins = async function loadPlugins() {
    app.state.plugins.readAt = Date.now();
    try {
      const resp = await app.apiCall('GET', '/api/plugins');
      app.state.plugins.catalog = resp || {};
      app.state.plugins.data = Array.isArray(resp && resp.plugins) ? resp.plugins : [];
      app.noteListLoad(app.el.noPlugins);
      renderPluginPageTabs();
      app.renderPluginsTable();
      return true;
    } catch (e) {
      if (e.message !== 'unauthorized') {
        console.error('load plugins:', e);
        if (app.noteListLoad(app.el.noPlugins, e)) app.renderPluginsTable();
      }
      return false;
    }
  };

  // The running plugins that cannot work without this one, directly or
  // through another: the host stops them together with it.
  function pluginsThatNeed(id) {
    const running = (app.state.plugins.data || []).filter((plugin) => plugin && plugin.enabled !== false &&
      !/^(disabled|error)$/i.test(String(plugin.status || '')));
    const stopped = new Set([id]);
    const found = [];
    for (let before = -1; before !== found.length;) {
      before = found.length;
      running.forEach((plugin) => {
        if (stopped.has(plugin.id)) return;
        if (!(plugin.dependencies || []).some((dependency) => dependency && !dependency.optional && stopped.has(dependency.id))) return;
        stopped.add(plugin.id);
        found.push(plugin);
      });
    }
    return found;
  }

  function confirmDisablePlugin(id) {
    const name = (plugin) => plugin && plugin.name || plugin && plugin.id || id;
    const parts = [app.t('plugins.disable.message')];
    const others = pluginsThatNeed(id);
    if (others.length) parts.push(app.t('plugins.disable.others', { names: others.map(name).join(app.t('settings.listSeparator')) }));
    return app.confirmAction({
      title: app.t('plugins.disable.title', { name: name((app.state.plugins.data || []).find((plugin) => plugin && plugin.id === id)) }),
      message: parts.join('\n\n'),
      confirmText: app.t('common.disable'),
      danger: true
    });
  }

  app.togglePluginEnabled = async function togglePluginEnabled(pluginId, enabled) {
    const id = String(pluginId || '').trim();
    if (!id || id === 'veer_core') return;
    if (app.isRowPending && app.isRowPending('plugin', id)) return;
    const willEnable = !!enabled;
    if (!willEnable && !await confirmDisablePlugin(id)) return;
    if (app.setRowPending) app.setRowPending('plugin', id, true);
    app.renderPluginsTable();
    try {
      await app.apiCall('PUT', '/api/plugins/' + encodeURIComponent(id) + '/state', { enabled: willEnable });
      await app.loadPlugins();
      app.notify('success', app.t(willEnable ? 'toast.enabled' : 'toast.disabled', { item: app.t('noun.plugin') }));
    } catch (e) {
      const message = e && e.message ? e.message : String(e);
      if (message !== 'unauthorized') app.notify('error', app.t('errors.operationFailed', { message: message }));
    } finally {
      if (app.setRowPending) app.setRowPending('plugin', id, false);
      app.renderPluginsTable();
    }
  };

  app.openPluginUI = async function openPluginUI(pluginId) {
    const plugin = (app.state.plugins.data || []).find((item) => item && item.id === pluginId);
    const entry = String(plugin && plugin.ui && plugin.ui.entry || '').trim();
    const basePath = String(plugin && plugin.asset_base_path || '').trim();
    if (!plugin || !entry || !basePath) return;
    const page = pluginPageInfo(plugin);
    if (page && typeof document.getElementById === 'function' && document.getElementById('tab-' + page.tabID)) {
      app.activateTab(page.tabID);
      return;
    }
    setPluginUIPanelLoading(plugin, entry);

    try {
      const html = await fetchDecoratedPluginHTML(plugin, entry);
      if (!setPluginUIPanelLoaded(plugin, entry, html)) {
        const blobURL = URL.createObjectURL(new Blob([html], { type: 'text/html; charset=utf-8' }));
        const fallback = window.open(blobURL, '_blank', 'noopener');
        if (!fallback) throw new Error('popup blocked');
        window.setTimeout(() => URL.revokeObjectURL(blobURL), 5 * 60 * 1000);
      }
    } catch (e) {
      if (e.message === 'unauthorized') app.closePluginUI();
      if (e.message !== 'unauthorized') {
        const message = e.message === 'popup blocked'
          ? app.t('plugins.popupBlocked')
          : app.t('plugins.openFailed', { message: e.message || String(e) });
        app.notify('error', message);
      }
    }
  };

  // The plugin page in focus reports a field, list or popup in use
  // (veer-plugin-ui-interaction): the background refresh waits for it like
  // for the panel's own controls (init.js shouldPauseAutoRefresh).
  app.pluginFrameInteracting = function pluginFrameInteracting() {
    const active = document.activeElement;
    return !!(active && String(active.tagName || '').toUpperCase() === 'IFRAME' && active.dataset && active.dataset.interacting === '1');
  };

  app.loadPluginPageForTab = async function loadPluginPageForTab(tabID, options) {
    const page = pluginPageByTabID(tabID);
    if (!page) return;
    const panel = typeof document.getElementById === 'function' ? document.getElementById('tab-' + page.tabID) : null;
    if (!panel) return;
    const iframe = panel.querySelector ? panel.querySelector('.plugin-page-frame') : null;
    if (!iframe) return;
    const opts = options || {};
    if (!opts.force && (panel.dataset.loaded === '1' || panel.dataset.loaded === 'loading')) {
      if (panel.dataset.loaded === '1') postPluginFrameLocale(iframe);
      return;
    }
    panel.dataset.loaded = 'loading';
    // A page shown already is replaced in place: no placeholder, the frame
    // keeps its height and the dashboard its scroll position.
    const again = !!(iframe.dataset && iframe.dataset.ready === '1' && iframe.style.height);
    if (again) holdPluginFrame(iframe);
    else if (iframe.dataset) iframe.dataset.ready = '';
    setPluginPageLoadingState(page.tabID, true);
    try {
      const html = await fetchDecoratedPluginHTML(page.plugin, page.entry);
      panel.dataset.loaded = '1';
      preparePluginFrame(iframe, page.plugin, page.entry);
      iframe.src = 'about:blank';
      iframe.srcdoc = html;
      if (again && typeof setTimeout === 'function') setTimeout(() => releasePluginFrame(iframe), PLUGIN_FRAME_HOLD_MS);
      // A page that never reports its height still appears.
      if (typeof setTimeout === 'function') setTimeout(() => { if (iframe.dataset && iframe.dataset.ready === '') iframe.dataset.ready = '1'; }, 4000);
    } catch (e) {
      pluginFrameHolds.delete(iframe);
      // The page shown before is still there and in use: only a page that never
      // came is asked for again by the next refresh.
      panel.dataset.loaded = again ? '1' : '';
      if (iframe.dataset) iframe.dataset.ready = '1';
      if (e.message !== 'unauthorized') {
        app.notify('error', app.t('plugins.openFailed', { message: e.message || String(e) }));
      }
    } finally {
      setPluginPageLoadingState(page.tabID, false);
    }
  };

  app.reloadPluginPageForTab = function reloadPluginPageForTab(tabID) {
    const panel = typeof document.getElementById === 'function' ? document.getElementById('tab-' + tabID) : null;
    if (panel) panel.dataset.loaded = '';
    return app.loadPluginPageForTab(tabID, { force: true });
  };

  app.closePluginUI = function closePluginUI() {
    if (app.el.pluginUIFrame) {
      cancelPluginFrameConfirm(app.el.pluginUIFrame);
      pluginFrameRPCStates.delete(app.el.pluginUIFrame);
      app.el.pluginUIFrame.srcdoc = '';
      app.el.pluginUIFrame.src = 'about:blank';
      app.el.pluginUIFrame.style.height = '';
      if (app.el.pluginUIFrame.dataset) {
        delete app.el.pluginUIFrame.dataset.pluginFrame;
        delete app.el.pluginUIFrame.dataset.pluginId;
        delete app.el.pluginUIFrame.dataset.pluginEntry;
      }
    }
    if (app.el.pluginUIPanel) app.el.pluginUIPanel.hidden = true;
    if (app.el.pluginUIMeta) app.el.pluginUIMeta.textContent = '';
    if (app.el.pluginUITitle) app.el.pluginUITitle.textContent = app.t('plugins.ui.emptyTitle');
    if (app.state.plugins) app.state.plugins.activePluginId = '';
  };

  if (app.__enablePluginTests) {
    app.__pluginLinkRowsForTest = pluginVirtualLinkItems;
    app.__pluginPagesForTest = pluginPages;
    app.__pluginHostThemeForTest = pluginHostTheme;
    app.__createPluginLinkCardForTest = createPluginVirtualLinkCard;
    app.__createPluginTabPanelForTest = createPluginTabPanel;
    app.__decoratePluginHTMLForTest = decoratePluginHTML;
    app.__pluginDetailsPlainTextForTest = pluginDetailsPlainText;
    app.__runPluginWidgetRefreshForTest = runPluginWidgetRefresh;
    app.__renderPluginDashboardWidgetsForTest = renderPluginDashboardWidgets;
    app.__normalizePluginWidgetDataForTest = normalizePluginWidgetData;
  }

  app.refreshLocalizedUI = (function wrapPluginLocalizedUI(original) {
    return function refreshLocalizedUIWithPlugins() {
      if (typeof original === 'function') original();
      if (typeof app.renderPluginsTable === 'function') app.renderPluginsTable();
      renderPluginPageTabs();
      postAllPluginFrameLocales();
    };
  })(app.refreshLocalizedUI);

  app.handleTabLoad = (function wrapPluginPageTabLoad(original) {
    return function handleTabLoadWithPluginPages(target) {
      if (String(target || '').indexOf('plugin-') === 0) {
        const refresh = typeof original === 'function' ? original(target) : Promise.resolve();
        return Promise.resolve(refresh).then(() => app.loadPluginPageForTab(target));
      }
      if (typeof original === 'function') return original(target);
      return Promise.resolve();
    };
  })(app.handleTabLoad);

  if (document && typeof document.addEventListener === 'function') {
    document.addEventListener('click', (e) => {
      const togglePlugin = e.target.closest && e.target.closest('.btn-toggle-plugin[data-plugin-id]');
      if (togglePlugin) {
        e.preventDefault();
        e.stopPropagation();
        app.togglePluginEnabled(togglePlugin.dataset.pluginId, togglePlugin.dataset.enabled === '1');
        return;
      }
      const trigger = e.target.closest && e.target.closest('.plugin-detail-trigger[data-plugin-id]');
      if (trigger) {
        e.preventDefault();
        e.stopPropagation();
        togglePluginPopover(trigger);
      }
    });
  }
  if (window && typeof window.addEventListener === 'function') {
    window.addEventListener('message', handlePluginFrameMessage);
  }
})();
