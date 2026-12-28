# Writing a Veer plugin: guide for AI coding models

Read this page once, from top to bottom, before you write code. It is enough for a control plugin with a page, and for a simple eBPF hook. It exists because [PLUGIN.md](PLUGIN.md) is the reference (more than 250 KB): do not read that one through, look things up in it ([Where to look](#where-to-look)). This page is English only.

`$SDK` is the unpacked `veer-plugin-sdk/`, or the root of the Veer repository.

1. [Choose the mechanism](#1-choose-the-mechanism). Most plugins need no eBPF.
2. Generate the plugin and replace the example in it. **Run `init` in `$SDK`**: it finds the Rust crate and the C header there; elsewhere it needs `--sdk-crate` and `--sdk-include`.

   ```sh
   cd "$SDK" && veer plugin init --id demo --name "Demo" --kind ui --directory /path/to/demo
   ```

   `ui` is a control plugin with a page (the skeleton in section 2), `control` the same without the page, `pipeline` a plugin with an eBPF hook. Both a hook and a page: generate `pipeline`, take `ui/`, `register.ui` and the permission `ui` from a second plugin generated with `ui`, and change `items` and `status` there to the resource and the action of the `pipeline` plugin.
3. Write `plugin.json` first, then `src/lib.rs` with its tests, then the page.
4. Run the [verification](#7-verify) and go through its list of what no test finds.

## 1. Choose the mechanism

| The plugin has to | Use |
|---|---|
| keep settings, talk to HTTP APIs, run periodic jobs, show a page | a control plugin; nothing else |
| forward ports, do egress NAT, serve DHCPv4, assign IPv6 | a resource with a fixed id whose records the core carries out: `forward_rule_plans`, `egress_nat_plans`, `dhcpv4_plans`, `ipv6_assignment_plans`. No eBPF, no iptables |
| create interfaces, addresses, routes, policy rules, queues | `net.link.ensure*`, `net.addr.replace`, `net.route.replace`, `net.rule.replace`, `net.qdisc.replace`. The host restores the old state when the plugin goes |
| react when an interface or an address changes | a subscription to `net.link` / `net.addr`; do not poll |
| know the devices on the LAN | `devices.list` |
| do something slow (many HTTP requests, probes) | `worker.dispatch`; see [section 4](#4-host-calls) |
| be a server itself (DNS, SSDP) | `veer_plugin::service::ServiceThread` and `"worker": "dedicated"` |
| run a program of its own | `process.*` (permission `exec`) |
| see or drop every packet | an XDP hook with `tc_fallback`; see [section 6](#6-ebpf) |
| choose the uplink of new connections | `egress_target_plans` and a TC hook with `"policy": ["egress"]`, `"flow_cache": "new_flows"` |
| change headers, encapsulate | a TC hook (`pipeline_attach`). It turns the fast path of the interface off |
| filter traffic of the router itself | what arrives: an XDP hook; what it sends: a hook with `engine: "netfilter"` (Linux 6.4+) |

## 2. Skeleton

This is what `veer plugin init --id demo --name "Demo" --kind ui` writes: a list the user edits, applied at once, checked every minute, with a query for the page.

`plugin.json`:

```json
{
  "api_version": "v1",
  "id": "demo",
  "name": "Demo",
  "version": "0.1.0",
  "kind": "ui",
  "stability": "lab",
  "description": "Veer plugin.",
  "compatibility": {"runtime": ">=1.0.0 <2.0.0", "control_api_abi": 1, "features": ["control.native.v1", "ui.capabilities.v1"]},
  "control": {
    "library": {
      "x86_64-linux-gnu": {"path": "lib/x86_64-linux-gnu/libdemo.so"},
      "x86_64-linux-musl": {"path": "lib/x86_64-linux-musl/libdemo.so"},
      "aarch64-linux-gnu": {"path": "lib/aarch64-linux-gnu/libdemo.so"},
      "aarch64-linux-musl": {"path": "lib/aarch64-linux-musl/libdemo.so"}
    },
    "worker": "shared",
    "permissions": ["plugin.register", "resource", "timer", "ui"],
    "register": {
      "resources": [
        {
          "id": "items",
          "description": "What the user entered on the page.",
          "methods": ["list", "get", "create", "update", "delete"],
          "runtime_update": "runtime_apply",
          "max_records": 64,
          "max_record_bytes": 4096,
          "schema_version": 1,
          "schema": {
            "type": "object",
            "required": ["name"],
            "additionalProperties": false,
            "properties": {"name": {"type": "string", "pattern": "\\S", "maxLength": 64}}
          }
        }
      ],
      "actions": [{"id": "status", "description": "What is applied now.", "runtime_update": "runtime_query"}],
      "ui": {
        "static_dir": "ui", "entry": "index.html", "page": "demo", "page_title": "Demo",
        "resources": [{"resource": "items", "methods": ["list", "create", "delete"]}],
        "actions": ["status"]
      }
    }
  }
}
```

`Cargo.toml`:

```toml
[package]
name = "veer-plugin-demo"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
name = "demo"
crate-type = ["cdylib", "rlib"]

[dependencies]
veer-plugin = { path = "/path/to/veer-plugin-sdk/sdk/native/rust/veer-plugin" }

[dev-dependencies]
veer-plugin = { path = "/path/to/veer-plugin-sdk/sdk/native/rust/veer-plugin", features = ["testing"] }

# A plugin is its own workspace, also when it lives inside another one.
[workspace]

[profile.release]
opt-level = "s"
lto = true
codegen-units = 1
strip = true
# The SDK turns a panic into an error at the ABI boundary; abort would take
# down every plugin in a shared worker.
panic = "unwind"
```

`src/lib.rs`:

```rust
//! Demo: a Veer native plugin. `apply` brings the router in line
//! with the stored records. It runs at start, after every change of a record
//! and on a timer, so it must change nothing when nothing is different.

use veer_plugin::{bail, export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

const CHECK_TIMER: &str = "check";
const CHECK_MS: u64 = 60_000;

/// Lost at every restart; what must outlive one belongs in a resource or kv.
#[derive(Default)]
pub struct Control {
    applied: Vec<String>,
    problem: Option<String>,
}

impl Plugin for Control {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(Control::default())
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            // At start, and again whenever any plugin of this host changes.
            "onReconcile" => {
                if !host.timer_pending(CHECK_TIMER)? {
                    host.timer_set_interval(CHECK_TIMER, CHECK_MS, &json!({}))?;
                }
                self.check(host);
                Ok(Outcome::Done)
            }
            // After every write to `items`, and once a minute.
            "onResourceApply" | "onTimer" => {
                self.check(host);
                Ok(Outcome::Done)
            }
            "onAction" => match ctx["action"]["id"].as_str().unwrap_or_default() {
                "status" => Ok(Outcome::Value(json!({"applied": self.applied, "problem": self.problem}))),
                other => bail!("unsupported action {other}"),
            },
            _ => Ok(Outcome::Unhandled),
        }
    }
}

impl Control {
    /// Trouble goes to the page and the log, and the timer tries again. As an
    /// error of the handler it would keep every plugin of this host from
    /// being installed or updated.
    fn check(&mut self, host: &Host) {
        let problem = self.apply(host).err().map(|error| error.to_string());
        if problem != self.problem {
            if let Some(text) = &problem {
                host.warn(text);
            }
            self.problem = problem;
        }
    }

    fn apply(&mut self, host: &Host) -> Result<()> {
        let mut names = Vec::new();
        for record in host.resources_list("items")? {
            if record["enabled"] == json!(true) {
                names.push(record["data"]["name"].as_str().unwrap_or_default().to_string());
            }
        }
        // Do the work here. When it fails: bail!("a text for the user").
        self.applied = names;
        Ok(())
    }
}

export_plugin!(Control, "demo");

#[cfg(test)]
mod tests {
    use super::*;
    use veer_plugin::testing::{FakeHost, Harness};

    #[test]
    fn stored_items_are_applied() {
        let fake = FakeHost::new();
        fake.put_record("items", "a", json!({"name": "first"}), true);
        fake.put_record("items", "b", json!({"name": "off"}), false);
        let mut plugin = Harness::<Control>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake.clone());
        plugin.reconcile().unwrap();
        assert_eq!(plugin.query("status", json!({})), json!({"applied": ["first"], "problem": null}));
        assert!(fake.timer(CHECK_TIMER).is_some());

        fake.put_record("items", "c", json!({"name": "second"}), true);
        plugin.apply_resource("items").unwrap();
        assert_eq!(plugin.query("status", json!({}))["applied"], json!(["first", "second"]));

        // No handler fails because of trouble, and what was applied stays.
        fake.adapter("resources.list", |_| Err("no answer".into()));
        plugin.reconcile().unwrap();
        plugin.fire_timer(CHECK_TIMER).unwrap();
        let status = plugin.query("status", json!({}));
        assert_eq!(status["applied"], json!(["first", "second"]));
        assert!(status["problem"].as_str().unwrap().contains("no answer"), "{status}");
    }
}
```

`ui/index.html`:

```html
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Demo</title>
  <style>.veer-table td.veer-cell-actions { text-align: right; }</style>
</head>
<body>
<script>
(function () {
  const host = window.VeerPluginHost;
  const h = host.h;
  const messages = {
    'zh-CN': { title: '条目', name: '名称', state: '状态', on: '启用', off: '停用', add: '添加', remove: '删除', cancel: '取消', empty: '还没有条目。', applied: '已应用 {{count}} 条。', ask: '删除 {{name}}？', added: '已添加 {{name}}', removed: '已删除 {{name}}', locked: '只读模式：不能修改。' },
    'en-US': { title: 'Items', name: 'Name', state: 'State', on: 'On', off: 'Off', add: 'Add', remove: 'Delete', cancel: 'Cancel', empty: 'No items yet.', applied: 'Applied: {{count}}', ask: 'Delete {{name}}?', added: '{{name}} added', removed: '{{name}} deleted', locked: 'Read-only mode: nothing can be changed.' }
  };
  const T = (key, params) => host.t(messages, key, params);
  let items = null;
  let applied = [];
  let problem = null;
  let failure = null;
  let busy = false;
  let reads = 0;

  // Built once. draw() only fills in texts and states, so input survives it.
  const title = h('h3', { className: 'veer-title' });
  const summary = h('p', { className: 'veer-desc' });
  const list = h('div');
  const label = h('span');
  const input = h('input', { className: 'veer-input', attrs: { type: 'text', maxlength: 64 } });
  const addButton = host.button('', () => {
    const name = input.value.trim();
    if (name) run(async () => {
      await host.data.create('items', { name });
      input.value = '';
      host.notify(T('added', { name }), 3000, 'success');
    });
  });

  function remove(record) {
    const name = record.data.name;
    run(async () => {
      if (!await host.confirm({ title: T('remove'), message: T('ask', { name }), confirmText: T('remove'), cancelText: T('cancel'), danger: true })) return;
      await host.data.delete('items', record.key);
      host.notify(T('removed', { name }), 3000, 'success');
    });
  }

  async function run(task) {
    if (busy) return;
    busy = true;
    draw();
    try { await task(); } catch (error) { host.notifyError(error); }
    busy = false;
    await read(); // After an error too: the change may be stored.
  }

  async function read() {
    const mine = ++reads;
    try {
      const [page, answer] = await Promise.all([host.data.list('items'), host.action('status', {})]);
      if (mine !== reads) return; // A newer read is on its way.
      items = page.records;
      ({ applied, problem } = answer.result);
      failure = null;
    } catch (error) {
      if (mine !== reads) return;
      failure = error;
    }
    draw();
  }

  function row(record, locked) {
    const button = host.button('', () => remove(record), true);
    host.setButtonState(button, { label: T('remove'), disabled: busy || !!locked, title: locked, tone: 'danger' });
    const node = h('tr', null, [
      h('td', { text: record.data.name }),
      h('td', { className: 'veer-cell-status' }, host.status(T(record.enabled ? 'on' : 'off'), record.enabled ? 'live' : 'off')),
      h('td', { className: 'veer-cell-actions' }, button)
    ]);
    node.patchKey = record.key;
    return node;
  }

  function draw() {
    const locked = host.readOnly ? T('locked') : '';
    title.textContent = T('title');
    summary.textContent = T('applied', { count: applied.length });
    label.textContent = T('name');
    input.disabled = !!locked;
    host.setButtonState(addButton, { label: T('add'), disabled: busy || !items || !!locked, title: locked });
    const trouble = failure ? host.errorText(failure) : problem;
    host.patch(list, [
      trouble ? host.notice(trouble, { tone: 'danger', dismissible: false }) : null,
      items && !items.length ? h('p', { className: 'veer-empty', text: T('empty') }) : null,
      items && items.length ? h('table', { className: 'veer-table' }, [
        h('thead', null, h('tr', null, [h('th', { text: T('name') }), h('th', { text: T('state') }), h('th')])),
        h('tbody', null, items.map((record) => row(record, locked)))
      ]) : null
    ]);
  }

  document.body.appendChild(h('main', { className: 'veer-page' }, host.stack([
    host.card([title, summary, list, h('label', { className: 'veer-field' }, [label, input]), h('div', { className: 'veer-toolbar' }, addButton)])
  ])));
  host.onLocaleChange(draw);
  host.onReadOnlyChange(draw);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) read(); });
  setInterval(() => { if (!document.hidden && !busy) read(); }, 5000);
  draw();
  read();
}());
</script>
</body>
</html>
```

## 3. Manifest and handlers

`plugin.json` is checked strictly: an unknown field is an error. Everything the plugin registers stands in `control.register`, nothing of it at the top level.

- **Fields**, and there are no others:
  - top level: `api_version`, `id`, `name`, `version`, `description` (a sentence for the user, shown in the panel), `kind` (`control`, `ui`, `pipeline`), `stability` (start with `lab`; `preview` and `stable` run the same, but the checks ask more of them; `deprecated` does not run), `compatibility`, `control`; when needed `dependencies` (`[{"id": "wan_core", "version": ">=1.4.0 <2.0.0", "optional": true}]`; an optional one is only started first when it is there, and never keeps this plugin from running) and `conflicts` (the same without `optional`)
  - `control`: `library`, `worker`, `permissions`, `register`; when needed `net_access`, `resource_access`, `action_access`, `event_access`, `namespace_access`, `files`, `upgrade_state`
  - `control.register`: `ui` and the arrays `resources`, `actions`, `subscriptions`, `services`, `capabilities`, `ebpf_objects`, `hooks`, `pipeline_attach`, `pipeline_nodes`, `ring_subscriptions`, `handoffs`, `virtual_interfaces`
- **Permissions**: `resources`, `actions`, `services`, `capabilities`, `pipeline_nodes`, `handoffs` and `virtual_interfaces` in `register` need `plugin.register`; `ui` needs `ui`; `subscriptions` need `event`, those to `net.*` topics also `net.admin` with `link.read` in `net_access`; `ebpf_objects` need `ebpf.load`, `ring_subscriptions` also `ebpf.map_read`; `hooks` and `pipeline_attach` need `hook.attach`. Every host call needs its own (section 4).
- **Names** of resources, actions, records, timers and kv entries: `^[a-z0-9][a-z0-9_.-]{0,63}$`. Plugin id: the same without the dot.
- **`methods`** of a resource is what the page, the API and other plugins may do; **`control_methods`** what the plugin itself may do, by default the same. A resource only the plugin writes: `"methods": ["list", "get"]`, `"control_methods": ["list", "get", "create", "update", "delete"]`.
- **`runtime_update`** decides whether a handler runs. The default `none` runs none.
  - resource: `runtime_apply` → `onResourceApply`; `manual` → none; `plugin_reconcile` for `hook_bindings`.
  - action: `runtime_query` → `onAction`, and its value goes back to the caller. It also runs in read-only mode, and the host does not stop it from writing. That is up to the plugin: after a query everything outside the memory of the instance is as before. It changes no record, kv entry, secret, file, timer, eBPF map or network setting, starts no job (`worker.dispatch`), and sends no request that changes something elsewhere. It may read, also over the network, and keep what it read in memory: a cache, the last counters for a rate, the result of a check. It may log. Only the `verify_action` of a file area, which is a step of an upload, may set a timer. `runtime_apply` → `onAction` for what changes something; only its error goes back.
- **`schema`** of a resource is a JSON Schema and is checked before the record is stored: put every rule there that it can express, for a refused record is never stored. Once a router has loaded the plugin, every change of the schema needs a higher `schema_version`, also during development. If the old records no longer fit, handle `onResourceMigrate`: it returns `{"records": [{key, data, enabled}]}`, made from `ctx.records`.
- **Secrets** (tokens, passwords) belong in `secret_fields` of the resource. The plugin reads plain text; the page gets `"__redacted__"`. An update without the field keeps the stored value, also one the plugin writes itself (the fake host does not do that): `""` deletes it. Do not make such a field `required` in the schema.

| Handler | Runs | `msg.ctx`, besides `kind` and `plugin` |
|---|---|---|
| `onReconcile` | at start, and again whenever any plugin of the host is changed, enabled or updated | |
| `onResourceApply` | after the page, the API or the plugin with `apply` changed or deleted a record of a `runtime_apply` resource; also after `onReconcile`, but not for a resource without records | `resource.id`, `records`: **all** records of this resource, disabled ones too |
| `onAction` | on an action | `action.id`, `payload`, `request.source` |
| `onTimer` | when a timer is due | `timer.name`, `timer.payload` |
| the `handler` of a subscription | on events | `events`: up to 64, each with `topic` and `payload`; go through all of them |
| the handler named in `worker.dispatch` | in another instance | `worker.name`, `payload` |
| `onWake` | after `host.post(value)`, also from a thread of the plugin. A thread may only post and log; every other host call fails there | `payload` |
| `onDeactivate` | when the plugin is disabled or removed; not when Veer stops | `reason` |

Rules for handlers:

- **`onReconcile` runs often, in the same instance.** It must change nothing when nothing is different. Setting an interval again restarts it, so ask `timer_pending` first.
- **Handlers of an instance run one after another, for at most 20 s.** After that the worker process is stopped. Keep them short, and give HTTP requests a timeout that fits.
- **Memory is not storage.** An instance can end at any time (crash, update, restart of Veer), also because of another plugin in the shared worker. The next one then starts with any handler, not with `onReconcile`. Timers end with Veer too, so set them in `onReconcile`.
- **`onReconcile`, `onResourceApply` and `onTimer` return an error only for a defect of the plugin.** While one of the first two fails, no plugin on this router can be installed, updated or reloaded. No uplink, no answer from a server, a record that cannot be applied: keep what was applied before, keep the text for the page (`problem` in the skeleton), log it, and let the timer try again. An error of `onAction` goes to the caller and harms nothing.
- **Write a record only when it is different.** Every write is a database commit, and a commit per tick wears out flash storage. With `apply` true the host writes and applies even what is the same.
- **No `unwrap()` on input or on a host result.** Return an error with `bail!`; a panic throws the instance away.
- **Nothing should wake up without a reason.** Prefer events; a safety check once a minute or less often is enough.
- In read-only mode the host refuses writes of the page and `runtime_apply` actions by itself. Timers go on: keep the network working, but change no settings.

## 4. Host calls

`host.call(method, json!([arguments]))` returns the result or an error; square brackets even for one argument. Shorthands exist only for `resources_*` (without `apply`), `kv_*`, `timer_*` and `host.info/warn/error(text)`.

| Method | Permission | Arguments → result |
|---|---|---|
| `resources.get` | `resource` | `[resource, key]` → `{key, data, enabled, revision, created_at, updated_at}` or `null` |
| `resources.list` | `resource` | `[resource, {"limit": 1000, "offset": 0}]` → array, oldest first, with disabled records |
| `resources.set` | `resource` | `[resource, key, data, enabled, apply]`; replaces all of `data` but secrets. `enabled` left out means **true**, `apply` false |
| `resources.delete` | `resource` | `[resource, key, apply]`; no error when it is missing |
| `kv.get` | `kv` | `[key]` → a record, the value is in `data`, or `null` |
| `kv.set` | `kv` | `[key, value]`, at most 64 KiB |
| `secret.get` | `secret` | `[key]` → the value itself, or `null` |
| `secret.set` | `secret` | `[key, value]` |
| `timer.setTimeout` | `timer` | `[name, milliseconds, payload]`, 10 ms to 24 h, at most 64 timers; the same name replaces it |
| `timer.setInterval` | `timer` | as above; the next run is counted from the end of the last |
| `timer.clear` | `timer` | `[name]`; no error when it is not set |
| `timer.list` | `timer` | `[]` → array of `{name, kind, delay_ms, next_fire}`; see below |
| `worker.dispatch` | `worker` | `[worker, handler, payload]`; see below |
| `net.http.request` | `net.http` | `[{…}]`; see below |
| `net.dns.lookup` | `net.dns` | `[{"interface", "name", "type": "a", "timeout_ms": 3000}]` → `{records: ["192.0.2.1"]}`. No such name is an **error** |
| `net.icmp.ping` | `net.icmp` | `[{"interface", "remote_ip", "count": 3, "timeout_ms": 1000}]` → `{sent, received, rtt_avg_us}`. No answer is not an error: test `received > 0`, for `sent` is 0 without a route |
| `net.link.list` | `net.admin` | `[]` → array of `{name, ifindex, kind, up, oper_state, mac, mtu, addresses, master_name, master_ifindex, statistics}`. `addresses` is `null` when there are none. A pulled cable shows in `oper_state` (`down`, `lower-layer-down`), not in `up`; PPP, tunnels and dummies say `unknown` while they work |
| `net.link.get` | `net.admin` | `[name]` → the same object; a missing interface is an **error** (`link not found`) |
| `devices.list` | `devices.read` | `[]` → `{enabled, sampled_at_ms, devices: […]}`; see below |
| `dataplane.latency.read` | `dataplane.flow_evict` or `dataplane.accounting_read` | `[]` → `{enabled, window_seconds, interfaces: [{interface, samples, late, median_us, p90_us}]}`: how long the TCP handshakes of the clients took in the last one to two minutes (`window_seconds`), by exit interface; only IPv4 through egress NAT that got an answer. `samples` opened within a second, `late` took longer; `median_us` and `p90_us` (microseconds) are missing while `samples` is 0. An exit without any is not in the list, be it idle or dead: this is no health check. Behind a TUN proxy it is the time of the core on this host. `enabled` is `false` and the list empty while config `tcp_latency` is off, which is the default |
| `plugins.resources.list` | `plugin.resource` | `[plugin, resource]` → array. Needs `"resource_access": [{"plugin": "wan_core", "resource": "status", "methods": ["list"]}]` in `control`; an **error** when that plugin is missing or disabled |
| `events.publish` | `event` | `["plugin.demo.changed", payload]`; only topics below the own id |

Network methods also need `control.net_access`, which says where they may go. Without this entry the manifest is refused:

```json
"permissions": ["net.admin", "net.http"],
"net_access": [{"interfaces": ["*"], "operations": ["http", "link.read"]}]
```

The operations are `http`, `dns`, `icmp`, `tcp`, `udp`, `l2`, `tuntap`, and under `net.admin` `link.read`, `link.create`, `link.delete`, `link.state`, `link.master`, `link.offload`, `addr.write`, `route.write`, `rule.write`, `neigh.read`, `neigh.write`, `bridge.fdb.read`, `qdisc.read`, `qdisc.write`. Narrow the entry when the destination is known: `"remote_hosts": ["api.example.com"]`.

**HTTP.** `interface` is required, and the request leaves by it whatever the routes say: a server on the LAN needs the interface of the LAN, one on the router itself `lo`. A status such as 404 is a normal result, a timeout or a refused connection an error, whose text is `Get "<url>": <reason>`.

```rust
let answer = host.call("net.http.request", json!([{
    "interface": interface, "method": "POST", "url": "https://api.example.com/v1/x",
    "headers": {"Authorization": format!("Bearer {token}"), "Content-Type": "application/json"},
    "body_text": body.to_string(), "timeout_ms": 8000, "response_body": "text"
}]))?;
let status = answer["status_code"].as_i64().unwrap_or(0);
let text = answer["body_text"].as_str().unwrap_or_default();
```

`method` is GET by default. `timeout_ms` is **1000** by default and 15000 at most, for name lookup, connection and body together. Redirects are followed only with `"follow_redirects": true`, and only within the same scheme, host and port. The request body is `body_text`, which is trimmed at both ends, or `body_hex` for exact bytes. `"response_body": "text"` fails when the answer is not UTF-8; ask for `"hex"` and read `body_hex`. Answers above 4 MiB fail, with `max_response_bytes` above 8 MiB, and then there is no status either; `HEAD` gets a status alone. Response headers are arrays under names like `Etag` and `Retry-After`: `answer["headers"]["Etag"][0]`. Names are resolved by the servers of `/etc/resolv.conf`, asked over the same interface, so a resolver on the router itself (`127.0.0.53`) does not answer; `"resolvers": ["1.1.1.1"]` avoids that and needs the permission `net.dns` and the operation `dns`. A name in `/etc/hosts` always resolves; for other devices of the LAN use the address.

Let the user choose the interface, or take the one that leads to the Internet (needs `net.admin` and `link.read`):

```rust
/// The interface with the address the kernel picks for a public IPv4
/// destination. Nothing is sent. In `cargo test` this asks the build machine:
/// let the tests name an interface.
fn default_uplink(host: &Host) -> Result<Option<String>> {
    let probe = || -> std::io::Result<std::net::IpAddr> {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.connect("1.1.1.1:53")?;
        Ok(socket.local_addr()?.ip())
    };
    let Ok(source) = probe() else { return Ok(None) };
    let prefix = format!("{source}/");
    let links = host.call("net.link.list", json!([]))?;
    let holds = |link: &&Value| link["addresses"].as_array().is_some_and(|all| all.iter().any(|ip| ip.as_str().is_some_and(|ip| ip.starts_with(&prefix))));
    Ok(links.as_array().and_then(|links| links.iter().find(holds)).and_then(|link| link["name"].as_str()).map(String::from))
}
```

**Timers.** For a fixed interval `host.timer_pending(name)` is all `onReconcile` needs. When the interval is a setting, compare `delay_ms` in `host.timer_list()` and set the timer only when it differs. In that list `kind` is `interval` or `timeout` and `next_fire` a UTC time as text (`"2026-12-27T09:30:00.5Z"`); the payload is not in it. What a handler sets or clears takes effect when the handler has returned, and only then does the list show it (the fake host shows it at once); a timer that came due meanwhile still runs once. While its own `onTimer` runs, an interval is still in the list and a one-shot timer is not. The timers stay when the instance crashes. An update of the plugin (without `upgrade_state`) and a restart of Veer clear them.

**Slow work.** `worker.dispatch` runs a handler in another instance of the plugin, with its own memory, one instance per worker name (at most 16 names; use a fixed few, such as `probe0` to `probe3`). It returns at once, and the handler's return value is lost: hand the result back with a one-shot timer, whose `onTimer` always runs in the main instance. A timer name holds one result, so give every job its own. A job has 22 s from the dispatch on, waiting included, and is then dropped without a word: give a worker its next job only when the last one has reported or was given up.

```rust
// Main instance: keep note of the job, and give it up after a while.
host.call("worker.dispatch", json!(["probe0", "onProbe", {"site": key, "url": url}]))?;
// "onProbe", in the worker:
host.timer_set_timeout(&format!("done.{key}"), 10, &json!({"site": key, "ok": ok}))?;
// "onTimer", in the main instance: ctx["timer"]["payload"]
```

Do not use `worker.call`; it waits for the main instance, which is waiting for it.

**Events.** `"subscriptions": [{"id": "links", "topic": "net.link", "handler": "onNetEvent"}, {"id": "addresses", "topic": "net.addr", "handler": "onNetEvent"}]`. The payload of `net.link` has `operation` (`update`, `delete`), `name`, `admin_up`, `oper_state`; of `net.addr` `interface` and `address`. `operation: "resync"` means events were lost: read everything again. Events come in bursts, so set one short timer and do the work there. Do not subscribe to all of `net`: it wakes the plugin at every neighbour change of the LAN. `resource.changed` names a changed record (`plugin_id`, `resource_id`, `key`, `operation`), also one the plugin wrote itself, without its data.

**Devices.** `devices.list` has every device the router knows on its LANs, sorted by MAC address, offline ones too:

```json
{"enabled": true, "sampled_at_ms": 1797133267123, "devices": [{
  "mac": "aa:bb:cc:dd:ee:ff", "name": "Office printer", "hostname": "printer",
  "online": true, "interface": "br-lan", "port": "lan2", "addresses": ["192.168.1.50", "fe80::a8bb:ccff:fedd:eeff"],
  "lease": {"interface": "br-lan", "address": "192.168.1.50", "expires_at": "2026-12-14T03:41:07Z"},
  "reservation": {"interface": "br-lan", "address": "192.168.1.50", "remark": "Printer"},
  "sources": ["table", "neighbour", "lease", "reservation"],
  "upload_bytes": 18234112, "upload_packets": 91200, "upload_dropped": 0, "upload_kbps": 0,
  "download_bytes": 902113280, "download_packets": 640100, "download_dropped": 312, "download_kbps": 10000,
  "blocked": false, "first_seen": "2026-12-13T02:10:00Z", "last_seen": "2026-12-13T03:41:07Z", "removable": false,
  "tcp_latency": {"samples": 41, "late": 0, "median_us": 21400, "p90_us": 64000}
}]}
```

- `online` is the only field for the state, and it follows late. A device that has left stays `true` for up to two minutes when the list is read every 30 s, for up to three when it is read once a minute. After a longer pause the first list only makes the kernel ask the devices; a list read ten seconds later has the answer, except for a device that left within the last minute. After a reboot of the router a device is `false` until the two have talked to each other. There is no event.
- `addresses` are those of this moment, IPv4 first, without a prefix length (`net.link.list` has one). An offline device has `[]`, and `""` as `interface` and `port`; its IPv4 address may still be in `lease` or `reservation`. Both are left out when there is none. `port` is the port of the bridge the device is behind; an online device has `""` too when the LAN is not a bridge or the bridge has not learned it.
- Show `name` (given by the user), else `hostname` (what the device calls itself), else `mac`. The first two are `""` when there is none.
- Test `enabled` before you use the rest, for it needs the device table (config `device_table`), which is **off by default**. Without the table `sampled_at_ms` is 0, and the counters, limits, `blocked`, `first_seen` and `last_seen` are 0, `false` and `""`, or what was stored when the table was last on. With it, a device without `table` in `sources` has 0 and `""` as well.
- `upload_kbps` and `download_kbps` are the limits the user set, 0 for none, not the traffic. The bytes, packets and drops are totals of the Internet traffic: a rate is the difference of two lists divided by the difference of `sampled_at_ms` (Unix time in ms). The totals can fall back, for example when the user deletes the record (`removable` says whether that is possible now), so subtract with `checked_sub`.
- `tcp_latency` has the times of the device's own TCP handshakes, as in `dataplane.latency.read`. It is there only while config `device_table` and `tcp_latency` are both on, for devices with `table` in `sources`; without a recent connection it is `{"samples": 0, "late": 0}`.
- The LANs are the bridges on which Veer serves DHCPv4 and the `parent_interface` of egress NAT. Devices elsewhere are not in the list.

**Plan resources.** Declare the resource with its fixed id, `"runtime_update": "manual"` and the methods of a resource only the plugin writes. Write **and delete** with `apply` true, or nothing happens until something else changes, and only what is different: `host.call("resources.set", json!(["forward_rule_plans", key, plan, true, true]))`, `host.call("resources.delete", json!(["forward_rule_plans", key, true]))`.

- `forward_rule_plans`: `{"in_interface": "wan0", "in_ip": "0.0.0.0", "in_port": 8080, "out_interface": "br0", "out_ip": "192.168.1.10", "out_source_ip": "", "out_port": 80, "protocol": "tcp", "remark": "", "tag": "demo", "enabled": true, "transparent": false, "engine_preference": "auto"}`
- `egress_nat_plans`: `{"parent_interface": "br0", "child_interface": "", "out_interface": "wan0", "out_source_ip": "", "protocol": "tcp+udp+icmp", "nat_type": "symmetric", "redirect_mode": "", "enabled": true}`
- The others are in PLUGIN.md, "Resources, actions and persistence" and "Exit targets". A plan the core cannot carry out, or that overlaps another rule, is skipped without an error; the reason stands in the log of the Veer service, not in that of the plugin. Without `"enabled": true` in the data it is skipped silently.

## 5. Page

The page is one HTML file in a sandboxed frame without network, as tall as its content: no `vh` heights, no `position: fixed` and no dialogs of its own; open a form inside the page. `window.VeerPluginHost` is its only way out; `$SDK/sdk/plugin/webui.d.ts` has every signature.

- **Not available**: `<form>` and `submit`, `fetch`, scripts, styles, fonts and images by URL, also those of the package (`host.assets` reads them), `alert`, `confirm`, `prompt`, `localStorage`, `window.open`, links that leave the page. Use `click` on a button, `host.confirm`, `host.action`.
- What the page uses must be in `ui.resources` and `ui.actions`, or it gets 403. The same goes for `host.navigate('core:rules')` and `('plugin:<id>')`, which open pages of the panel only: `ui.navigate`, feature `ui.navigate.v1`.
- `host.data.list(resource)` → `{records, total}`; `create(resource, data, {key, enabled})` makes a key when none is given and fails with 409 when it exists; `update(resource, key, data, {enabled})` replaces all of `data`; `upsert` is an update, or a create, and needs both methods; `delete(resource, key)`.
- `host.action(id, payload)` → an envelope; the plugin's value is in `.result`, only for a `runtime_query`, and at most 64 KiB. Ask once for the whole page, not per row: a page has 120 calls in 10 s.
- Every failed call rejects. After a failed write read the list again: the record may be stored (section 3).
- Draw with `host.patch(parent, nodes)`, not with `innerHTML` or `replaceChildren`, or a refresh swallows clicks. In `nodes` a `null` is skipped, but `false` and text throw. Give table rows a `patchKey`, set listeners as properties (`onclick`), and keep input fields outside.
- `host.h(tag, {className, text, title, attrs}, children)` ignores every other option: set `onclick` or `value` on the node, `id` and `style` in `attrs`. `children` is a node, a text or a flat array. All helpers take text, never HTML.
- Results of an action: `host.notify(text, 3000, 'success')`, `host.notifyError(error)`. Lasting trouble: `host.notice(text, {tone: 'danger', dismissible: false})`. Not both for one thing. Explanations go behind `host.tip(text)`. `notice`, `tip` and `status` only return a node: put it on the page. `host.status(text, tone)` with `live`, `off`, `warn` or `error`; any other word is green.
- Both languages, `zh-CN` and `en-US`, redrawn in `host.onLocaleChange`. Write for users: no field names, no resource ids.
- While `host.readOnly` is true, disable what changes something. Poll only while `document.hidden` is false, not faster than every few seconds.
- Classes that are there: `veer-page`, `veer-card`, `veer-title`, `veer-desc`, `veer-toolbar` (last in a card: the row of its buttons), `veer-grid`, `veer-field`, `veer-input`, `veer-empty`, `veer-table` with `veer-cell-status`, `veer-cell-actions`, `veer-cell-wrap`. Colours only as `var(--veer-text)`, `--veer-muted`, `--veer-surface`, `--veer-border`, `--veer-primary`, `--veer-live`, `--veer-warn`, `--veer-danger`, so that dark mode works. Pages must work at 375 px. Below 680 px a table row becomes a card: give each `td` a `data-label` with the name of its column (not the first, the status and the actions), and use `veer-cell-status` once per row.

## 6. eBPF

`veer plugin init --kind pipeline` writes the whole pattern: an XDP hook with a TC fallback, attached to the interfaces of a settings record, also when one appears later, and a per-CPU counter the plugin reads. Start from it.

**Which hook.** Established connections take a fast path in the core (the flow cache) that skips TC plugin hooks. That decides the choice:

| Hook | Sees | Fast path |
|---|---|---|
| `hooks`, `engine: "xdp"` with `tc_fallback` | every packet that arrives on the interface | stays |
| the same with `tc_egress` | also every packet that leaves (after NAT; it can only watch) | stays |
| `pipeline_attach` with `"flow_cache": "new_flows"` | the first packets of a connection, SYN/FIN/RST, about one packet a second after that. Never count or drop single packets here | stays |
| `pipeline_attach` without it | every packet | **off** for the interface |

`pipeline_attach` is TC only and has just these fields: `id`, `direction` (`forward`, `reply`), `phase`, `attach`, `priority` (below 1000: before the core), `program`, `mode`, `context`, `interfaces`, `binding_required`, `policy`, `flow_cache`. XDP, netfilter, and TC hooks with `before`, `after` or `packet_metadata` go into `hooks`, with `engine` and `stage`. A netfilter hook has `hook` and `phase` instead of `stage`, and neither `interfaces` nor `binding_required`: it sees all interfaces, and the program compares the ifindex.

**Where.** Bind XDP and TC hooks to named interfaces: `binding_required: true`, and a record in `hook_bindings` whose key is the hook id, written with `apply` true. Name only interfaces that exist: when all are missing, the write fails, its record is stored all the same, and nothing is attached when one appears. `bind` in the `pipeline` scaffold takes care of that. Without interfaces a TC hook runs everywhere, and an XDP hook is an error. To see what LAN clients send, bind the **member ports** of the bridge (`net.link.list`, `master_name` equal to the bridge), not the bridge: forwarded packets are taken at the port. If there are none, bind the bridge. No call names the LAN: let the user choose. A port also sees what LAN devices send each other (compare the destination MAC with that of the router), and the frames of a VLAN on it, which the VLAN's own interface sees again (`vlan_depth` of `veer_parse_l2`).

**The program.**

- Every path that lets a packet pass ends in the continue call of its stage, then the pass code: `veer_continue_pre_forward(skb); return TC_ACT_UNSPEC;` or `veer_xdp_continue(xdp); return VEER_XDP_PASS;`. Otherwise the hooks after it and the core never see the packet. The stage is `pre_forward` or `post_lookup` (`forward`, priority below or above 1000), `pre_reply` or `post_reply` (`reply`), `post_apply` or `reply_apply` (`"phase": "after_apply"`). TC objects need the line `VEER_DECLARE_PROG_CHAIN_V4();`, those after the core also `VEER_DECLARE_PLUGIN_CONTEXTS();`.
- `tc_fallback` and `tc_egress` programs make no such call: `TC_ACT_UNSPEC` passes; `TC_ACT_SHOT` drops, in `tc_fallback` only. Never return `TC_ACT_OK`.
- `veer_parse_l2`, `veer_packet_from_skb`, `veer_packet_from_xdp`, `veer_bounds_ok` return 1 for success and 0 for failure; `veer_ipv4_from_l2` and `veer_ipv6_from_l2` a pointer or 0. A failed parse means "let it pass", not "drop". `veer_parse_l2` is for Ethernet: on PPP, WireGuard and tun interfaces the packet starts with its IP header, and the call succeeds with nonsense. In TC `veer_packet_family(skb)` is right on all of them.
- Handle IPv4 and IPv6. In TC one skb can stand for many packets: count `skb->len` bytes and `skb->gso_segs` packets, or 1 when that is 0. A virtual machine's port hands over large frames uncounted, to XDP as well. `veer_ipv4_l4_ports` does not notice fragments: only the first one has ports. The VLAN tag may be in `skb->vlan_tci` and the payload outside the linear part: call `veer_skb_pull_data` before you read deeper than the headers, and read all pointers again after it.
- Maps are `struct bpf_map_def SEC("maps")`, not BTF maps. The header has only the lookup helper and the array types; define the numbers and prototypes of others yourself. 512 bytes of stack, no unbounded loops, no `printk`.
- clang runs without `-mcpu`. When the plugin uses atomics and has to load on kernels before 5.12, add `VEER_PLUGIN_CFLAGS=-mcpu=v1` to the call of `verify.sh` (`--cflag -mcpu=v1` to `veer plugin build`).

**Maps from Rust.** `ebpf.mapGet`, `ebpf.mapGetPerCPU`, `ebpf.mapScan` need `ebpf.map_read`; `ebpf.mapPut`, `ebpf.mapDelete`, `ebpf.mapTransaction` need `ebpf.map_write`. Arguments start with object and map: `["main", "packets", "01000000"]`, for `mapPut` with the value after the key. `mapScan` takes `["main", "packets", {"limit": 64}]` and answers `{entries: [{key, value}], cursor, done}`; `mapTransaction` takes one object, `[{"operations": [{"op": "put", "object": "main", "map": "m", "key": "…", "value": "…"}]}]`. Keys and values are the raw bytes in hex, so a `__u32` 1 is `01000000`; addresses and ports keep network order. A missing key is an error in `mapGet`. `mapGetPerCPU` returns one value per CPU, to be added up. `ebpf.mapClear` (`["main", "packets"]`, `ebpf.map_write`) empties a map and sets arrays to 0, also per-CPU ones, which `mapPut` cannot write.

- The maps exist only while a hook of the object is attached. At start that is **after** the first `onReconcile`; `onResourceApply` then runs again: fill them there. When the plugin binds the hook itself, nothing runs again: write the binding first and fill the maps after it, in the same handler.
- A restart of Veer always empties them; a hot restart and an update with a changed object do too, unless `state_maps` keeps them. Be able to fill them again from records at any time, and expect counters to start at 0.

## 7. Verify

After every change of the Rust code: `cargo test --manifest-path demo/Cargo.toml`. When it is done, everything:

```sh
VEER_PLUGIN_NATIVE_TARGETS=x86_64-linux-gnu VEER_PLUGIN_TARGET_ARCHITECTURES=amd64 \
	sh "$SDK/sdk/plugin/ci/verify.sh" /path/to/demo
```

It runs the tests, builds the library and the eBPF objects, and checks the manifest, the registration and the package. It needs `cargo`, `python3`, `clang` for eBPF, and `veer` (or `VEER_BIN`). Without the two variables it builds for all four targets, which a release needs and which takes `cargo-zigbuild`. `veer plugin lint` alone is not enough: only `veer plugin test` looks into `control.register`.

`FakeHost` stands for the host in tests: resources, kv and timers work, and every other method needs `fake.adapter("net.http.request", |args| Ok(json!({"status_code": 200, "body_text": "{}"})))`; `Err("…".into())` makes it fail. `fake.calls_to(method)` lists the calls. `Harness` drives the handlers: `reconcile`, `apply_resource`, `action`, `query`, `fire_timer`, `emit(topic, payload)`, `restart`, `deactivate`, and `run(MsgKind::Event, "onProbe", ctx)` for any other. Test at least: a second `reconcile` changes nothing, a failing host call, and a record that cannot be applied.

**No test finds these. Check them by reading before you say it is done:**

- every host method in `src/` has its permission in `control.permissions`, and every network method its operation in `net_access`. All methods with their permissions (`python` on Windows):

  ```sh
  python3 -c "import json,sys
  for c in json.load(open(sys.argv[1]))['control']['capabilities']: print(c['method'], {k: v for k, v in c.items() if 'permissions' in k})" "$SDK/sdk/plugin/api-contract.json"
  ```
- every resource the plugin writes allows it (`methods`, `control_methods`), and stays below `max_records` and `max_record_bytes` (1000 and 64 KiB by default)
- records and payloads fit their schemas; the fake host does not check them
- a plugin with `binding_required` declares the resource `hook_bindings`
- the page uses only what `ui.resources` and `ui.actions` list
- arguments of host calls match section 4 or PLUGIN.md; the adapters of your tests accept anything
- whether the verifier takes an eBPF program shows only when a real kernel loads it

**On a router** (as root; `config.json` needs `"plugins_enabled": true`, for eBPF also `"plugins_dataplane_enabled": true`): make the archive with `veer plugin pack --source demo --output demo.tar.gz`, which leaves out `src/` and `target/`, and unpack it into `plugins/` of the installation directory. Then

```sh
veer plugin reload demo
veer plugin show demo; veer plugin logs demo
veer plugin record-set demo items a --data '{"name": "first"}'; veer plugin records demo items
veer plugin action demo status
```

## Where to look

Search first, then read only the section: `grep -n '^##' "$SDK/docs/PLUGIN.md"`, or `grep -n 'net.route.replace' "$SDK/docs/PLUGIN.md" | cut -c1-600` (its lines are long).

| For | Source |
|---|---|
| methods, permissions, limits | `sdk/plugin/api-contract.json` (generated from the code) |
| the page's API | `sdk/plugin/webui.d.ts` |
| Rust types, `FakeHost`, `Harness`, `ServiceThread` | `sdk/native/rust/veer-plugin/src/` |
| parsing helpers and macros for eBPF | `plugins/include/veer_plugin_helpers.h` |
| `net.*` arguments | PLUGIN.md, "Network administration permissions" and the sections after it |
| eBPF hooks, policy, metadata | PLUGIN.md, "TC dataplane plugins", "Policy record ABI v1", "XDP dataplane plugins" |
| publishing, signing | PLUGIN.md, "Publishing plugin packages" |
| whole plugins (in the Veer repository, not in the SDK archive; AGPL-3.0-only, their eBPF programs GPL-2.0-only, so read them, do not copy them into a plugin with another license) | `plugins/ddns` (HTTP, secrets, workers), `plugins/qos` (page with settings), `plugins/upnp` (service thread, port forwards), `plugins/multiwan` (choosing uplinks), `plugins/firewall` (XDP) |
