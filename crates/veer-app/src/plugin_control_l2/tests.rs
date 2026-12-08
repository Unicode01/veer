//! The frame filters, and the JS-plugin cases of plugin_runtime_test.go
//! that run `net.l2.*` against Go's `pluginControlL2TransportTest` (they
//! waited for these types).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::model::{Config, LoadedPlugin};
use crate::plugin_control_runtime::test_support::*;
use crate::plugin_control_runtime::{format_plugin_control_mac, parse_plugin_control_mac, PluginControlManager};

/// The worker's filters_pppoe_frames case, on the host's filter.
#[test]
fn frame_filters_follow_go() {
    let mut frame = vec![0u8; 20];
    frame[12] = 0x88;
    frame[13] = 0x63;
    frame[15] = 0x07;
    frame[16] = 0x12;
    frame[17] = 0x34;
    let mut req = PluginControlL2RecvRequest { ether_type: 0x8863, pppoe_code: 7, has_pppoe_code: true, pppoe_session_id: 0x1234, has_pppoe_session_id: true, ..Default::default() };
    assert!(plugin_control_l2_frame_matches_recv_filters(&req, &frame));
    req.pppoe_code = 9;
    assert!(!plugin_control_l2_frame_matches_recv_filters(&req, &frame));
    req.has_pppoe_code = false;
    req.dst_mac = [1; 6];
    req.has_dst_mac = true;
    assert!(!plugin_control_l2_frame_matches_recv_filters(&req, &frame));
    req.has_dst_mac = false;
    req.ether_type = 0x0800;
    assert!(!plugin_control_l2_frame_matches_recv_filters(&req, &frame), "PPPoE filters need a PPPoE ethertype");
    assert!(!plugin_control_l2_frame_matches_recv_filters(&req, &frame[..13]));
    assert_eq!(htons(0x8863), 0x6388);
}

type RecvFunc = Box<dyn Fn(&PluginControlL2RecvRequest) -> Result<PluginControlL2Frame> + Send + Sync>;

/// Go `pluginControlL2TransportTest`.
#[derive(Default)]
struct L2TestTransport {
    sends: Mutex<Vec<PluginControlL2SendRequest>>,
    exchanges: Mutex<Vec<PluginControlL2ExchangeRequest>>,
    recv_frame: PluginControlL2Frame,
    recv_timeout: bool,
    recv_func: Option<RecvFunc>,
}

impl L2TestTransport {
    fn frame_for(&self, interface: &str, ether_type: u16) -> PluginControlL2Frame {
        let mut frame = self.recv_frame.clone();
        if frame.interface.is_empty() {
            frame.interface = interface.to_string();
        }
        if frame.ether_type == 0 {
            frame.ether_type = ether_type;
        }
        frame
    }

    fn many(&self, interface: &str, ether_type: u16) -> Vec<PluginControlL2Frame> {
        if self.recv_timeout || self.recv_frame.payload.is_empty() {
            return Vec::new();
        }
        vec![self.frame_for(interface, ether_type)]
    }
}

impl PluginControlL2Transport for L2TestTransport {
    fn send(&self, req: &PluginControlL2SendRequest) -> Result<()> {
        self.sends.lock().unwrap().push(req.clone());
        Ok(())
    }

    fn recv(&self, req: &PluginControlL2RecvRequest) -> Result<PluginControlL2Frame> {
        if let Some(recv) = &self.recv_func {
            return recv(req);
        }
        if self.recv_timeout {
            return Err(anyhow::Error::new(PluginControlL2Timeout));
        }
        Ok(self.frame_for(&req.interface, req.ether_type))
    }

    fn recv_many(&self, req: &PluginControlL2RecvManyRequest) -> Result<Vec<PluginControlL2Frame>> {
        Ok(self.many(&req.recv.interface, req.recv.ether_type))
    }

    fn exchange(&self, req: &PluginControlL2ExchangeRequest) -> Result<PluginControlL2Frame> {
        self.exchanges.lock().unwrap().push(req.clone());
        if self.recv_timeout {
            return Err(anyhow::Error::new(PluginControlL2Timeout));
        }
        Ok(self.frame_for(&req.recv.interface, req.recv.ether_type))
    }

    fn exchange_many(&self, req: &PluginControlL2ExchangeManyRequest) -> Result<Vec<PluginControlL2Frame>> {
        self.exchanges.lock().unwrap().push(PluginControlL2ExchangeRequest { send: req.send.clone(), recv: req.recv.recv.clone() });
        Ok(self.many(&req.recv.recv.interface, req.recv.recv.ether_type))
    }
}

fn mac(text: &str) -> [u8; 6] {
    parse_plugin_control_mac(text).unwrap()
}

fn frame(ether_type: u16, payload: &[u8]) -> PluginControlL2Frame {
    PluginControlL2Frame {
        interface: "eth0".into(),
        if_index: 7,
        ether_type,
        dst_mac: mac("02:00:00:00:00:01"),
        src_mac: mac("02:00:00:00:00:02"),
        payload: payload.to_vec(),
        frame: vec![0xff, 0xee],
        ..Default::default()
    }
}

const L2_MANIFEST: &str = r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply"
  }],
  "control": {
    "main": "control.js",
    "permissions": ["kv", "net.l2"],
    "net_access": [{
      "interfaces": ["eth*"],
      "operations": ["l2"]
    }]
  }
}"#;

struct L2Runtime {
    _dir: TempDir,
    db: TestDb,
    rt: Arc<PluginControlManager>,
    plugin: LoadedPlugin,
}

impl L2Runtime {
    fn new(manifest: &str, script: &str, transport: Arc<dyn PluginControlL2Transport>) -> L2Runtime {
        let dir = TempDir::new();
        write_test_plugin(&dir.0, "control_plugin", manifest);
        write_plugin_control_script(&dir.0, "control_plugin", script);
        let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
        let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
        let db = open_test_db();
        let rt = new_test_runtime(&db, &cfg);
        *rt.ext.l2_transport.lock() = Some(transport);
        L2Runtime { _dir: dir, db, rt, plugin }
    }

    fn apply(&self) -> Result<()> {
        self.rt.apply_action(&self.plugin, &self.plugin.actions[0], b"{}")
    }

    fn kv(&self, key: &str) -> String {
        kv_data(&self.db.db, "control_plugin", key).unwrap_or_else(|| panic!("kv {key} was not written"))
    }
}

impl Drop for L2Runtime {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

/// Go TestPluginGojaControlL2APIUsesHostTransport.
#[test]
fn goja_control_l2_api_uses_host_transport() {
    let transport = Arc::new(L2TestTransport { recv_frame: frame(0x8863, &[0x11, 0x22]), ..Default::default() });
    let run = L2Runtime::new(
        L2_MANIFEST,
        r#"
exports.onAction = function () {
  net.l2.send({
    interface: 'eth0',
    ethertype: '0x8863',
    dst_mac: 'ff:ff:ff:ff:ff:ff',
    src_mac: '02:00:00:00:00:01',
    payload: '01020304'
  });
  var frame = net.l2.recv({
    interface: 'eth0',
    ethertype: '0x8863',
    timeout_ms: 20,
    max_bytes: 256
  });
  kv.set('l2_result', {
    src: frame.src_mac,
    dst: frame.dst_mac,
    ethertype: frame.ethertype,
    payload: frame.payload_hex
  });
};
"#,
        transport.clone(),
    );
    run.apply().unwrap();
    let sends = transport.sends.lock().unwrap().clone();
    assert_eq!(sends.len(), 1, "l2 sends = {sends:?}");
    assert!(sends[0].interface == "eth0" && sends[0].ether_type == 0x8863 && sends[0].has_src_mac, "send request = {:?}", sends[0]);
    assert_eq!(format_plugin_control_mac(&sends[0].dst_mac), "ff:ff:ff:ff:ff:ff");
    assert_eq!(sends[0].payload, [1, 2, 3, 4]);
    let record = run.kv("l2_result");
    for want in [r#""src":"02:00:00:00:00:02""#, r#""dst":"02:00:00:00:00:01""#, r#""ethertype":"0x8863""#, r#""payload":"1122""#] {
        assert!(record.contains(want), "l2_result data = {record}, want {want}");
    }
}

/// Go TestPluginGojaControlL2ExchangeUsesHostTransport.
#[test]
fn goja_control_l2_exchange_uses_host_transport() {
    let transport = Arc::new(L2TestTransport { recv_frame: frame(0x8864, &[0x07, 0x19]), ..Default::default() });
    let run = L2Runtime::new(
        L2_MANIFEST,
        r#"
exports.onAction = function () {
  var frame = net.l2.exchange({
    interface: 'eth0',
    ethertype: '0x8863',
    recv_ethertype: '0x8864',
    dst_mac: 'ff:ff:ff:ff:ff:ff',
    payload: '0109'
  });
  kv.set('exchange_result', {
    src: frame.src_mac,
    payload: frame.payload_hex
  });
  var frames = net.l2.exchangeMany({
    interface: 'eth0',
    ethertype: '0x8863',
    recv_ethertype: '0x8864',
    dst_mac: 'ff:ff:ff:ff:ff:ff',
    payload: '01a7',
    max_frames: 4,
    idle_timeout_ms: 5
  });
  kv.set('exchange_many_result', {
    count: frames.length,
    ethertype: frames[0].ethertype
  });
};
"#,
        transport.clone(),
    );
    run.apply().unwrap();
    let exchanges = transport.exchanges.lock().unwrap().clone();
    assert_eq!(exchanges.len(), 2, "l2 exchanges = {exchanges:?}");
    let exchange = &exchanges[0];
    assert!(
        exchange.send.interface == "eth0" && exchange.send.ether_type == 0x8863 && exchange.recv.ether_type == 0x8864 && exchange.recv.timeout > Duration::ZERO,
        "exchange request = {exchange:?}"
    );
    let record = run.kv("exchange_result");
    for want in [r#""src":"02:00:00:00:00:02""#, r#""payload":"0719""#] {
        assert!(record.contains(want), "exchange_result data = {record}, want {want}");
    }
    assert!(exchanges[1].send.ether_type == 0x8863 && exchanges[1].recv.ether_type == 0x8864, "exchangeMany request = {:?}", exchanges[1]);
    let record = run.kv("exchange_many_result");
    for want in [r#""count":1"#, r#""ethertype":"0x8864""#] {
        assert!(record.contains(want), "exchange_many_result data = {record}, want {want}");
    }
}

/// Go `pluginControlMapControllerTest` (the put calls only).
#[derive(Default)]
struct MapPutRecorder {
    calls: Mutex<Vec<String>>,
}

impl crate::plugin_ebpf_maps::PluginEBPFMapController for MapPutRecorder {
    fn get_plugin_map_value(&self, _: &str, _: &str, _: &str, _: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![0; 8])
    }
    fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let hex = |data: &[u8]| data.iter().map(|b| format!("{b:02x}")).collect::<String>();
        self.calls.lock().unwrap().push(format!("put:{plugin_id}:{object_id}:{map_name}:{}:{}", hex(key), hex(value)));
        Ok(())
    }
    fn delete_plugin_map_value(&self, _: &str, _: &str, _: &str, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn clear_plugin_map(&self, _: &str, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

/// Go TestPluginGojaControlStateMachinePrimitives: secret, L2, crypto,
/// map and timer primitives of one PPPoE-like dial step.
#[test]
fn goja_control_state_machine_primitives() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "stateful_l2_plugin",
        r#"{
  "api_version": "v1",
  "id": "stateful_l2_plugin",
  "name": "Stateful L2 Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{
    "id": "dial",
    "runtime_update": "runtime_apply"
  }],
  "control": {
    "main": "control.js",
    "permissions": ["crypto", "ebpf.map_write", "kv", "net.l2", "secret", "timer"],
    "net_access": [{
      "interfaces": ["eth*"],
      "operations": ["l2"]
    }]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "stateful_l2_plugin",
        r#"
exports.onAction = function (ctx) {
  secret.set('password', ctx.payload.password);
  var reply = net.l2.exchange({
    interface: ctx.payload.interface,
    ethertype: '0x88b5',
    dst_mac: 'ff:ff:ff:ff:ff:ff',
    payload: '01020304',
    timeout_ms: 50,
    max_bytes: 512
  });
  if (reply === null) {
    kv.set('control_state', {phase: 'retry'});
    timer.setTimeout('retry', 100, {attempt: 2});
    return;
  }
  var password = secret.get('password');
  var chap = crypto.md5([1], password, {hex: '01020304'});
  ebpf.mapPut('sessions', '00000010', '00000020');
  timer.setInterval('keepalive', 1000, {session: 16});
  kv.set('control_state', {
    phase: 'ready',
    peer: reply.src_mac,
    chap_len: chap.length
  });
};
"#,
    );
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let plugin = load_test_plugin_by_id(&cfg, "stateful_l2_plugin");
    let db = open_test_db();
    let controller = Arc::new(MapPutRecorder::default());
    let rt = crate::plugin_control_runtime::new_plugin_control_manager(
        Some(db.db.clone()),
        Some(cfg.clone()),
        crate::plugin_control_runtime::PluginControlControllers { map: Some(controller.clone()), ..Default::default() },
    )
    .unwrap();
    let transport = Arc::new(L2TestTransport { recv_frame: frame(0x88b5, &[0x05, 0x06, 0x07, 0x08]), ..Default::default() });
    *rt.ext.l2_transport.lock() = Some(transport);
    rt.apply_action(&plugin, &plugin.actions[0], br#"{"interface":"eth0","password":"secret"}"#).unwrap();
    let record = kv_data(&db, "stateful_l2_plugin", "control_state").expect("control_state");
    for want in [r#""phase":"ready""#, r#""peer":"02:00:00:00:00:02""#, r#""chap_len":32"#] {
        assert!(record.contains(want), "control_state data = {record}, want {want}");
    }
    assert_eq!(*controller.calls.lock().unwrap(), vec!["put:stateful_l2_plugin::sessions:00000010:00000020".to_string()]);
    let timers = rt.plugin_timer_list("stateful_l2_plugin");
    let veer_gocompat::json::GoValue::Array(timers) = timers else { panic!("timers = {timers:?}") };
    assert_eq!(timers.len(), 1, "timers = {timers:?}");
    let veer_gocompat::json::GoValue::Object(timer) = &timers[0] else { panic!("timer = {:?}", timers[0]) };
    assert_eq!(timer.get("name"), Some(&veer_gocompat::json::GoValue::String("keepalive".into())));
    assert_eq!(timer.get("kind"), Some(&veer_gocompat::json::GoValue::String(crate::plugin_control_runtime::PLUGIN_CONTROL_TIMER_KIND_INTERVAL.into())));
    // The password is stored as one envelope, never in the clear.
    let stored = veer_store::get_plugin_record(&db.db, "stateful_l2_plugin", crate::plugin_control_runtime::PLUGIN_CONTROL_SECRET_RESOURCE_ID, "password").expect("secret record");
    assert!(stored.data_json.contains("$veer_secret") && !stored.data_json.contains("\"secret\""), "stored secret = {}", stored.data_json);
    rt.close_runtime().unwrap();
}

/// Go TestPluginGojaControlL2RecvTimeoutReturnsNull.
#[test]
fn goja_control_l2_recv_timeout_returns_null() {
    let transport = Arc::new(L2TestTransport { recv_timeout: true, ..Default::default() });
    let run = L2Runtime::new(
        L2_MANIFEST,
        "\nexports.onAction = function () {\n  var frame = net.l2.recv({interface: 'eth0', ethertype: '0x8863', timeout_ms: 20});\n  kv.set('l2_timeout', {timeout: frame === null});\n};\n",
        transport,
    );
    run.apply().unwrap();
    assert!(run.kv("l2_timeout").contains(r#""timeout":true"#));
}

/// Go TestPluginGojaControlRejectsUndeclaredL2NetAccess.
#[test]
fn goja_control_rejects_undeclared_l2_net_access() {
    let run = L2Runtime::new(
        &L2_MANIFEST.replace(r#""permissions": ["kv", "net.l2"]"#, r#""permissions": ["net.l2"]"#),
        "\nexports.onAction = function () {\n  net.l2.send({interface: 'vmbr0', ethertype: '0x8863', dst_mac: 'ff:ff:ff:ff:ff:ff'});\n};\n",
        Arc::new(L2TestTransport::default()),
    );
    let err = run.apply().unwrap_err();
    assert!(format!("{err:#}").contains("net_access operation l2 on interface vmbr0 is not declared"), "{err:#}");
}

/// Go TestPluginGojaControlRejectsMissingL2Permission.
#[test]
fn goja_control_rejects_missing_l2_permission() {
    let manifest = r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply"
  }],
  "control": {
    "main": "control.js",
    "permissions": ["kv"]
  }
}"#;
    let run = L2Runtime::new(
        manifest,
        "\nexports.onAction = function () {\n  net.l2.send({interface: 'eth0', ethertype: '0x8863', dst_mac: 'ff:ff:ff:ff:ff:ff'});\n};\n",
        new_plugin_control_l2_transport(),
    );
    let err = run.apply().unwrap_err();
    assert!(format!("{err:#}").contains("permission net.l2 is required"), "{err:#}");
}

/// A receive that blocks until `release` gets a message, after telling
/// `entered`.
fn blocking_recv(entered: std::sync::mpsc::Sender<()>, release: Arc<(Mutex<bool>, std::sync::Condvar)>) -> RecvFunc {
    let entered = Mutex::new(entered);
    Box::new(move |req| {
        let _ = entered.lock().unwrap().send(());
        let (released, cond) = &*release;
        let mut done = released.lock().unwrap();
        while !*done {
            done = cond.wait(done).unwrap();
        }
        Ok(PluginControlL2Frame { interface: req.interface.clone(), if_index: 7, ether_type: req.ether_type, dst_mac: mac("02:00:00:00:00:01"), src_mac: mac("02:00:00:00:00:02"), payload: vec![1], ..Default::default() })
    })
}

fn release(gate: &Arc<(Mutex<bool>, std::sync::Condvar)>) {
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
}

/// Go TestPluginGojaWorkerDispatchDoesNotBlockControlAction.
#[test]
fn goja_worker_dispatch_does_not_block_control_action() {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let transport = Arc::new(L2TestTransport { recv_func: Some(blocking_recv(entered_tx, gate.clone())), ..Default::default() });
    let run = L2Runtime::new(
        &L2_MANIFEST.replace(r#""permissions": ["kv", "net.l2"]"#, r#""permissions": ["kv", "net.l2", "worker"]"#),
        r#"
exports.onAction = function () {
  worker.dispatch('slow', 'onWorker', {});
  kv.set('after_dispatch', {value: true});
};
exports.onWorker = function () {
  net.l2.recv({
    interface: 'eth0',
    ethertype: '0x8863',
    timeout_ms: 1000,
    max_bytes: 64
  });
  kv.set('worker_done', {value: true});
};
"#,
        transport,
    );
    struct Release(Arc<(Mutex<bool>, std::sync::Condvar)>);
    impl Drop for Release {
        fn drop(&mut self) {
            release(&self.0);
        }
    }
    let _release = Release(gate.clone());
    run.apply().unwrap();
    run.kv("after_dispatch");
    entered_rx.recv_timeout(Duration::from_secs(2)).expect("the worker did not enter the blocking recv");
    release(&gate);
    wait_for_plugin_record_for_test(&run.db.db, "control_plugin", crate::plugin_control_runtime::PLUGIN_CONTROL_KV_RESOURCE_ID, "worker_done", Duration::from_secs(2));
}

/// Go TestPluginGojaControlSerializesSamePluginActions.
#[test]
fn goja_control_serializes_same_plugin_actions() {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let transport = Arc::new(L2TestTransport { recv_func: Some(blocking_recv(entered_tx, gate.clone())), ..Default::default() });
    let run = Arc::new(L2Runtime::new(
        L2_MANIFEST,
        r#"
exports.onAction = function () {
  var current = kv.get('counter');
  var value = current && current.data && current.data.value ? Number(current.data.value) : 0;
  net.l2.recv({
    interface: 'eth0',
    ethertype: '0x8863',
    timeout_ms: 1000,
    max_bytes: 64
  });
  kv.set('counter', {value: value + 1});
};
"#,
        transport,
    ));
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let start = |done: std::sync::mpsc::Sender<std::result::Result<(), String>>| {
        let run = run.clone();
        std::thread::spawn(move || done.send(run.apply().map_err(|err| format!("{err:#}"))).unwrap());
    };
    start(done_tx.clone());
    if entered_rx.recv_timeout(Duration::from_secs(2)).is_err() {
        release(&gate);
        panic!("the first ApplyPluginAction did not enter its blocking recv: {:?}", done_rx.try_recv());
    }
    start(done_tx);
    std::thread::sleep(Duration::from_millis(50));
    release(&gate);
    for i in 0..2 {
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_else(|_| panic!("ApplyPluginAction({i}) timed out")).unwrap();
    }
    assert!(run.kv("counter").contains(r#""value":2"#), "counter = {}, want the serialized value 2", run.kv("counter"));
}
