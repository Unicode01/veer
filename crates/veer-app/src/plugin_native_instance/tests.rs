//! Port of plugin_native_oversized_reply_test.go and checks of the
//! exchange rules on an in-memory connection (Go's net.Pipe).

use super::*;
use crate::plugin_native_protocol::pipe::plugin_native_pipe;

/// The worker side of a pipe: reads frames, writes frames.
struct FakeWorker {
    conn: Arc<dyn PluginNativeConn>,
    reader: PluginNativeFrameReader,
}

impl FakeWorker {
    fn new(conn: Arc<dyn PluginNativeConn>) -> FakeWorker {
        FakeWorker { conn: conn.clone(), reader: PluginNativeFrameReader::new(conn, PLUGIN_NATIVE_MAX_HOST_FRAME_BYTES) }
    }

    fn read(&mut self) -> PluginNativeFrame {
        self.reader.read().expect("worker read")
    }

    fn send(&self, frame: PluginNativeFrame) {
        self.conn.write_all(&encode_plugin_native_frame(&frame)).expect("worker write");
    }
}

/// Go TestNativeExchangeFailsAnOversizedHostResultAndKeepsServing: a host
/// call result too large for one message used to fail the exchange while
/// the worker kept waiting for the reply, so it refused every later
/// message as nested until it restarted.
#[test]
fn native_exchange_fails_an_oversized_host_result_and_keeps_serving() {
    let (host, worker) = plugin_native_pipe();
    let instance = PluginNativeInstance::for_connection(7, "oversized", host);
    let (tx, rx) = std::sync::mpsc::channel::<(i32, Vec<u8>)>();
    let worker_thread = std::thread::spawn(move || {
        let mut worker = FakeWorker::new(worker);
        for round in 0..2u64 {
            let msg = worker.read();
            assert_eq!(msg.frame_type, PLUGIN_NATIVE_FRAME_MSG);
            worker.send(PluginNativeFrame {
                frame_type: PLUGIN_NATIVE_FRAME_CALL,
                instance: msg.instance,
                id: 100 + round,
                reference: msg.id,
                name: b"blob.get".to_vec(),
                ..Default::default()
            });
            let reply = worker.read();
            assert!(reply.frame_type == PLUGIN_NATIVE_FRAME_CALL_REPLY && reply.reference == 100 + round, "{reply:?}");
            tx.send((reply.status, reply.payload)).unwrap();
            worker.send(PluginNativeFrame {
                frame_type: PLUGIN_NATIVE_FRAME_RESULT,
                instance: msg.instance,
                reference: msg.id,
                status: PLUGIN_NATIVE_STATUS_OK,
                ..Default::default()
            });
        }
    });
    let huge = vec![b'x'; PLUGIN_NATIVE_MAX_HOST_FRAME_BYTES];
    let deadline = Some(Instant::now() + Duration::from_secs(30));
    let mut calls = |_: &str, _: &[u8]| (PLUGIN_NATIVE_STATUS_OK, huge.clone());
    let (status, _) = instance.exchange(1, "onAction", b"", &mut calls, deadline).unwrap();
    assert_eq!(status, PLUGIN_NATIVE_STATUS_OK);
    let (status, payload) = rx.recv().unwrap();
    assert_eq!(status, PLUGIN_NATIVE_STATUS_ERROR);
    assert!(String::from_utf8_lossy(&payload).contains("more than one plugin message carries"), "{}", String::from_utf8_lossy(&payload));

    let mut small = |_: &str, _: &[u8]| (PLUGIN_NATIVE_STATUS_OK, br#"{"ok":true}"#.to_vec());
    let (status, _) = instance.exchange(1, "onAction", b"", &mut small, deadline).unwrap();
    assert_eq!(status, PLUGIN_NATIVE_STATUS_OK);
    let (status, payload) = rx.recv().unwrap();
    assert_eq!((status, payload.as_slice()), (PLUGIN_NATIVE_STATUS_OK, br#"{"ok":true}"#.as_slice()));
    worker_thread.join().unwrap();
}

/// A CALL that belongs to another message is refused; frames of the
/// wrong kind end the exchange; the MSG carries the deadline in Unix ms.
#[test]
fn native_exchange_rules() {
    let (host, worker) = plugin_native_pipe();
    let instance = PluginNativeInstance::for_connection(3, "rules", host);
    let worker_thread = std::thread::spawn(move || {
        let mut worker = FakeWorker::new(worker);
        let msg = worker.read();
        let now_ms = GoTime::now().unix_milli() as u64;
        assert!(msg.reference > now_ms && msg.reference <= now_ms + 31_000, "deadline {} vs now {now_ms}", msg.reference);
        assert_eq!((msg.status, msg.name.as_slice(), msg.payload.as_slice()), (5, b"onAction".as_slice(), b"{}".as_slice()));
        worker.send(PluginNativeFrame { frame_type: PLUGIN_NATIVE_FRAME_CALL, instance: 3, id: 1, reference: msg.id + 9, name: b"kv.get".to_vec(), ..Default::default() });
        let refused = worker.read();
        assert_eq!((refused.frame_type, refused.reference, refused.status), (PLUGIN_NATIVE_FRAME_CALL_REPLY, 1, PLUGIN_NATIVE_STATUS_PERM));
        assert_eq!(refused.payload, b"host call does not belong to the running handler");
        // A RESULT for another message is ignored.
        worker.send(PluginNativeFrame { frame_type: PLUGIN_NATIVE_FRAME_RESULT, reference: msg.id + 1, status: 9, ..Default::default() });
        worker.send(PluginNativeFrame { frame_type: PLUGIN_NATIVE_FRAME_RESULT, reference: msg.id, status: PLUGIN_NATIVE_STATUS_UNHANDLED, payload: b"x".to_vec(), ..Default::default() });
        let second = worker.read();
        worker.send(PluginNativeFrame { frame_type: PLUGIN_NATIVE_FRAME_LOADED, reference: second.id, ..Default::default() });
    });
    let mut no_calls = |_: &str, _: &[u8]| -> (i32, Vec<u8>) { panic!("no call belongs to this message") };
    let deadline = Some(Instant::now() + Duration::from_secs(30));
    assert_eq!(instance.exchange(5, "onAction", b"{}", &mut no_calls, deadline).unwrap(), (PLUGIN_NATIVE_STATUS_UNHANDLED, b"x".to_vec()));
    let err = instance.exchange(5, "onAction", b"{}", &mut no_calls, deadline).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin process exited: native plugin rules sent unexpected frame type 3");
    assert!(crate::plugin_host_runtime::plugin_host_fatal_error(&err));
    worker_thread.join().unwrap();
}

/// A handler past its deadline fails the exchange as a timeout.
#[test]
fn native_exchange_times_out() {
    let (host, _worker) = plugin_native_pipe();
    let instance = PluginNativeInstance::for_connection(1, "slow", host);
    let mut no_calls = |_: &str, _: &[u8]| (PLUGIN_NATIVE_STATUS_OK, Vec::new());
    let err = instance.exchange(5, "onAction", b"", &mut no_calls, Some(Instant::now() + Duration::from_millis(50))).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin process exited: native plugin slow handler onAction timed out");
    instance.unload(Instant::now());
    let err = instance.exchange(5, "onAction", b"", &mut no_calls, None).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin process exited: native plugin slow instance is closed");
}

/// The LOAD config is Go's `json.Marshal(map[string]any{...})`.
#[test]
fn load_config_matches_go() {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "native_echo".into();
    plugin.plugin_manifest__name = "Native <Echo>".into();
    plugin.plugin_manifest__version = "1.0.0".into();
    plugin.root_dir = "/x/native_echo".into();
    plugin.native_library_sha256 = "ab".into();
    // Go escapes < and > in JSON strings.
    let esc = |s: &str| s.replace('<', &format!("{}u003c", char::from(92))).replace('>', &format!("{}u003e", char::from(92)));
    let none = plugin_native_load_config(&plugin, 4, &PluginNativeInstanceHooks::default()).unwrap();
    assert_eq!(
        String::from_utf8(none).unwrap(),
        esc(
        r#"{"instance":4,"library_sha256":"ab","namespace_access":null,"net_access":null,"permissions":null,"plugin":{"id":"native_echo","name":"Native <Echo>","version":"1.0.0"},"root":"/x/native_echo","worker_methods":null}"#)
    );
    plugin.plugin_manifest__control = Some(Box::new(crate::model::PluginControl {
        permissions: vec!["kv".to_string()].into(),
        net_access: vec![crate::model::PluginNetAccess { interfaces: vec!["lo".to_string()].into(), operations: vec!["udp".to_string()].into(), ..Default::default() }].into(),
        ..Default::default()
    }));
    let hooks = PluginNativeInstanceHooks { local_methods: Some(vec!["crypto.md5".into()]), ..Default::default() };
    let full = plugin_native_load_config(&plugin, 1, &hooks).unwrap();
    assert_eq!(
        String::from_utf8(full).unwrap(),
        esc(r#"{"instance":1,"library_sha256":"ab","namespace_access":null,"net_access":[{"interfaces":["lo"],"operations":["udp"]}],"permissions":["kv"],"plugin":{"id":"native_echo","name":"Native <Echo>","version":"1.0.0"},"root":"/x/native_echo","worker_methods":["crypto.md5"]}"#)
    );
}

#[test]
fn worker_executable_honours_the_environment() {
    // VEER_PLUGIN_WORKER is process-wide; read only (the echo tests set it
    // before the run).
    match std::env::var(PLUGIN_NATIVE_WORKER_ENV) {
        Ok(path) if !path.trim().is_empty() => assert_eq!(plugin_native_worker_executable().unwrap(), path.trim()),
        _ => {
            if let Err(err) = plugin_native_worker_executable() {
                assert!(format!("{err:#}").starts_with("veer-plugin-worker is not available for "), "{err:#}");
            }
        }
    }
}

/// The descriptor a host call attaches (ebpf.mapOpen's map) reaches the
/// worker with that call's reply on the instance socket, and only with a
/// successful one.
#[cfg(target_os = "linux")]
#[test]
fn a_host_call_hands_its_descriptor_to_the_worker_with_the_reply() {
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    use rustix::net::{recvmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};

    /// One frame from the socket: (type, id, reference, status) and the
    /// descriptors that came with it.
    fn recv_frame(stream: &UnixStream, pending: &mut Vec<u8>) -> ((u8, u64, u64, i32), Vec<OwnedFd>) {
        let mut fds = Vec::new();
        loop {
            if pending.len() >= 4 {
                let length = u32::from_le_bytes(pending[0..4].try_into().unwrap()) as usize;
                if pending.len() >= 4 + length {
                    let frame: Vec<u8> = pending.drain(..4 + length).collect();
                    let id = u64::from_le_bytes(frame[12..20].try_into().unwrap());
                    let reference = u64::from_le_bytes(frame[20..28].try_into().unwrap());
                    let status = u32::from_le_bytes(frame[28..32].try_into().unwrap()) as i32;
                    return ((frame[4], id, reference, status), fds);
                }
            }
            let mut buf = [0u8; 4096];
            let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let mut iov = [std::io::IoSliceMut::new(&mut buf)];
            let got = recvmsg(stream, &mut iov, &mut control, RecvFlags::CMSG_CLOEXEC).expect("worker recvmsg");
            assert!(got.bytes > 0, "the host closed the socket");
            for message in control.drain() {
                if let RecvAncillaryMessage::ScmRights(rights) = message {
                    fds.extend(rights);
                }
            }
            pending.extend_from_slice(&buf[..got.bytes]);
        }
    }

    let (host_end, worker_end) = UnixStream::pair().unwrap();
    let host: Arc<dyn PluginNativeConn> = Arc::new(crate::plugin_native_worker_linux::PluginNativeSocket::new(host_end));
    let instance = PluginNativeInstance::for_connection(9, "fds", host);
    let worker_thread = std::thread::spawn(move || {
        let mut pending = Vec::new();
        let ((kind, msg, _, _), fds) = recv_frame(&worker_end, &mut pending);
        assert!(kind == PLUGIN_NATIVE_FRAME_MSG && fds.is_empty());
        let call = |id: u64, name: &str| {
            let frame = PluginNativeFrame { frame_type: PLUGIN_NATIVE_FRAME_CALL, instance: 9, id, reference: msg, name: name.as_bytes().to_vec(), ..Default::default() };
            (&worker_end).write_all(&encode_plugin_native_frame(&frame)).unwrap();
        };
        call(100, "ebpf.mapOpen");
        let ((kind, _, reference, status), mut fds) = recv_frame(&worker_end, &mut pending);
        assert_eq!((kind, reference, status), (PLUGIN_NATIVE_FRAME_CALL_REPLY, 100, PLUGIN_NATIVE_STATUS_OK));
        assert_eq!(fds.len(), 1, "the reply carries the descriptor");
        std::fs::File::from(fds.pop().unwrap()).write_all(b"held").unwrap();
        call(101, "ebpf.mapOpen.refused");
        let ((kind, _, reference, status), fds) = recv_frame(&worker_end, &mut pending);
        assert_eq!((kind, reference, status), (PLUGIN_NATIVE_FRAME_CALL_REPLY, 101, PLUGIN_NATIVE_STATUS_ERROR));
        assert!(fds.is_empty(), "a failed call hands over nothing");
        let result = PluginNativeFrame { frame_type: PLUGIN_NATIVE_FRAME_RESULT, instance: 9, reference: msg, status: PLUGIN_NATIVE_STATUS_OK, ..Default::default() };
        (&worker_end).write_all(&encode_plugin_native_frame(&result)).unwrap();
    });

    assert!(!native_call_reply_can_attach(), "outside a native host call nothing can be attached");
    let (read_end, write_end) = rustix::pipe::pipe().unwrap();
    let mut write_end = Some(write_end);
    let mut calls = |name: &str, _: &[u8]| {
        assert!(native_call_reply_can_attach());
        match name {
            "ebpf.mapOpen" => {
                attach_to_native_call_reply(write_end.take().expect("one descriptor"));
                (PLUGIN_NATIVE_STATUS_OK, b"{}".to_vec())
            }
            _ => {
                let (_, refused) = rustix::pipe::pipe().unwrap();
                attach_to_native_call_reply(refused);
                (PLUGIN_NATIVE_STATUS_ERROR, b"refused".to_vec())
            }
        }
    };
    let deadline = Some(Instant::now() + Duration::from_secs(30));
    let (status, _) = instance.exchange(1, "onAction", b"", &mut calls, deadline).unwrap();
    assert_eq!(status, PLUGIN_NATIVE_STATUS_OK);
    worker_thread.join().unwrap();
    assert!(!native_call_reply_can_attach());
    let mut held = String::new();
    std::fs::File::from(read_end).read_to_string(&mut held).unwrap();
    assert_eq!(held, "held", "the worker wrote through the descriptor it was handed");
}

/// Messages of a plugin to itself arrive one after the other on one thread,
/// however many it posts; one that says the same as another that waits, and
/// one too many, are left out.
#[test]
fn posts_of_an_instance_take_turns() {
    let (host, _worker) = plugin_native_pipe();
    let (delivered, seen) = std::sync::mpsc::channel();
    let gate = Arc::new(Mutex::new(()));
    let hook = {
        let gate = gate.clone();
        Arc::new(move |payload: Vec<u8>| {
            delivered.send((std::thread::current().id(), payload.clone())).unwrap();
            drop(gate.lock());
            assert!(payload != b"panics", "a hook may panic");
        })
    };
    let hooks = PluginNativeInstanceHooks { post: Some(hook), ..Default::default() };
    let entry = Arc::new(PluginNativeInstanceEntry { plugin_id: "posts".into(), hooks, conn: host, posts: Mutex::default() });
    let next = || seen.recv_timeout(Duration::from_secs(5)).unwrap();

    let closed = gate.lock();
    entry.clone().post(b"first".to_vec());
    let (thread, payload) = next();
    assert_eq!(payload, b"first");
    // The first is under way: the same message again is news.
    entry.clone().post(b"first".to_vec());
    entry.clone().post(b"panics".to_vec());
    for i in 0..10_000u32 {
        entry.clone().post(format!("{}", i % 100).into_bytes());
    }
    assert_eq!(entry.posts.lock().waiting.len(), PLUGIN_NATIVE_MAX_WAITING_POSTS);
    assert!(entry.posts.lock().dropped > 0);
    assert!(seen.try_recv().is_err());
    drop(closed);
    let mut want = vec!["first".to_string(), "panics".to_string()];
    want.extend((0..PLUGIN_NATIVE_MAX_WAITING_POSTS - 2).map(|i| i.to_string()));
    for want in want {
        assert_eq!(next(), (thread, want.into_bytes()));
    }
    // The thread ends with the last one, and the next message has another.
    let begin = Instant::now();
    while entry.posts.lock().delivering {
        assert!(begin.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
    }
    entry.clone().post(b"later".to_vec());
    assert_eq!(next().1, b"later");

    // What waits because no thread could be started goes with the next
    // message, also with one that is the same.
    let mut posts = PluginNativePosts::default();
    assert!(posts.push(b"state".to_vec()));
    assert!(!posts.push(b"state".to_vec()));
    posts.delivering = false;
    assert!(posts.push(b"state".to_vec()));
    assert_eq!(posts.waiting, [b"state"]);
}
