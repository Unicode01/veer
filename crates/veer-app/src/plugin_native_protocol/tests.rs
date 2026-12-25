use super::pipe::plugin_native_pipe;
use super::*;

fn reader_over(bytes: &[u8], max: usize) -> PluginNativeFrameReader {
    let (host, worker) = plugin_native_pipe();
    worker.write_all(bytes).unwrap();
    worker.close();
    PluginNativeFrameReader::new(host, max)
}

#[test]
fn frames_round_trip_like_the_worker() {
    let frame = PluginNativeFrame {
        frame_type: PLUGIN_NATIVE_FRAME_MSG,
        flags: 0,
        instance: 7,
        id: 42,
        reference: 9,
        status: -3,
        name: b"onAction".to_vec(),
        payload: br#"{"a":1}"#.to_vec(),
    };
    let bytes = encode_plugin_native_frame(&frame);
    // sdk/native/worker/src/frame.rs encode(MSG, 7, 42, 9, -3, b"onAction", b"{\"a\":1}").
    assert_eq!(&bytes[..4], &((32 + 8 + 7) as u32).to_le_bytes());
    assert_eq!(bytes[4], PLUGIN_NATIVE_FRAME_MSG);
    assert_eq!(&bytes[4 + 24..4 + 28], &(-3i32).to_le_bytes());
    let mut reader = reader_over(&bytes, 1 << 20);
    assert_eq!(reader.read().unwrap(), frame);
    let err = reader.read().unwrap_err();
    assert!(plugin_native_end_of_stream(&err), "{err}");
}

#[test]
fn reader_rejects_bad_lengths_and_names() {
    let mut bytes = encode_plugin_native_frame(&PluginNativeFrame { frame_type: 4, name: b"ab".to_vec(), ..Default::default() });
    bytes[4 + 28] = 200;
    assert_eq!(reader_over(&bytes, 1 << 20).read().unwrap_err().to_string(), "plugin worker frame name exceeds frame");
    let short = 31u32.to_le_bytes().iter().copied().chain([0u8; 32]).collect::<Vec<_>>();
    assert_eq!(reader_over(&short, 1 << 20).read().unwrap_err().to_string(), "plugin worker frame length 31 is out of range");
    let big = encode_plugin_native_frame(&PluginNativeFrame { payload: vec![1; 100], ..Default::default() });
    assert_eq!(reader_over(&big, 64).read().unwrap_err().to_string(), "plugin worker frame length 132 is out of range");
    // A header cut short is Go's io.ErrUnexpectedEOF; nothing at all is io.EOF.
    assert_eq!(reader_over(&big[..10], 1 << 20).read().unwrap_err().to_string(), "unexpected EOF");
    assert_eq!(reader_over(&big[..36], 1 << 20).read().unwrap_err().to_string(), "EOF");
    assert_eq!(reader_over(&big[..40], 1 << 20).read().unwrap_err().to_string(), "unexpected EOF");
}

#[test]
fn reader_honours_the_deadline() {
    let (host, _worker) = plugin_native_pipe();
    let mut reader = PluginNativeFrameReader::new(host, 1 << 20);
    reader.deadline = Some(Instant::now() + std::time::Duration::from_millis(30));
    let err = reader.read().unwrap_err();
    assert!(plugin_native_deadline_exceeded(&err), "{err}");
}

#[test]
fn large_frames_bypass_the_buffer() {
    let frame = PluginNativeFrame { frame_type: 5, payload: vec![7; 200 << 10], ..Default::default() };
    let mut reader = reader_over(&encode_plugin_native_frame(&frame), 1 << 20);
    assert_eq!(reader.read().unwrap(), frame);
}

#[test]
fn message_kinds() {
    for (kind, want) in [
        ("reconcile", 1),
        ("deactivate", 2),
        ("event", 3),
        ("socket", 3),
        ("worker", 3),
        ("timer", 4),
        ("action", 5),
        ("resource_apply", 6),
        ("resource_migrate", 7),
        ("ebpf_state_migrate", 8),
        ("upgrade_snapshot", 9),
        ("upgrade_restore", 10),
        ("wake", 11),
        ("register", 1),
        ("", 1),
    ] {
        assert_eq!(plugin_native_message_kind(kind), want, "{kind}");
    }
}

/// Frames come out as they went in, however the stream is cut, and a
/// damaged stream ends the reading without a frame nobody sent room for.
#[test]
fn random_frames() {
    const MAX: usize = 4 << 10;
    veer_plugin::testing::fuzz::run("plugin_native_frames", 5_000, |fuzz| {
        let frames: Vec<PluginNativeFrame> = (0..1 + fuzz.below(4))
            .map(|_| PluginNativeFrame {
                frame_type: fuzz.below(12) as u8,
                flags: fuzz.below(3) as u8,
                instance: fuzz.number() as u32,
                id: fuzz.number(),
                reference: fuzz.number(),
                status: fuzz.number() as i32,
                name: fuzz.bytes(40),
                payload: fuzz.bytes(600),
            })
            .collect();
        let stream: Vec<u8> = frames.iter().flat_map(encode_plugin_native_frame).collect();
        let (host, worker) = plugin_native_pipe();
        let mut reader = PluginNativeFrameReader::new(host, MAX);
        for piece in fuzz.pieces(&stream) {
            worker.write_all(piece).unwrap();
        }
        worker.close();
        for frame in &frames {
            assert_eq!(&reader.read().unwrap(), frame);
        }
        assert!(plugin_native_end_of_stream(&reader.read().unwrap_err()));

        let damaged = fuzz.damaged(&stream);
        let mut reader = reader_over(&damaged, MAX);
        let mut read = 0;
        while let Ok(frame) = reader.read() {
            read += 4 + PLUGIN_NATIVE_FRAME_HEADER_LEN + frame.name.len() + frame.payload.len();
            assert!(read <= damaged.len());
        }
    });
}
