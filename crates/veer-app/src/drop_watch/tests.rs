use super::*;

/// What a fake kernel answers; shared with the test.
#[derive(Default)]
struct FakeKernel {
    counts: DropCounts,
    cards: Vec<CardCounters>,
    no_reasons: bool,
    no_packets: bool,
    module: bool,
    /// How often functions were looked up, and whether the watch is on.
    lookups: usize,
    watching: bool,
    broken: bool,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<FakeKernel>>);

struct FakeSource(Fake);

impl Fake {
    fn with(&self, change: impl FnOnce(&mut FakeKernel)) {
        change(&mut self.0.lock().unwrap());
    }

    fn open(&self) -> impl FnOnce() -> Result<Box<dyn DropSource>> {
        let fake = self.clone();
        move || {
            fake.with(|kernel| kernel.watching = true);
            Ok(Box::new(FakeSource(fake)) as Box<dyn DropSource>)
        }
    }
}

impl Drop for FakeSource {
    fn drop(&mut self) {
        self.0.with(|kernel| kernel.watching = false);
    }
}

impl DropSource for FakeSource {
    fn read(&self) -> Result<DropCounts> {
        let kernel = self.0 .0.lock().unwrap();
        if kernel.broken {
            return Err(anyhow!("no map"));
        }
        Ok(kernel.counts.clone())
    }

    fn has_reasons(&self) -> bool {
        !self.0 .0.lock().unwrap().no_reasons
    }

    fn has_packets(&self) -> bool {
        !self.0 .0.lock().unwrap().no_packets
    }

    fn reason_name(&self, reason: u32) -> Option<String> {
        [(2, "NOT_SPECIFIED"), (3, "NO_SOCKET"), (57, "TC_INGRESS")].into_iter().find(|(code, _)| *code == reason).map(|(_, name)| name.to_string())
    }

    fn module_loaded(&self) -> bool {
        self.0 .0.lock().unwrap().module
    }

    fn cards(&self) -> Vec<CardCounters> {
        self.0 .0.lock().unwrap().cards.clone()
    }

    fn functions(&self, locations: &BTreeSet<u64>) -> HashMap<u64, String> {
        self.0.with(|kernel| kernel.lookups += 1);
        kernel_functions(
            "0000000000001000 T tcp_v4_rcv\n0000000000002000 t skb_do_redirect\n0000000000003000 T sch_handle_ingress\n0000000000003800 t skb_release_data\n0000000000004000 T end\n".as_bytes(),
            &locations.iter().copied().filter(|at| *at < 0x4000).collect(),
        )
    }
}

fn entry(location: u64, reason: u32, if_index: u32, packets: u64) -> DropCount {
    DropCount {
        location,
        reason,
        if_index,
        protocol: 0x0800,
        transport: 6,
        packets,
        bytes: packets * 60,
        example: DropExample {
            addresses: Some(("192.0.2.1".parse().unwrap(), "198.51.100.7".parse().unwrap())),
            source_port: 40000,
            destination_port: 23,
            length: 60,
        },
    }
}

fn card(if_index: u32, name: &str, rx_missed: u64) -> CardCounters {
    CardCounters { if_index, name: name.into(), rx_missed, ..Default::default() }
}

#[test]
fn a_report_joins_the_places_of_a_function_and_names_what_it_can() {
    let fake = Fake::default();
    fake.with(|kernel| {
        kernel.counts = DropCounts {
            entries: vec![entry(0x1010, 3, 2, 5), entry(0x1200, 3, 2, 6), entry(0x9000, 65537, 7, 40), entry(0x2010, 2, 2, 100)],
            other_namespaces: 8,
            not_packets: 9,
            not_recorded: 1,
        };
        kernel.cards = vec![card(2, "wan0", 10), card(3, "lan0", 4)];
    });
    let watch = DropWatch::default();
    assert_eq!(watch.view(), json!({ "state": "idle" }));
    watch.start_with(60, fake.open()).unwrap();
    fake.with(|kernel| kernel.cards[0].rx_missed = 25);
    let view = watch.stop();
    assert_eq!((view["state"].as_str(), view["seconds"].as_u64()), (Some("finished"), Some(60)));
    assert_eq!((view["packets"].as_u64(), view["bytes"].as_u64()), (Some(151), Some(151 * 60)));
    assert_eq!((view["other_namespaces"].as_u64(), view["not_recorded"].as_u64(), view["handed_over"].as_u64()), (Some(8), Some(1), Some(0)));
    assert_eq!(view["cards"], json!([{ "interface": "wan0", "ifindex": 2, "rx_missed": 15, "rx_errors": 0, "tx_errors": 0 }]));
    let entries = view["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    // Without the module a redirect to nowhere is a drop like any other.
    assert_eq!((entries[0]["function"].as_str(), entries[0]["packets"].as_u64()), (Some("skb_do_redirect"), Some(100)));
    // Neither the function, the reason nor the interface has a name.
    assert_eq!(
        (entries[1]["function"].as_str(), entries[1]["reason"].as_str(), entries[1]["reason_code"].as_u64(), entries[1]["interface"].as_str()),
        (Some(""), Some(""), Some(65537), Some(""))
    );
    assert_eq!(
        entries[2],
        json!({
            "function": "tcp_v4_rcv", "reason": "NO_SOCKET", "reason_code": 3, "interface": "wan0", "ifindex": 2,
            "protocol": "IPv4", "transport": "TCP", "packets": 11, "bytes": 660,
            "example": { "source": "192.0.2.1", "source_port": 40000, "destination": "198.51.100.7", "destination_port": 23, "length": 60 },
        })
    );
    assert!(!fake.0.lock().unwrap().watching, "a finished watch leaves nothing in the kernel");
    assert!(!view.to_string().contains(&0x9000.to_string()), "kernel addresses stay in the daemon: {view}");
}

#[test]
fn packets_given_to_the_module_are_not_drops() {
    let fake = Fake::default();
    fake.with(|kernel| {
        kernel.module = true;
        // The last one: parts of the large ones among the thousand.
        kernel.counts.entries = vec![entry(0x2010, 2, 2, 1000), entry(0x3010, 57, 2, 4), entry(0x3810, 2, 2, 46)];
    });
    let watch = DropWatch::default();
    let view = watch.start_with(5, fake.open()).unwrap();
    assert_eq!((view["state"].as_str(), view["packets"].as_u64(), view["handed_over"].as_u64()), (Some("running"), Some(4), Some(1000)));
    assert_eq!(view["entries"].as_array().unwrap().len(), 1);
    watch.stop();
}

#[test]
fn an_older_kernel_gives_what_it_has() {
    let fake = Fake::default();
    fake.with(|kernel| {
        (kernel.no_reasons, kernel.no_packets) = (true, true);
        kernel.counts.entries = vec![DropCount { protocol: 0, transport: 0, ..entry(0x1010, 0, 0, 3) }];
    });
    let watch = DropWatch::default();
    let view = watch.start_with(5, fake.open()).unwrap();
    assert_eq!((view["has_reasons"].as_bool(), view["has_packets"].as_bool()), (Some(false), Some(false)));
    let entry = &view["entries"][0];
    assert_eq!((entry["function"].as_str(), entry["protocol"].as_str(), entry["packets"].as_u64()), (Some("tcp_v4_rcv"), Some(""), Some(3)));
    assert!(entry.get("reason").is_none() && entry.get("example").is_none());
    watch.stop();
}

#[test]
fn one_watch_at_a_time_and_it_ends_in_time() {
    let fake = Fake::default();
    fake.with(|kernel| kernel.counts.entries = vec![entry(0x1010, 3, 2, 1)]);
    let watch = DropWatch::default();
    for seconds in [0, DROP_WATCH_MAX_SECONDS + 1] {
        let err = watch.start_with(seconds, || panic!("not opened")).unwrap_err();
        assert_eq!(err.downcast_ref(), Some(&DropWatchError::Seconds));
    }
    assert!(watch.start_with(1, || Err(anyhow!("no permission"))).is_err());
    assert_eq!(watch.view(), json!({ "state": "idle" }), "a watch that did not start leaves nothing");
    watch.start_with(1, fake.open()).unwrap();
    let err = watch.start_with(1, || panic!("not opened")).unwrap_err();
    assert_eq!(err.downcast_ref(), Some(&DropWatchError::Running));
    let begun = Instant::now();
    while watch.view()["state"] == "running" {
        assert!(begun.elapsed() < Duration::from_secs(10), "the watch goes on");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!fake.0.lock().unwrap().watching);
    assert_eq!(fake.0.lock().unwrap().lookups, 1, "a function is looked up once");
    let view = watch.view();
    assert_eq!((view["state"].as_str(), view["elapsed_seconds"].as_f64(), view["packets"].as_u64()), (Some("finished"), Some(1.0), Some(1)));
    // The thread of a stopped watch does not end the next one.
    watch.start_with(1, fake.open()).unwrap();
    watch.stop();
    watch.start_with(60, fake.open()).unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(watch.view()["state"], "running");
    fake.with(|kernel| kernel.broken = true);
    let view = watch.stop();
    assert_eq!((view["state"].as_str(), view["error"].as_str()), (Some("finished"), Some("no map")));
}

#[test]
fn functions_are_the_closest_code_below() {
    let text = "\
ffffffff81000000 T _stext
ffffffff81000500 d some_data
ffffffff81000400 t nf_hook_slow.constprop.0
ffffffff81000800 T ip_rcv
ffffffffc0000000 t br_handle_frame\t[bridge]
ffffffffc0000100 t br_pass_frame_up\t[bridge]
";
    let at = |addresses: &[u64]| kernel_functions(text.as_bytes(), &addresses.iter().copied().collect());
    let found = at(&[0xffff_ffff_8100_0010, 0xffff_ffff_8100_0510, 0xffff_ffff_8100_0800, 0xffff_ffff_c000_0050, 0xffff_ffff_c000_0fff]);
    let name = |address: u64| found.get(&address).map(String::as_str);
    assert_eq!(name(0xffff_ffff_8100_0010), Some("_stext"));
    assert_eq!(name(0xffff_ffff_8100_0510), Some("nf_hook_slow"), "data is no code");
    assert_eq!(name(0xffff_ffff_8100_0800), Some("nf_hook_slow"), "a call returns past the start of its function");
    assert_eq!((name(0xffff_ffff_c000_0050), name(0xffff_ffff_c000_0fff)), (Some("br_handle_frame"), Some("br_pass_frame_up")));
    // kernel.kptr_restrict hides the addresses.
    assert!(kernel_functions("0000000000000000 T ip_rcv\n".as_bytes(), &[5].into()).is_empty());
    assert!(at(&[1]).is_empty());
}

#[test]
fn addresses_are_read_by_protocol() {
    let bytes = |first: [u8; 4]| {
        let mut out = [0; 16];
        out[..4].copy_from_slice(&first);
        out
    };
    let (source, destination) = (bytes([192, 0, 2, 1]), bytes([198, 51, 100, 7]));
    let text = |protocol| example_addresses(protocol, source, destination).map(|(a, b)| (a.to_string(), b.to_string()));
    assert_eq!(text(0x0800), Some(("192.0.2.1".into(), "198.51.100.7".into())));
    assert_eq!(text(0x86dd), Some(("c000:201::".into(), "c633:6407::".into())));
    assert_eq!(text(0x0806), None);
    assert_eq!(example_addresses(0x0800, [0; 16], [0; 16]), None);
}
