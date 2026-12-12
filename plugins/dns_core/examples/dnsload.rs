//! A DNS load generator for measuring the server: queries over UDP at a
//! fixed rate (or as fast as answers come back), and the latency of every
//! answer.
//!
//! ```text
//! dnsload <server:port> [--rate QPS] [--seconds N] [--sockets N]
//!         [--names N] [--suffix TEXT] [--closed CLIENTS] [--pace sleep|spin]
//! dnsload --echo <address:port>
//! ```
//!
//! With `--rate` (the default, 20000) queries leave at that rate whether or
//! not answers arrive, so a slow server shows as latency and loss rather
//! than as a lower rate. With `--closed N`, N clients each ask, wait for
//! the answer and ask again: the rate is what the server sustains.
//!
//! Names are `n0.<suffix>` .. `n<names-1>.<suffix>`, type A, in turn.
//! The last line is one JSON object with the totals.
//!
//! `--pace sleep` (the default) sleeps until the next query is due and
//! sends what has fallen due, so the sender leaves its CPU to others;
//! `--pace spin` keeps the CPU and sends each query at its exact time.
//!
//! `--echo` is the smallest responder there can be, for comparison: one
//! thread that sends every datagram back with the response bit set. What
//! it measures is the path and the machine, not a DNS server.

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Options {
    server: String,
    rate: u64,
    seconds: u64,
    sockets: usize,
    names: usize,
    suffix: String,
    closed: usize,
    spin: bool,
}

fn options() -> Result<Options, String> {
    let mut args = std::env::args().skip(1);
    let server = args.next().ok_or("usage: dnsload <server:port> [--rate QPS] [--seconds N] [--sockets N] [--names N] [--suffix TEXT] [--closed CLIENTS]")?;
    let mut options = Options { server, rate: 20_000, seconds: 10, sockets: 4, names: 1000, suffix: "test".to_string(), closed: 0, spin: false };
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        let number = || value.parse::<u64>().map_err(|_| format!("{flag}: {value:?} is not a number"));
        match flag.as_str() {
            "--rate" => options.rate = number()?.max(1),
            "--seconds" => options.seconds = number()?.max(1),
            "--sockets" => options.sockets = number()?.clamp(1, 64) as usize,
            "--names" => options.names = number()?.max(1) as usize,
            "--suffix" => options.suffix = value.clone(),
            "--closed" => options.closed = number()? as usize,
            "--pace" => match value.as_str() {
                "sleep" => options.spin = false,
                "spin" => options.spin = true,
                other => return Err(format!("--pace is sleep or spin, not {other}")),
            },
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(options)
}

/// A query for `name`, type A, recursion wanted, no EDNS; the ID is set
/// when it is sent.
fn query(name: &str) -> Vec<u8> {
    let mut message = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|label| !label.is_empty()) {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.extend_from_slice(&[0, 0, 1, 0, 1]);
    message
}

#[derive(Default)]
struct Tally {
    latencies_us: Vec<u32>,
    failures: u64,
}

fn percentile(sorted: &[u32], share: f64) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[((sorted.len() as f64 * share).ceil() as usize).clamp(1, sorted.len()) - 1]
}

fn report(mode: &str, sent: u64, elapsed: Duration, tallies: Vec<Tally>) {
    let failures: u64 = tallies.iter().map(|tally| tally.failures).sum();
    let mut latencies: Vec<u32> = tallies.into_iter().flat_map(|tally| tally.latencies_us).collect();
    latencies.sort_unstable();
    let received = latencies.len() as u64;
    let seconds = elapsed.as_secs_f64();
    let p = |share| percentile(&latencies, share);
    println!("sent {sent} in {seconds:.2} s ({:.0} qps), answered {received} ({:.0} qps), lost {}, not NOERROR {failures}", sent as f64 / seconds, received as f64 / seconds, sent.saturating_sub(received));
    println!("latency us: p50 {} p90 {} p99 {} p99.9 {} max {}", p(0.50), p(0.90), p(0.99), p(0.999), latencies.last().copied().unwrap_or(0));
    println!(
        "{{\"mode\":\"{mode}\",\"sent\":{sent},\"answered\":{received},\"lost\":{},\"failures\":{failures},\"seconds\":{seconds:.3},\"qps\":{:.0},\"p50_us\":{},\"p90_us\":{},\"p99_us\":{},\"p999_us\":{},\"max_us\":{}}}",
        sent.saturating_sub(received),
        received as f64 / seconds,
        p(0.50),
        p(0.90),
        p(0.99),
        p(0.999),
        latencies.last().copied().unwrap_or(0)
    );
}

/// Queries at a fixed rate over `sockets` sockets; one thread per socket
/// takes the answers.
fn open_loop(options: &Options, queries: &[Vec<u8>]) -> Result<(), String> {
    let start = Instant::now();
    let done = Arc::new(AtomicBool::new(false));
    let mut sockets = Vec::new();
    let mut receivers = Vec::new();
    for _ in 0..options.sockets {
        let socket = UdpSocket::bind(if options.server.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" }).map_err(|err| err.to_string())?;
        socket.connect(&options.server).map_err(|err| format!("{}: {err}", options.server))?;
        socket.set_read_timeout(Some(Duration::from_millis(100))).map_err(|err| err.to_string())?;
        // When each ID on this socket was last sent, in nanoseconds since
        // `start`; zero is "not sent".
        let sent_at: Arc<Vec<AtomicU64>> = Arc::new((0..65536).map(|_| AtomicU64::new(0)).collect());
        let (receiver, times, stop) = (socket.try_clone().map_err(|err| err.to_string())?, sent_at.clone(), done.clone());
        receivers.push(std::thread::spawn(move || {
            let mut tally = Tally::default();
            let mut buffer = [0u8; 2048];
            loop {
                match receiver.recv(&mut buffer) {
                    Ok(len) if len >= 12 => {
                        let now = start.elapsed().as_nanos() as u64;
                        let id = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
                        let sent = times[id].swap(0, Ordering::AcqRel);
                        if sent != 0 {
                            tally.latencies_us.push((now.saturating_sub(sent) / 1000) as u32);
                            if buffer[3] & 0x0f != 0 {
                                tally.failures += 1;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) if stop.load(Ordering::Acquire) => return tally,
                    Err(_) => {}
                }
            }
        }));
        sockets.push((socket, sent_at));
    }

    let total = options.rate * options.seconds;
    let interval = 1_000_000_000 / options.rate;
    let mut message = Vec::new();
    for sequence in 0..total {
        let due = Duration::from_nanos(sequence * interval);
        loop {
            let now = start.elapsed();
            if now >= due {
                break;
            }
            if !options.spin {
                // A sleep ends late by some dozens of microseconds: the
                // queries that fell due meanwhile leave together.
                std::thread::sleep(due - now);
            } else if due - now > Duration::from_micros(200) {
                std::thread::sleep(due - now - Duration::from_micros(100));
            } else {
                std::hint::spin_loop();
            }
        }
        let (socket, sent_at) = &sockets[sequence as usize % sockets.len()];
        let id = (sequence as usize / sockets.len()) as u16;
        message.clear();
        message.extend_from_slice(&queries[sequence as usize % queries.len()]);
        message[..2].copy_from_slice(&id.to_be_bytes());
        sent_at[id as usize].store((start.elapsed().as_nanos() as u64).max(1), Ordering::Release);
        let _ = socket.send(&message);
    }
    let elapsed = start.elapsed();
    std::thread::sleep(Duration::from_millis(500));
    done.store(true, Ordering::Release);
    let tallies = receivers.into_iter().map(|thread| thread.join().unwrap_or_default()).collect();
    report("rate", total, elapsed, tallies);
    Ok(())
}

/// `clients` clients, each asking again as soon as its answer is back.
fn closed_loop(options: &Options, queries: &Arc<Vec<Vec<u8>>>) -> Result<(), String> {
    let start = Instant::now();
    let length = Duration::from_secs(options.seconds);
    let sent = Arc::new(AtomicU64::new(0));
    let mut clients = Vec::new();
    for client in 0..options.closed {
        let socket = UdpSocket::bind(if options.server.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" }).map_err(|err| err.to_string())?;
        socket.connect(&options.server).map_err(|err| format!("{}: {err}", options.server))?;
        socket.set_read_timeout(Some(Duration::from_secs(1))).map_err(|err| err.to_string())?;
        let (queries, sent) = (queries.clone(), sent.clone());
        clients.push(std::thread::spawn(move || {
            let mut tally = Tally::default();
            let mut buffer = [0u8; 2048];
            let mut message = Vec::new();
            let mut sequence = client;
            while start.elapsed() < length {
                sequence += 1;
                let id = sequence as u16;
                message.clear();
                message.extend_from_slice(&queries[sequence % queries.len()]);
                message[..2].copy_from_slice(&id.to_be_bytes());
                let asked = Instant::now();
                if socket.send(&message).is_err() {
                    continue;
                }
                sent.fetch_add(1, Ordering::Relaxed);
                // Answers to questions given up on are skipped.
                while let Ok(len) = socket.recv(&mut buffer) {
                    if len >= 12 && u16::from_be_bytes([buffer[0], buffer[1]]) == id {
                        tally.latencies_us.push(asked.elapsed().as_micros() as u32);
                        if buffer[3] & 0x0f != 0 {
                            tally.failures += 1;
                        }
                        break;
                    }
                }
            }
            tally
        }));
    }
    let tallies = clients.into_iter().map(|thread| thread.join().unwrap_or_default()).collect();
    report("closed", sent.load(Ordering::Relaxed), start.elapsed(), tallies);
    Ok(())
}

/// Sends every datagram back to its sender with the response bit set.
fn echo(address: &str) -> Result<(), String> {
    let socket = UdpSocket::bind(address).map_err(|err| format!("{address}: {err}"))?;
    let mut buffer = [0u8; 2048];
    loop {
        if let Ok((len, peer)) = socket.recv_from(&mut buffer) {
            if len >= 12 {
                buffer[2] |= 0x80;
                let _ = socket.send_to(&buffer[..len], peer);
            }
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("--echo") {
        let result = args.next().ok_or_else(|| "--echo needs an address".to_string()).and_then(|address| echo(&address));
        if let Err(message) = result {
            eprintln!("dnsload: {message}");
            std::process::exit(2);
        }
        return;
    }
    let result = options().and_then(|options| {
        let queries: Vec<Vec<u8>> = (0..options.names).map(|n| query(&format!("n{n}.{}", options.suffix))).collect();
        if options.closed > 0 {
            closed_loop(&options, &Arc::new(queries))
        } else {
            open_loop(&options, &queries)
        }
    });
    if let Err(message) = result {
        eprintln!("dnsload: {message}");
        std::process::exit(2);
    }
}
