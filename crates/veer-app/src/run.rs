//! Port of internal/app/run.go: `Main` (the CLI dispatch, Go `flag`
//! parsing of the daemon's flags, the worker and keeper modes, and the
//! daemon's startup and shutdown order), `logStartupPhase` and
//! `computeBinaryHash`.
//!
//! External contracts (docs/riir/config-cli.md §2.1-2.3, api.md §1.1): the
//! dispatch order (info CLI, plugin, kfuncs, hot-restart, tls, then the
//! daemon flags), Go `flag` syntax for `-worker`, `-range-worker`,
//! `-shared-proxy`, `-plugin-process-keeper`, `-id`, `-sock`, `-config`
//! (the process manager spawns `<exe> --worker --id N --sock P`), the
//! error texts and exit codes (2 for a flag error or an unknown command, 0
//! for `-h`), and the startup and shutdown log lines in Go's order.
//!
//! The daemon runs on a multi-thread tokio runtime entered on the main
//! thread: the blocking startup steps (store, netlink, bpf, the first
//! reconcile) run there like Go's `Main`, the background loops and the
//! API server on the runtime. Go ended the process when `Main` returned
//! (goroutines included); the runtime is shut down in the background for
//! the same effect, so a blocked task cannot hold the exit.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use veer_gocompat::flag::{FlagSet, Value};
use veer_gocompat::log;
use veer_gocompat::time::GoTime;

use crate::cli_main::{exit_on_veer_cli_error, run_veer_info_cli, write_veer_usage, BuildStamp, VEER_CLI_DATABASE_FILE};
use crate::dataplane::{RULE_ENGINE_AUTO, RULE_ENGINE_USERSPACE};
use crate::edition;
use crate::model::Config;
use crate::procmgr_shutdown::elapsed_ms;

/// Go `apiServerShutdownTimeout`.
pub const API_SERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

/// Go `logStartupPhase`.
pub fn log_startup_phase(name: &str, phase_started_at: &GoTime, total_started_at: &GoTime) {
    log::printf!("{}", startup_phase_message(name, phase_started_at, total_started_at));
}

/// The line of [`log_startup_phase`]: both durations rounded to the
/// millisecond and printed like Go's `time.Duration`.
pub fn startup_phase_message(name: &str, phase_started_at: &GoTime, total_started_at: &GoTime) -> String {
    format!("startup: {name} completed in {} (total={})", elapsed_ms(phase_started_at), elapsed_ms(total_started_at))
}

/// Go `computeBinaryHash`: lowercase hex SHA-256 of the executable (Go
/// `os.Executable`, which drops a " (deleted)" suffix), "" when it cannot
/// be read. The workers and the daemon must hash the same way: the hash
/// tells a worker of the running binary from one a binary upgrade left.
pub fn compute_binary_hash() -> String {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            log::printf!("compute binary hash: get executable: {}", veer_gocompat::os::io_text(&err));
            return String::new();
        }
    };
    let mut path = exe.to_string_lossy().into_owned();
    if let Some(stripped) = path.strip_suffix(" (deleted)") {
        path = stripped.to_string();
    }
    binary_file_hash(&path)
}

/// The hash half of [`compute_binary_hash`] for the file at `path`.
pub fn binary_file_hash(path: &str) -> String {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) => {
            log::printf!("compute binary hash: open executable: {}", veer_gocompat::os::path_error("open", path, &err));
            return String::new();
        }
    };
    let mut hasher = Sha256::new();
    if let Err(err) = std::io::copy(&mut file, &mut hasher) {
        log::printf!("compute binary hash: read executable: {}", veer_gocompat::os::path_error("read", path, &err));
        return String::new();
    }
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Go's `*intValue` (`flag.Int`): `strconv.ParseInt(s, 0, 64)`, so `0x10`,
/// `0o17`, `017`, `0b101` and `1_000` parse like Go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IntValue(pub i64);

impl Value for IntValue {
    fn string(&self) -> String {
        self.0.to_string()
    }
    fn set(&mut self, value: &str) -> Result<(), String> {
        // Go numError: errParse / errRange.
        match parse_int_base0(value) {
            Ok(v) => {
                self.0 = v;
                Ok(())
            }
            Err(IntError::Range(v)) => {
                self.0 = v;
                Err("value out of range".to_string())
            }
            Err(IntError::Syntax) => {
                self.0 = 0;
                Err("parse error".to_string())
            }
        }
    }
    fn type_name(&self) -> &'static str {
        "int"
    }
    fn zero_string(&self) -> String {
        "0".to_string()
    }
}

/// Why [`parse_int_base0`] failed; `Range` carries the clamped value Go
/// returns with `ErrRange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntError {
    Syntax,
    Range(i64),
}

// RIIR-NEEDS(veer-gocompat): strconv.ParseInt with base 0 (prefix
// detection); veer_gocompat::strconv supports bases 2 to 36 only.
/// Go `strconv.ParseInt(s, 0, 64)`.
pub fn parse_int_base0(s: &str) -> Result<i64, IntError> {
    if s.is_empty() {
        return Err(IntError::Syntax);
    }
    let (neg, digits) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    // Go keeps ParseUint's maximum on ErrRange and range-checks it below.
    let un = match parse_uint_base0(digits) {
        Ok(v) => v,
        Err(IntError::Range(_)) => u64::MAX,
        Err(IntError::Syntax) => return Err(IntError::Syntax),
    };
    let cutoff = 1u64 << 63;
    if !neg && un >= cutoff {
        return Err(IntError::Range(i64::MAX));
    }
    if neg && un > cutoff {
        return Err(IntError::Range(i64::MIN));
    }
    Ok(if neg { (un as i64).wrapping_neg() } else { un as i64 })
}

/// Go `strconv.ParseUint(s, 0, 64)`: an overflow is `Range` at once (Go
/// returns before looking at the rest), anything else `Syntax`.
fn parse_uint_base0(s0: &str) -> Result<u64, IntError> {
    if s0.is_empty() {
        return Err(IntError::Syntax);
    }
    let lower = |c: u8| c | 0x20;
    let bytes = s0.as_bytes();
    let (base, mut s) = if bytes[0] == b'0' {
        if bytes.len() >= 3 && lower(bytes[1]) == b'b' {
            (2u64, &bytes[2..])
        } else if bytes.len() >= 3 && lower(bytes[1]) == b'o' {
            (8, &bytes[2..])
        } else if bytes.len() >= 3 && lower(bytes[1]) == b'x' {
            (16, &bytes[2..])
        } else {
            (8, &bytes[1..])
        }
    } else {
        (10, bytes)
    };
    let mut n: u64 = 0;
    let mut underscores = false;
    while let Some((&c, rest)) = s.split_first() {
        s = rest;
        let d = match c {
            b'_' => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'z' | b'A'..=b'Z' => (lower(c) - b'a' + 10) as u64,
            _ => return Err(IntError::Syntax),
        };
        if d >= base {
            return Err(IntError::Syntax);
        }
        match n.checked_mul(base).and_then(|v| v.checked_add(d)) {
            Some(v) => n = v,
            None => return Err(IntError::Range(0)),
        }
    }
    if underscores && !underscore_ok(s0) {
        return Err(IntError::Syntax);
    }
    Ok(n)
}

/// Go `strconv.underscoreOK`.
fn underscore_ok(s: &str) -> bool {
    let lower = |c: u8| c | 0x20;
    let mut s = s.as_bytes();
    if let Some((&(b'+' | b'-'), rest)) = s.split_first() {
        s = rest;
    }
    let mut saw = b'^';
    let mut i = 0;
    let mut hex = false;
    if s.len() >= 2 && s[0] == b'0' && matches!(lower(s[1]), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = lower(s[1]) == b'x';
    }
    while i < s.len() {
        let c = s[i];
        i += 1;
        if c.is_ascii_digit() || hex && (b'a'..=b'f').contains(&lower(c)) {
            saw = b'0';
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
    }
    saw != b'_'
}

/// The flags of Go `Main` on `flag.CommandLine` (internal worker flags
/// stay out of -h: the usage is the veer usage).
pub fn veer_daemon_flags(program: &str) -> FlagSet {
    let mut flags = FlagSet::new(program);
    flags.bool("worker", false, "run in worker mode");
    flags.bool("range-worker", false, "run in range worker mode");
    flags.bool("shared-proxy", false, "run as shared proxy");
    flags.bool("plugin-process-keeper", false, "become the plugin worker's process keeper (started by earlier daemons)");
    flags.var(Box::new(IntValue(0)), "id", "worker slot index");
    flags.string("sock", "", "unix socket path");
    flags.string("config", "config.json", "config file path");
    flags.set_usage(|_, w| write_veer_usage(w));
    flags
}

/// Go `Main`: `args` is `os.Args` (the program name first).
pub fn veer_main(args: Vec<String>, stamp: &BuildStamp) {
    crate::process_security::apply_secure_process_umask();
    let program = args.first().cloned().unwrap_or_else(|| "veer".to_string());
    let rest: &[String] = args.get(1..).unwrap_or(&[]);
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();

    type Cli = fn(&[String], &mut dyn Write, &mut dyn Write) -> (bool, anyhow::Result<()>);
    let (handled, result) = run_veer_info_cli(rest, stamp, &mut stdout, &mut stderr);
    if handled {
        exit_on_veer_cli_error(&rest[0], result);
        return;
    }
    let (handled, result) = crate::backup_cli::run_backup_cli(rest, stamp, &mut stdout, &mut stderr);
    if handled {
        exit_on_veer_cli_error(&rest[0], result);
        return;
    }
    let (handled, result) = crate::api_cli::run_api_cli(rest, &mut stdout, &mut stderr);
    if handled {
        exit_on_veer_cli_error(&rest[0], result);
        return;
    }
    let clis: [(&str, Cli); 6] = [
        (
            "plugin",
            if edition::PLUGIN_HOST {
                crate::plugin_package_cli::run_plugin_package_cli
            } else {
                crate::plugin_package_cli::run_linked_plugin_cli
            },
        ),
        ("kfuncs", crate::kernel_module_cli::run_kernel_helper_cli),
        ("hot-restart", crate::hot_restart_cli::run_hot_restart_cli),
        ("tls", crate::tls_cli::run_tls_cli),
        ("token", crate::token_cli::run_token_cli),
        ("config", crate::config_check::run_config_cli),
    ];
    for (command, cli) in clis {
        let (handled, result) = cli(rest, &mut stdout, &mut stderr);
        if handled {
            exit_on_veer_cli_error(command, result);
            return;
        }
    }

    let mut flags = veer_daemon_flags(&program);
    // flag.CommandLine is ExitOnError: -h exits 0, any other error 2.
    if let Err(err) = flags.parse(rest, &mut stderr) {
        let _ = stdout.flush();
        std::process::exit(if err.is_help() { 0 } else { 2 });
    }
    // A mistyped subcommand must not fall through and start a second
    // daemon against the config and database in the current directory.
    if flags.narg() > 0 {
        let _ = write!(stderr, "veer: unknown command {}\n\n", veer_gocompat::fmt::quote(&flags.arg(0)));
        write_veer_usage(&mut stderr);
        let _ = stdout.flush();
        std::process::exit(2);
    }
    let worker_index = flags.value::<IntValue>("id").map(|v| v.0).unwrap_or(0);
    let sock_path = flags.get_string("sock");

    if flags.get_bool("plugin-process-keeper") {
        if let Err(err) = crate::plugin_process_keeper::run_plugin_process_keeper() {
            log::fatalf!("plugin process keeper: {err:#}");
        }
        return;
    }
    for (mode, program) in worker_modes() {
        if !flags.get_bool(mode) {
            continue;
        }
        let run = match program {
            Ok(run) => run,
            Err(missing) => log::fatalf!("--{mode} is not supported: {missing}"),
        };
        if sock_path.is_empty() {
            log::fatalf!("{mode} mode requires --sock");
        }
        run(worker_index, &sock_path);
        return;
    }
    run_daemon(&flags.get_string("config"), stamp);
}

/// The program of a user-space process (its index and the control socket), or
/// why this build does not have it.
type WorkerProgram = Result<fn(i64, &str), &'static str>;

/// The processes the daemon starts for what the kernel does not do, by their
/// flag.
fn worker_modes() -> [(&'static str, WorkerProgram); 3] {
    #[cfg(feature = "userspace-forward")]
    let (rules, ranges): (WorkerProgram, WorkerProgram) = (Ok(crate::worker::run_worker), Ok(crate::range_worker::run_range_worker));
    #[cfg(not(feature = "userspace-forward"))]
    let (rules, ranges): (WorkerProgram, WorkerProgram) = (Err(edition::NO_USERSPACE_FORWARD), Err(edition::NO_USERSPACE_FORWARD));
    #[cfg(feature = "sites")]
    let proxy: WorkerProgram = Ok(|_, sock_path| crate::shared_proxy::run_shared_proxy(sock_path));
    #[cfg(not(feature = "sites"))]
    let proxy: WorkerProgram = Err(edition::NO_SITES);
    [("worker", rules), ("range-worker", ranges), ("shared-proxy", proxy)]
}

/// Settings and data of a full build this one cannot follow: says so once at
/// startup. A default engine of userspace would leave every rule without a
/// dataplane; they use the kernel.
pub(crate) fn adapt_to_edition(cfg: &mut Config, db: &veer_store::Db) {
    if !edition::USERSPACE_FORWARD && cfg.default_engine == RULE_ENGINE_USERSPACE {
        log::printf!("default_engine userspace is ignored: {}", edition::NO_USERSPACE_FORWARD);
        cfg.default_engine = RULE_ENGINE_AUTO.to_string();
    }
    if !edition::SITES {
        match crate::db::db_count_stored_enabled_sites(db) {
            Ok(0) => {}
            Ok(count) => log::printf!("the {count} enabled sites in the database are not served: {}", edition::NO_SITES),
            Err(err) => log::printf!("count the stored sites: {err:#}"),
        }
    }
}

/// Ends a start that failed at `step`. With a restored state the reason is
/// kept for the record of its undoing.
fn start_failed(restored: &mut Option<crate::host_restore::HostRestoreSession>, step: &str, err: &anyhow::Error) -> ! {
    if let Some(session) = restored {
        session.note_failure(&format!("{step}: {err:#}"));
    }
    log::fatalf!("{step}: {err:#}")
}

/// The daemon half of Go `Main`: startup in Go's order, serve until
/// SIGINT/SIGTERM, then Go's shutdown order (readiness off, the API with
/// its 15 s timeout, `stopAll`, the deferred kernel module release and
/// database close).
pub fn run_daemon(config_path: &str, stamp: &BuildStamp) {
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => log::fatalf!("start runtime: {}", veer_gocompat::os::io_text(&err)),
    };
    let _context = runtime.enter();

    let startup_started_at = GoTime::now();
    let mut phase_started_at = startup_started_at.clone();

    // Before anything it may replace is read.
    let mut restored = match crate::host_restore::recover_pending_host_restore(VEER_CLI_DATABASE_FILE, config_path) {
        Ok(session) => session,
        Err(err) => log::fatalf!("recover restore: {err:#}"),
    };
    if let Some(session) = &restored {
        log::printf!("restore {}: starting with the restored state", session.id());
    }

    let mut cfg = match crate::config::load_config(config_path) {
        Ok(cfg) => cfg,
        Err(err) => start_failed(&mut restored, "load config", &err),
    };
    for warning in crate::config::remote_management_token_warnings(Some(&cfg)).iter() {
        log::printf!("security warning: {warning}");
    }
    if let Ok(data) = std::fs::read(config_path) {
        for warning in crate::config_check::check_config(&data, &cfg).warnings {
            log::printf!("config: {warning}");
        }
    }
    log_startup_phase("load config", &phase_started_at, &startup_started_at);
    let features = cfg.enabled_experimental_features();
    if !features.is_empty() {
        log::printf!("experimental features enabled: {}", features.join(", "));
    }

    phase_started_at = GoTime::now();
    if edition::PLUGIN_HOST {
        let restore = match crate::plugin_state_restore::recover_pending_plugin_state_restore(VEER_CLI_DATABASE_FILE, &cfg.plugins_dir) {
            Ok(result) => result,
            Err(err) => start_failed(&mut restored, "recover plugin state restore", &err),
        };
        if restore.applied {
            log::printf!("plugin state restore {} applied", restore.id);
        } else if restore.failed {
            log::printf!("plugin state restore {} was rolled back: {}", restore.id, restore.error);
        }
        log_startup_phase("plugin state restore recovery", &phase_started_at, &startup_started_at);
    }

    phase_started_at = GoTime::now();
    let db = match crate::db::init_db(VEER_CLI_DATABASE_FILE) {
        Ok(db) => db,
        Err(err) => start_failed(&mut restored, "init db", &err),
    };
    if let Some(Err(err)) = restored.as_mut().map(|session| session.carry_host_tables(&db)) {
        start_failed(&mut restored, "keep what describes this host", &err);
    }
    log_startup_phase("init db", &phase_started_at, &startup_started_at);
    adapt_to_edition(&mut cfg, &db);

    let (close_kernel_module, module_result) = crate::kernel_module_status::start_optional_kernel_module();
    if let Err(err) = &module_result {
        log::printf!(
            "optional kernel module: using base dataplane: {}",
            crate::kernel_module_install::optional_kernel_module_startup_detail(Some(err))
        );
    }

    let bin_hash = compute_binary_hash();
    log::printf!("binary hash: {bin_hash}");

    phase_started_at = GoTime::now();
    let cfg = Arc::new(cfg);
    let pm = match crate::procmgr::new_process_manager(db.clone(), Arc::clone(&cfg), &bin_hash) {
        Ok(pm) => pm,
        Err(err) => start_failed(&mut restored, "init process manager", &err),
    };
    log_startup_phase("init process manager", &phase_started_at, &startup_started_at);
    // Before plugins start: they read it in plugin.host() (the API, which
    // starts later, shares it; its file is in the install directory).
    pm.set_read_only_mode(crate::api_read_only::ReadOnlyMode::in_dir("."));

    log::printf!("startup: beginning initial dataplane reconcile");
    phase_started_at = GoTime::now();
    pm.redistribute_workers();
    log_startup_phase("initial dataplane reconcile", &phase_started_at, &startup_started_at);

    phase_started_at = GoTime::now();
    pm.reconcile_plugins_for_runtime();
    log_startup_phase("plugin runtime reconcile", &phase_started_at, &startup_started_at);
    // Every plugin object has loaded and taken what it could of the state
    // maps a predecessor handed off; drop the rest.
    release_plugin_map_handoff();
    pm.start_accepting();

    phase_started_at = GoTime::now();
    let host = crate::host_settings::ApiHost { base_dir: ".".into(), config_path: config_path.into(), stamp: stamp.clone() };
    let api_server = match crate::api::start_api(Arc::clone(&cfg), Some(db.clone()), Some(Arc::clone(&pm)), host) {
        Ok(server) => server,
        Err(err) => start_failed(&mut restored, "start api", &err),
    };
    log_startup_phase("start api", &phase_started_at, &startup_started_at);
    pm.set_ready(true);
    if let Some(session) = restored.take() {
        session.confirm();
    }
    crate::daemon_restart::finish_settings_restart();
    // After a kernel upgrade: build the optional module in the background
    // and hot-restart to load it (docs/KERNEL.md).
    crate::kernel_module_autobuild::start_after_ready();

    runtime.block_on(wait_for_shutdown_signal());

    log::println!("shutting down...");
    pm.set_ready(false);
    if let Err(err) = runtime.block_on(api_server.shutdown(API_SERVER_SHUTDOWN_TIMEOUT)) {
        log::printf!("http server shutdown: {err}");
        api_server.close();
    }
    pm.stop_all();

    // Go's deferred calls, last registered first: the signal handlers stay
    // (tokio keeps them; Go restored the defaults just before exiting),
    // then the kernel module lease and the database.
    close_kernel_module.release();
    let _ = db.close();
    drop(_context);
    runtime.shutdown_background();
    if crate::kernel_module_autobuild::restart_requested() {
        let code = crate::kernel_module_autobuild::AUTO_BUILD_RESTART_EXIT_CODE;
        log::printf!("exiting with status {code}: the service manager starts Veer again, which loads the module");
        std::process::exit(code);
    }
    if crate::daemon_restart::restart_requested() {
        let code = crate::kernel_module_autobuild::AUTO_BUILD_RESTART_EXIT_CODE;
        let why = if crate::daemon_restart::hot_restart_requested() { "takes over the dataplane and reads config.json again" } else { "applies a staged restore and reads config.json again" };
        log::printf!("exiting with status {code}: the service manager starts Veer again, which {why}");
        std::process::exit(code);
    }
}

#[cfg(target_os = "linux")]
fn release_plugin_map_handoff() {
    crate::plugin_map_handoff_linux::release_plugin_map_handoff();
}

#[cfg(not(target_os = "linux"))]
fn release_plugin_map_handoff() {
    crate::plugin_map_handoff_other::release_plugin_map_handoff();
}

/// Go `signal.NotifyContext(ctx, SIGINT, SIGTERM)` and `<-ctx.Done()`.
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let (mut term, mut int) = match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
            (Ok(term), Ok(int)) => (term, int),
            (Err(err), _) | (_, Err(err)) => log::fatalf!("signal: {}", veer_gocompat::os::io_text(&err)),
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod cli_corpus_tests;
