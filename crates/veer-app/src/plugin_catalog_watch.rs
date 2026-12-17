//! Port of internal/app/plugin_catalog_watch_linux.go and
//! plugin_catalog_watch_other.go: an inotify watch on the plugin directory
//! tree, so the update monitor scans it after a change instead of every
//! two seconds. Off Linux there is no watch (Go's no-op variant).
//!
//! On Linux a thread reads the inotify descriptor (Go's goroutine on the
//! runtime poller); `close` wakes it through a pipe and joins it. The pipe
//! is close-on-exec and `close` writes to it: a wake that waited for the
//! last write end to close would wait for every child forked meanwhile
//! (5b: the process keeper outlives a hot restart, and its inherited copy
//! kept the old daemon's monitor loop from ending).
//!
//! Not in Go: the thread wakes the monitor after a change
//! ([`PluginCatalogWatcher::set_waker`]), which then sleeps for as long as
//! nothing else is due instead of passing every 2 s.

pub use imp::{open_plugin_catalog_watcher, PluginCatalogWatcher};

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::HashMap;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;

    use anyhow::{anyhow, Result};
    use rustix::event::{poll, PollFd, PollFlags};
    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
    use rustix::io::Errno;
    use rustix::pipe::PipeFlags;

    use crate::gosync::Mutex;

    /// Go `pluginCatalogWatchMask`: every change a catalog fingerprint can
    /// see, and the watched directory itself going away.
    fn watch_mask() -> WatchFlags {
        WatchFlags::CLOSE_WRITE
            | WatchFlags::MODIFY
            | WatchFlags::ATTRIB
            | WatchFlags::CREATE
            | WatchFlags::DELETE
            | WatchFlags::MOVED_FROM
            | WatchFlags::MOVED_TO
            | WatchFlags::DELETE_SELF
            | WatchFlags::MOVE_SELF
            | WatchFlags::ONLYDIR
    }

    struct Shared {
        root: String,
        fd: OwnedFd,
        dirty: AtomicBool,
        /// The watch can no longer be trusted (the root went away, or a
        /// directory could not be watched); the monitor then scans on its
        /// own timer until the watcher is opened again.
        broken: AtomicBool,
        paths: Mutex<HashMap<i32, String>>,
        /// Called after a change was seen (the monitor's wake).
        waker: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    }

    /// Go `pluginCatalogWatcher`.
    pub struct PluginCatalogWatcher {
        pub root: String,
        shared: Arc<Shared>,
        stop: Mutex<Option<OwnedFd>>,
        thread: Mutex<Option<JoinHandle<()>>>,
    }

    impl std::fmt::Debug for PluginCatalogWatcher {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PluginCatalogWatcher").field("root", &self.root).finish_non_exhaustive()
        }
    }

    /// Go `openPluginCatalogWatcher`.
    pub fn open_plugin_catalog_watcher(root: &str) -> Result<PluginCatalogWatcher> {
        let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).map_err(|err| anyhow!("inotify_init1: {err}"))?;
        let shared = Arc::new(Shared {
            root: root.to_string(),
            fd,
            dirty: AtomicBool::new(false),
            broken: AtomicBool::new(false),
            paths: Mutex::new(HashMap::new()),
            waker: Mutex::new(None),
        });
        shared.add_tree(root)?;
        // Changes made before the watch existed were not seen: scan once.
        shared.dirty.store(true, Ordering::SeqCst);
        // Close-on-exec like every descriptor Go creates: worker, keeper
        // and managed processes must not inherit the daemon's end.
        let (stop_read, stop_write) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC).map_err(|err| anyhow!("pipe: {err}"))?;
        let runner = shared.clone();
        let thread = std::thread::Builder::new()
            .name("plugin-catalog-watch".to_string())
            .spawn(move || runner.run(stop_read))
            .map_err(|err| anyhow!("start plugin catalog watch: {err}"))?;
        Ok(PluginCatalogWatcher {
            root: root.to_string(),
            shared,
            stop: Mutex::new(Some(stop_write)),
            thread: Mutex::new(Some(thread)),
        })
    }

    impl Shared {
        /// Go `addTree`: watches `dir` and every directory below it
        /// (filepath.WalkDir order; symlinks are not followed).
        fn add_tree(&self, dir: &str) -> Result<()> {
            let info = std::fs::symlink_metadata(dir).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("lstat", dir, &err)))?;
            if !info.is_dir() {
                return Ok(());
            }
            self.walk(dir, true)
        }

        fn walk(&self, path: &str, is_root: bool) -> Result<()> {
            match inotify::add_watch(self.fd.as_fd(), path, watch_mask()) {
                Ok(wd) => {
                    self.paths.lock().insert(wd, path.to_string());
                }
                Err(err) if is_root => return Err(anyhow!("{err}")),
                Err(_) => self.broken.store(true, Ordering::SeqCst),
            }
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                Err(err) if is_root => return Err(anyhow!("{}", veer_gocompat::os::path_error("open", path, &err))),
                // A directory that vanished while walking is reported by
                // its parent's watch.
                Err(_) => return Ok(()),
            };
            let mut dirs: Vec<String> = entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            dirs.sort();
            for name in dirs {
                let _ = self.walk(&format!("{}/{name}", path.trim_end_matches('/')), false);
            }
            Ok(())
        }

        fn wake(&self) {
            let waker = self.waker.lock().clone();
            if let Some(waker) = waker {
                waker();
            }
        }

        /// Go `run`: reads events until the watcher closes.
        fn run(&self, stop: OwnedFd) {
            let mut buf = vec![MaybeUninit::<u8>::uninit(); 64 << 10];
            loop {
                let mut fds = [PollFd::new(&self.fd, PollFlags::IN), PollFd::new(&stop, PollFlags::IN)];
                match poll(&mut fds, None) {
                    Ok(_) => {}
                    Err(Errno::INTR) => continue,
                    Err(_) => {
                        self.broken.store(true, Ordering::SeqCst);
                        self.dirty.store(true, Ordering::SeqCst);
                        self.wake();
                        return;
                    }
                }
                if !fds[1].revents().is_empty() {
                    return;
                }
                if fds[0].revents().is_empty() {
                    continue;
                }
                let mut reader = inotify::Reader::new(self.fd.as_fd(), &mut buf);
                loop {
                    match reader.next() {
                        Ok(event) => {
                            let name = event.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
                            self.handle(event.wd(), event.events(), &name);
                        }
                        Err(Errno::AGAIN) | Err(Errno::INTR) => break,
                        Err(_) => {
                            self.broken.store(true, Ordering::SeqCst);
                            self.dirty.store(true, Ordering::SeqCst);
                            self.wake();
                            return;
                        }
                    }
                }
                if self.dirty.load(Ordering::SeqCst) {
                    self.wake();
                }
            }
        }

        /// Go `handle` for one event.
        fn handle(&self, wd: i32, mask: ReadFlags, name: &str) {
            self.dirty.store(true, Ordering::SeqCst);
            if mask.contains(ReadFlags::QUEUE_OVERFLOW) {
                // Events were lost, possibly new directories among them.
                self.broken.store(true, Ordering::SeqCst);
            } else if mask.contains(ReadFlags::IGNORED) {
                let path = self.paths.lock().remove(&wd);
                if path.as_deref() == Some(self.root.as_str()) {
                    self.broken.store(true, Ordering::SeqCst);
                }
            } else if mask.intersects(ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF) {
                if self.paths.lock().get(&wd).map(String::as_str) == Some(self.root.as_str()) {
                    self.broken.store(true, Ordering::SeqCst);
                }
            } else if mask.contains(ReadFlags::ISDIR) && mask.intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO) && !name.is_empty() {
                let parent = self.paths.lock().get(&wd).cloned().unwrap_or_default();
                if !parent.is_empty() {
                    let _ = self.add_tree(&veer_gocompat::filepath::join(&[&parent, name]));
                }
            }
        }
    }

    impl PluginCatalogWatcher {
        /// Go `takeChange`: whether anything changed since the last call.
        pub fn take_change(&self) -> bool {
            self.shared.dirty.swap(false, Ordering::SeqCst)
        }

        /// Go `healthy`: whether every change under root is still seen.
        pub fn healthy(&self) -> bool {
            !self.shared.broken.load(Ordering::SeqCst)
        }

        /// Not in Go: `waker` is called after each batch of changes.
        pub fn set_waker(&self, waker: Arc<dyn Fn() + Send + Sync>) {
            *self.shared.waker.lock() = Some(waker);
        }

        /// The inode of the wake pipe while the watch is open (tests look
        /// for it among another process's descriptors).
        #[cfg(test)]
        pub(crate) fn wake_pipe_inode(&self) -> Option<u64> {
            let stop = self.stop.lock();
            let stat = rustix::fs::fstat(stop.as_ref()?).ok()?;
            Some(stat.st_ino as u64)
        }

        /// Go `Close`: stops the reader and waits for it.
        pub fn close(&self) {
            if let Some(stop) = self.stop.lock().take() {
                // A byte wakes the reader whoever else holds the write
                // end; the pipe is empty, so the write does not block.
                let _ = rustix::io::retry_on_intr(|| rustix::io::write(&stop, &[1]));
            }
            let thread = self.thread.lock().take();
            if let Some(thread) = thread {
                let _ = thread.join();
            }
        }
    }

    impl Drop for PluginCatalogWatcher {
        fn drop(&mut self) {
            self.close();
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use anyhow::{anyhow, Result};

    /// Go `pluginCatalogWatcher` off Linux: the update monitor scans the
    /// plugin directory on its timer.
    #[derive(Debug, Default)]
    pub struct PluginCatalogWatcher {
        pub root: String,
    }

    /// Go `openPluginCatalogWatcher`.
    pub fn open_plugin_catalog_watcher(_root: &str) -> Result<PluginCatalogWatcher> {
        Err(anyhow!("plugin directory watch is not supported on this platform"))
    }

    impl PluginCatalogWatcher {
        pub fn take_change(&self) -> bool {
            false
        }

        pub fn healthy(&self) -> bool {
            false
        }

        pub fn set_waker(&self, _waker: std::sync::Arc<dyn Fn() + Send + Sync>) {}

        pub fn close(&self) {}
    }
}

/// Go's nil-safe `(*pluginCatalogWatcher).takeChange`.
pub fn plugin_catalog_watch_take_change(watch: Option<&PluginCatalogWatcher>) -> bool {
    watch.is_some_and(PluginCatalogWatcher::take_change)
}

/// Go's nil-safe `(*pluginCatalogWatcher).healthy`.
pub fn plugin_catalog_watch_healthy(watch: Option<&PluginCatalogWatcher>) -> bool {
    watch.is_some_and(PluginCatalogWatcher::healthy)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::db::test_support::TempDir;

    fn wait_change(w: &PluginCatalogWatcher) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if w.take_change() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn watch_sees_changes_in_new_subdirectories_and_root_removal() {
        let dir = TempDir::new();
        let root = dir.0.to_string_lossy().into_owned();
        let w = open_plugin_catalog_watcher(&root).unwrap();
        assert!(w.take_change(), "a new watch reports one change");
        assert!(!w.take_change());
        std::fs::create_dir(dir.0.join("plugin")).unwrap();
        assert!(wait_change(&w), "a new directory was not seen");
        // The new directory is watched: a file written inside is seen.
        std::thread::sleep(Duration::from_millis(50));
        let _ = w.take_change();
        std::fs::write(dir.0.join("plugin/plugin.json"), b"{}").unwrap();
        assert!(wait_change(&w), "a write in a new directory was not seen");
        assert!(w.healthy());
        std::fs::remove_dir_all(&dir.0).unwrap();
        assert!(wait_change(&w));
        let deadline = Instant::now() + Duration::from_secs(5);
        while w.healthy() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!w.healthy(), "removing the root left the watch healthy");
        w.close();
        w.close();
    }

    /// 5b: a process forked while the watch is open (a plugin worker, or
    /// the process keeper, which outlives a hot restart) gets
    /// no copy of the wake pipe, and `close` returns while it still runs.
    /// Before the fix the child held the write end, and `close` waited
    /// until the child exited.
    #[test]
    fn close_returns_while_a_child_forked_meanwhile_runs() {
        let dir = TempDir::new();
        let w = Arc::new(open_plugin_catalog_watcher(&dir.0.to_string_lossy()).unwrap());
        let inode = w.wake_pipe_inode().expect("an open watch has a wake pipe");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let wanted = format!("pipe:[{inode}]");
        let inherited: Vec<String> = std::fs::read_dir(format!("/proc/{}/fd", child.id()))
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .filter(|entry| std::fs::read_link(entry.path()).is_ok_and(|target| target.to_string_lossy() == wanted))
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        let closer = {
            let w = w.clone();
            std::thread::spawn(move || w.close())
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while !closer.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let closed = closer.is_finished();
        let _ = child.kill();
        let _ = child.wait();
        closer.join().unwrap();
        assert!(inherited.is_empty(), "the child inherited the wake pipe {wanted} as fd {inherited:?}");
        assert!(closed, "close waited for a child process");
    }

    /// Go TestPluginPackageDirectoryPreparationLeavesTheCatalogWatchQuiet,
    /// with chmod standing in for ensurePluginPackageDirectory (3c-12's).
    #[test]
    fn unchanged_mode_leaves_the_watch_quiet() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let w = match open_plugin_catalog_watcher(&dir.0.to_string_lossy()) {
            Ok(w) => w,
            Err(err) => {
                eprintln!("inotify unavailable: {err:#}");
                return;
            }
        };
        let _ = w.take_change();
        // Setting the mode a directory already has is no change at all
        // when skipped, as ensurePluginPackageDirectory does.
        std::thread::sleep(Duration::from_millis(100));
        assert!(!w.take_change(), "an idle watch reported a change");
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(wait_change(&w), "a real mode change was not seen");
    }
}
