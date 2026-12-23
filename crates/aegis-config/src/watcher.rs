use crate::schema::ProxyConfig;
use crate::validate::ConfigError;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, warn};

pub fn load_config_from_path(path: impl AsRef<Path>) -> Result<ProxyConfig, ConfigError> {
    let path = path.as_ref();
    let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    let config: ProxyConfig = match ext.as_deref() {
        Some("json") => serde_json::from_str(&raw)?,
        _ => toml::from_str(&raw)?,
    };
    config.validate()?;
    Ok(config)
}

pub fn parse_config_str(raw: &str, is_json: bool) -> Result<ProxyConfig, ConfigError> {
    let config: ProxyConfig = if is_json {
        serde_json::from_str(raw)?
    } else {
        toml::from_str(raw)?
    };
    config.validate()?;
    Ok(config)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadTrigger {
    /// Also stands for changes to several kinds of files at once, because a config reload
    /// loads the TLS and WASM files as well.
    ConfigFileChanged,
    TlsFileChanged,
    WasmFileChanged,
}

impl ReloadTrigger {
    /// The trigger that covers both changes.
    fn and(self, other: Self) -> Self {
        if self == other {
            self
        } else {
            Self::ConfigFileChanged
        }
    }
}

/// More links than this in one path means that they form a loop.
const MAX_LINKS: usize = 40;

/// What a path is, without following it if it is a link.
enum PathKind {
    Link(PathBuf),
    Other,
    Missing,
}

fn path_kind(path: &Path) -> PathKind {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => match std::fs::read_link(path) {
            Ok(target) => PathKind::Link(target),
            Err(_) => PathKind::Missing,
        },
        Ok(_) => PathKind::Other,
        Err(_) => PathKind::Missing,
    }
}

/// The directory entries that decide which file `path` leads to: every link on the way,
/// the file itself, and the first missing entry if the way is broken.
///
/// Certificates are often rotated by pointing a link elsewhere, without any change to
/// the file it led to: certbot replaces `live/<name>/cert.pem`, and Kubernetes the
/// directory link `..data` that all files of a mounted secret go through.
fn deciding_entries(path: &Path, kind_of: impl Fn(&Path) -> PathKind) -> Vec<PathBuf> {
    let parts = |p: &Path| -> Vec<OsString> {
        p.components()
            .rev()
            .map(|c| c.as_os_str().to_owned())
            .collect()
    };
    let mut entries = Vec::new();
    let mut links = 0;
    // Free of links, so that `..` really is the parent.
    let mut resolved = PathBuf::new();
    let mut pending = parts(path);
    while let Some(part) = pending.pop() {
        match Path::new(&part).components().next() {
            Some(Component::Normal(name)) => {
                let entry = resolved.join(name);
                match kind_of(&entry) {
                    PathKind::Link(target) => {
                        entries.push(entry);
                        links += 1;
                        if links > MAX_LINKS {
                            break;
                        }
                        pending.extend(parts(&target));
                    }
                    PathKind::Missing => {
                        entries.push(entry);
                        break;
                    }
                    PathKind::Other => {
                        if pending.is_empty() {
                            entries.push(entry.clone());
                        }
                        resolved = entry;
                    }
                }
            }
            Some(Component::ParentDir) => {
                resolved.pop();
            }
            Some(Component::Prefix(_) | Component::RootDir) => resolved.push(&part),
            Some(Component::CurDir) | None => {}
        }
    }
    entries
}

/// Form in which paths are compared. The names in events have the case found on disk.
fn comparable(path: &Path) -> PathBuf {
    if cfg!(any(windows, target_os = "macos")) {
        PathBuf::from(path.to_string_lossy().to_lowercase())
    } else {
        path.to_path_buf()
    }
}

/// The directory entries whose changes matter, in comparable form.
#[derive(Default)]
struct Watched {
    config: HashSet<PathBuf>,
    tls: HashSet<PathBuf>,
    wasm: HashSet<PathBuf>,
}

impl Watched {
    fn trigger_for(&self, changed: &[PathBuf]) -> Option<ReloadTrigger> {
        let hits = |set: &HashSet<PathBuf>| changed.iter().any(|p| set.contains(&comparable(p)));
        [
            (&self.config, ReloadTrigger::ConfigFileChanged),
            (&self.tls, ReloadTrigger::TlsFileChanged),
            (&self.wasm, ReloadTrigger::WasmFileChanged),
        ]
        .into_iter()
        .filter_map(|(set, trigger)| hits(set).then_some(trigger))
        .reduce(ReloadTrigger::and)
    }
}

/// The files that the config refers to.
struct Files {
    tls: Vec<PathBuf>,
    wasm: Vec<PathBuf>,
}

impl Files {
    fn new(tls_paths: &[PathBuf], wasm_paths: &[PathBuf]) -> Self {
        Self {
            tls: tls_paths.iter().map(|p| absolute(p)).collect(),
            wasm: wasm_paths.iter().map(|p| absolute(p)).collect(),
        }
    }
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Keeps the watched directories in line with where the links lead.
struct Tracker {
    watcher: Mutex<RecommendedWatcher>,
    config_path: PathBuf,
    files: Mutex<Files>,
    watched: Arc<Mutex<Watched>>,
    dirs: Mutex<HashSet<PathBuf>>,
}

impl Tracker {
    /// Fails if no directory can be watched.
    fn update(&self) -> Result<(), notify::Error> {
        let mut dirs = self.dirs.lock().unwrap_or_else(PoisonError::into_inner);
        let mut failure = None;
        let mut previous = None;
        // Links can move on until their directories are watched, so look again afterwards.
        for _ in 0..MAX_LINKS {
            let files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
            let config = deciding_entries(&self.config_path, path_kind);
            let tls: Vec<PathBuf> = files
                .tls
                .iter()
                .flat_map(|p| deciding_entries(p, path_kind))
                .collect();
            let wasm: Vec<PathBuf> = files
                .wasm
                .iter()
                .flat_map(|p| deciding_entries(p, path_kind))
                .collect();
            drop(files);
            let wanted: HashSet<PathBuf> = config
                .iter()
                .chain(&tls)
                .chain(&wasm)
                .filter_map(|entry| entry.parent().map(Path::to_path_buf))
                .collect();
            let comparable_set =
                |entries: &[PathBuf]| entries.iter().map(|p| comparable(p)).collect();
            *self.watched.lock().unwrap_or_else(PoisonError::into_inner) = Watched {
                config: comparable_set(&config),
                tls: comparable_set(&tls),
                wasm: comparable_set(&wasm),
            };

            if previous.as_ref() == Some(&wanted) {
                break;
            }
            let mut watcher = self.watcher.lock().unwrap_or_else(PoisonError::into_inner);
            dirs.retain(|dir| {
                let keep = wanted.contains(dir);
                if !keep {
                    // Fails if the directory does not exist any more.
                    let _ = watcher.unwatch(dir);
                }
                keep
            });
            for new in &wanted {
                if dirs.contains(new) {
                    continue;
                }
                match watcher.watch(new, RecursiveMode::NonRecursive) {
                    Ok(()) => {
                        dirs.insert(new.clone());
                    }
                    Err(err) => {
                        warn!(dir = %new.display(), error = %err, "cannot watch directory for changes");
                        failure = Some(err);
                    }
                }
            }
            previous = Some(wanted);
        }
        match failure {
            Some(err) if dirs.is_empty() => Err(err),
            _ => Ok(()),
        }
    }
}

pub struct ConfigWatcher {
    tracker: Arc<Tracker>,
}

impl ConfigWatcher {
    /// Watches the directories of the config file and optional TLS files, and of all
    /// links that lead to them, so atomic rename/replace writes and replaced links are
    /// reliably detected on Windows and Unix.
    pub fn start(
        config_path: &Path,
        tls_paths: &[PathBuf],
        wasm_paths: &[PathBuf],
        debounce: Duration,
    ) -> Result<(Self, mpsc::Receiver<ReloadTrigger>), notify::Error> {
        let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<ReloadTrigger>();
        let (debounced_tx, debounced_rx) = mpsc::channel::<ReloadTrigger>(16);

        let watched = Arc::new(Mutex::new(Watched::default()));
        let event_watched = Arc::clone(&watched);
        let watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            let event = match res {
                Ok(ev) => ev,
                Err(err) => {
                    warn!(error = %err, "file watcher error");
                    return;
                }
            };
            if matches!(event.kind, EventKind::Access(_)) {
                return;
            }
            let trigger = event_watched
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .trigger_for(&event.paths);
            if let Some(trigger) = trigger {
                debug!(paths = ?event.paths, ?trigger, "file change detected");
                let _ = raw_tx.send(trigger);
            }
        })?;

        let tracker = Arc::new(Tracker {
            watcher: Mutex::new(watcher),
            config_path: absolute(config_path),
            files: Mutex::new(Files::new(tls_paths, wasm_paths)),
            watched,
            dirs: Mutex::new(HashSet::new()),
        });
        tracker.update()?;

        // Weak, because the watcher holds the sending end that keeps this task running.
        let task_tracker = Arc::downgrade(&tracker);
        tokio::spawn(async move {
            while let Some(trigger) = raw_rx.recv().await {
                let mut changed = trigger;
                loop {
                    tokio::select! {
                        next = raw_rx.recv() => {
                            match next {
                                Some(t) => changed = changed.and(t),
                                None => return,
                            }
                        }
                        () = tokio::time::sleep(debounce) => {
                            // Before the reload, so that no later change can be missed.
                            if let Some(tracker) = task_tracker.upgrade() {
                                let _ = tracker.update();
                            }
                            if debounced_tx.send(changed).await.is_err() {
                                return;
                            }
                            break;
                        }
                    }
                }
            }
        });

        Ok((Self { tracker }, debounced_rx))
    }

    /// Watches these TLS and WASM files from now on, instead of those given before.
    pub fn watch_files(&self, tls_paths: &[PathBuf], wasm_paths: &[PathBuf]) {
        *self
            .tracker
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Files::new(tls_paths, wasm_paths);
        // Directories that cannot be watched are logged.
        let _ = self.tracker.update();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Entries of `path` in a file system with these links, where all else exists.
    fn entries(path: &str, links: &[(&str, &str)]) -> Vec<String> {
        let links: HashMap<PathBuf, PathBuf> = links
            .iter()
            .map(|(from, to)| (from.into(), to.into()))
            .collect();
        deciding_entries(Path::new(path), |p| match links.get(p) {
            Some(target) if target == Path::new("missing") => PathKind::Missing,
            Some(target) => PathKind::Link(target.clone()),
            None => PathKind::Other,
        })
        .iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect()
    }

    #[test]
    fn every_link_on_the_way_to_a_file_is_watched() {
        assert_eq!(entries("/etc/tls/cert.pem", &[]), ["/etc/tls/cert.pem"]);
        assert_eq!(
            entries(
                "/etc/letsencrypt/live/x/cert.pem",
                &[(
                    "/etc/letsencrypt/live/x/cert.pem",
                    "../../archive/x/cert1.pem"
                )],
            ),
            [
                "/etc/letsencrypt/live/x/cert.pem",
                "/etc/letsencrypt/archive/x/cert1.pem"
            ]
        );
        assert_eq!(
            entries(
                "/tls/tls.crt",
                &[
                    ("/tls/tls.crt", "..data/tls.crt"),
                    ("/tls/..data", "..2024_01")
                ],
            ),
            ["/tls/tls.crt", "/tls/..data", "/tls/..2024_01/tls.crt"]
        );
        // `..` after a directory link means the parent of its target.
        assert_eq!(entries("/a/b/../c", &[("/a/b", "/x/y")]), ["/a/b", "/x/c"]);
    }

    #[test]
    fn broken_and_looping_links_are_watched_up_to_the_break() {
        assert_eq!(
            entries("/a/b/c", &[("/a/b", "/x/y"), ("/x", "missing")]),
            ["/a/b", "/x"]
        );
        let looping = entries("/a/b", &[("/a/b", "/a/c"), ("/a/c", "/a/b")]);
        assert_eq!(looping.len(), MAX_LINKS + 1);
    }

    #[test]
    fn config_changes_win_over_tls_changes() {
        let set = |p: &str| HashSet::from([comparable(Path::new(p))]);
        let watched = Watched {
            config: set("/a/c.toml"),
            tls: set("/a/Cert.pem"),
            wasm: set("/a/filter.wasm"),
        };
        let trigger = |paths: &[&str]| {
            watched.trigger_for(&paths.iter().map(PathBuf::from).collect::<Vec<_>>())
        };
        assert!(trigger(&["/a/other"]).is_none());
        assert!(trigger(&["/b/Cert.pem"]).is_none());
        assert!(matches!(
            trigger(&["/a/Cert.pem"]),
            Some(ReloadTrigger::TlsFileChanged)
        ));
        assert!(matches!(
            trigger(&["/a/Cert.pem", "/a/c.toml"]),
            Some(ReloadTrigger::ConfigFileChanged)
        ));
        // Reloading only the certificates would miss the filter.
        assert!(matches!(
            trigger(&["/a/Cert.pem", "/a/filter.wasm"]),
            Some(ReloadTrigger::ConfigFileChanged)
        ));
    }

    #[tokio::test]
    async fn tls_and_wasm_changes_in_quick_succession_are_both_covered() {
        for order in [["tls.pem", "f.wasm"], ["f.wasm", "tls.pem"]] {
            let dir = tempfile::tempdir().unwrap();
            let path = |name: &str| dir.path().join(name);
            for name in ["c.toml", "tls.pem", "f.wasm"] {
                std::fs::write(path(name), "a").unwrap();
            }
            let (_watcher, mut rx) = ConfigWatcher::start(
                &path("c.toml"),
                &[path("tls.pem")],
                &[path("f.wasm")],
                Duration::from_millis(300),
            )
            .unwrap();
            std::fs::write(path(order[0]), "b").unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            std::fs::write(path(order[1]), "b").unwrap();
            assert_eq!(next(&mut rx).await, ReloadTrigger::ConfigFileChanged);
        }
    }

    #[tokio::test]
    async fn watched_files_can_be_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        for name in ["old", "new"] {
            std::fs::create_dir(path(name)).unwrap();
        }
        let files = ["old/tls.pem", "new/tls.pem", "new/f.wasm"].map(path);
        for file in files.iter().chain([&path("c.toml")]) {
            std::fs::write(file, "a").unwrap();
        }
        let [old_tls, new_tls, new_wasm] = files;
        let (watcher, mut rx) = ConfigWatcher::start(
            &path("c.toml"),
            std::slice::from_ref(&old_tls),
            &[],
            Duration::from_millis(50),
        )
        .unwrap();
        watcher.watch_files(
            std::slice::from_ref(&new_tls),
            std::slice::from_ref(&new_wasm),
        );
        std::fs::write(&old_tls, "b").unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(rx.try_recv().is_err(), "the old file does not matter");
        for (file, trigger) in [
            (&new_tls, ReloadTrigger::TlsFileChanged),
            (&new_wasm, ReloadTrigger::WasmFileChanged),
        ] {
            std::fs::write(file, "b").unwrap();
            assert_eq!(next(&mut rx).await, trigger);
            tokio::time::sleep(Duration::from_millis(300)).await;
            while rx.try_recv().is_ok() {}
        }
    }

    /// On Windows a junction, which unlike a symlink needs no privilege.
    fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        assert!(
            std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .args([link, target])
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    fn unlink_dir(link: &Path) {
        if cfg!(windows) {
            std::fs::remove_dir(link).unwrap();
        } else {
            std::fs::remove_file(link).unwrap();
        }
    }

    async fn next(rx: &mut mpsc::Receiver<ReloadTrigger>) -> ReloadTrigger {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("the change was not detected"))
            .unwrap()
    }

    /// The layout of a mounted Kubernetes secret, rotated repeatedly.
    #[tokio::test]
    async fn swapped_directory_links_are_detected_every_time() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let config = root.join("aegis.toml");
        std::fs::write(&config, "").unwrap();
        let mount = root.join("tls");
        let version = |n: u32| mount.join(format!("..v{n}"));
        let data = mount.join("..data");
        for n in 0..4 {
            std::fs::create_dir_all(version(n)).unwrap();
            std::fs::write(version(n).join("tls.crt"), n.to_string()).unwrap();
        }
        link_dir(&version(0), &data);

        let cert = data.join("tls.crt");
        let (_watcher, mut rx) = ConfigWatcher::start(
            &config,
            std::slice::from_ref(&cert),
            &[],
            Duration::from_millis(50),
        )
        .unwrap();
        for n in 1..4 {
            unlink_dir(&data);
            link_dir(&version(n), &data);
            assert!(matches!(next(&mut rx).await, ReloadTrigger::TlsFileChanged));
            assert_eq!(std::fs::read_to_string(&cert).unwrap(), n.to_string());
            // Removing and creating the link can fall into two debounce windows.
            tokio::time::sleep(Duration::from_millis(300)).await;
            while rx.try_recv().is_ok() {}
        }

        // The file that the link now leads to is watched as well.
        std::fs::write(version(3).join("tls.crt"), "new").unwrap();
        assert!(matches!(next(&mut rx).await, ReloadTrigger::TlsFileChanged));
    }
}
