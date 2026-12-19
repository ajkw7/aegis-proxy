use crate::schema::ProxyConfig;
use crate::validate::ConfigError;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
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

#[derive(Debug, Clone)]
pub enum ReloadTrigger {
    ConfigFileChanged,
    TlsFileChanged,
}

pub struct ConfigWatcher {
    _watcher: RecommendedWatcher,
}

impl ConfigWatcher {
    /// Watches the parent directories of the config file and optional TLS files
    /// so atomic rename/replace writes are reliably detected on Windows and Unix.
    pub fn start(
        config_path: &Path,
        tls_paths: &[PathBuf],
        debounce: Duration,
    ) -> Result<(Self, mpsc::Receiver<ReloadTrigger>), notify::Error> {
        let (raw_tx, mut raw_rx) = mpsc::channel::<ReloadTrigger>(32);
        let (debounced_tx, debounced_rx) = mpsc::channel::<ReloadTrigger>(16);

        let config_abs = std::fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
        let config_name = config_abs.file_name().map(|s| s.to_os_string());

        let mut tls_names = HashSet::new();
        let mut parent_dirs = HashSet::new();

        if let Some(parent) = config_abs.parent() {
            parent_dirs.insert(parent.to_path_buf());
        }
        for p in tls_paths {
            let abs = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            if let Some(name) = abs.file_name() {
                tls_names.insert(name.to_os_string());
            }
            if let Some(parent) = abs.parent() {
                parent_dirs.insert(parent.to_path_buf());
            }
        }

        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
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
            for path in &event.paths {
                let name = path.file_name();
                if name.is_some() && name == config_name.as_deref() {
                    debug!(path = %path.display(), "config file change detected");
                    let _ = raw_tx.try_send(ReloadTrigger::ConfigFileChanged);
                    return;
                }
                if let Some(n) = name
                    && tls_names.contains(n)
                {
                    debug!(path = %path.display(), "TLS file change detected");
                    let _ = raw_tx.try_send(ReloadTrigger::TlsFileChanged);
                    return;
                }
            }
        })?;

        for dir in parent_dirs {
            if dir.exists() {
                watcher.watch(&dir, RecursiveMode::NonRecursive)?;
            }
        }

        tokio::spawn(async move {
            while let Some(trigger) = raw_rx.recv().await {
                let mut latest = trigger;
                loop {
                    tokio::select! {
                        next = raw_rx.recv() => {
                            match next {
                                Some(t) => {
                                    // Prefer ConfigFileChanged if both arrive in the window.
                                    if matches!(t, ReloadTrigger::ConfigFileChanged) {
                                        latest = t;
                                    }
                                }
                                None => return,
                            }
                        }
                        () = tokio::time::sleep(debounce) => {
                            if debounced_tx.send(latest).await.is_err() {
                                return;
                            }
                            break;
                        }
                    }
                }
            }
        });

        Ok((Self { _watcher: watcher }, debounced_rx))
    }
}
