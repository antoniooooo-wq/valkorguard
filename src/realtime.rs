//! Protección en tiempo real: vigila carpetas y analiza archivos nuevos, modificados, copiados o renombrados.
use crate::clam::{self, Threat};
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub enum RtEvent {
    Threat { threat: Threat, download: bool },
    Scanned(usize),
    /// Descarga (o archivo con Mark of the Web) limpia, para el aviso discreto.
    CleanDownload { name: String },
}

pub struct Realtime {
    _watcher: notify::RecommendedWatcher,
    stop: Arc<AtomicBool>,
    pub rx: Receiver<RtEvent>,
    pub folders: Vec<PathBuf>,
}

impl Drop for Realtime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

const MAX_FILE: u64 = 200 * 1024 * 1024;
const QUIET: Duration = Duration::from_millis(1500);
const MAX_WAIT: Duration = Duration::from_secs(90);

struct PendingFile {
    last: Instant,
    first: Instant,
}

fn is_partial(p: &Path) -> bool {
    let l = p.to_string_lossy().to_lowercase();
    l.ends_with(".crdownload")
        || l.ends_with(".part")
        || l.ends_with(".tmp")
        || l.ends_with(".opdownload")
        || l.ends_with(".download")
        || l.ends_with(".partial")
        || l.ends_with(".!ut")
}

fn ignored(p: &Path) -> bool {
    let l = p.to_string_lossy().to_lowercase();
    l.contains(r"\programdata\valkorguard")
        || l.contains(r"\clamav-scan\")
        || l.ends_with(".quar")
        || l.ends_with(".log")
        || l.ends_with(".etl")
        || l.ends_with(".vgblocked")
        || is_partial(p)
        || crate::exclusions::is_excluded(p)
}

pub fn is_exe_or_archive(p: &Path) -> bool {
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    matches!(
        ext.as_str(),
        "exe"
            | "msi"
            | "dll"
            | "scr"
            | "com"
            | "cpl"
            | "cmd"
            | "bat"
            | "ps1"
            | "js"
            | "vbs"
            | "hta"
            | "zip"
            | "rar"
            | "7z"
            | "iso"
            | "img"
            | "gz"
            | "tar"
            | "cab"
            | "msix"
            | "appx"
            | "jar"
            | "apk"
            | "wim"
    )
}

/// Mark of the Web (Zone.Identifier): ZoneId 3 o 4 = venida de Internet.
pub fn has_motw(path: &Path) -> bool {
    let ads = format!("{}:Zone.Identifier", path.display());
    let Ok(s) = std::fs::read_to_string(&ads) else {
        return false;
    };
    let l = s.to_lowercase();
    l.contains("zoneid=3") || l.contains("zoneid=4")
}

pub fn is_under_downloads(path: &Path) -> bool {
    let Some(dl) = crate::settings::downloads_dir() else {
        return false;
    };
    let p = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let d = dl.to_string_lossy().replace('/', "\\").to_lowercase();
    p.starts_with(&d)
}

fn is_download(path: &Path) -> bool {
    has_motw(path) || is_under_downloads(path)
}

fn is_unlocked(path: &Path) -> bool {
    #[cfg(windows)]
    {
        OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        OpenOptions::new().read(true).open(path).is_ok()
    }
}

fn queue(map: &mut HashMap<PathBuf, PendingFile>, path: PathBuf) {
    if ignored(&path) || map.len() >= 5000 {
        return;
    }
    let now = Instant::now();
    map.entry(path)
        .and_modify(|e| e.last = now)
        .or_insert(PendingFile { last: now, first: now });
}

pub fn start(folders: Vec<PathBuf>, ctx: eframe::egui::Context) -> Result<Realtime, String> {
    let pending: Arc<Mutex<HashMap<PathBuf, PendingFile>>> = Arc::new(Mutex::new(HashMap::new()));
    let p2 = Arc::clone(&pending);
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if let Ok(ev) = res {
            if matches!(
                ev.kind,
                EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any
            ) {
                if let Ok(mut m) = p2.lock() {
                    for path in ev.paths {
                        queue(&mut m, path);
                    }
                }
            }
        }
    })
    .map_err(|e| e.to_string())?;
    let mut watching = Vec::new();
    for f in &folders {
        if f.is_dir() && watcher.watch(f, RecursiveMode::Recursive).is_ok() {
            watching.push(f.clone());
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let stop2 = Arc::clone(&stop);
    thread::Builder::new()
        .name("realtime-scan".into())
        .spawn(move || {
            crate::yara::lower_priority();
            scan_loop(pending, stop2, tx, ctx)
        })
        .map_err(|e| e.to_string())?;
    crate::applog(&format!("tiempo real: vigilando {} carpetas", watching.len()));
    Ok(Realtime {
        _watcher: watcher,
        stop,
        rx,
        folders: watching,
    })
}

fn scan_loop(
    pending: Arc<Mutex<HashMap<PathBuf, PendingFile>>>,
    stop: Arc<AtomicBool>,
    tx: Sender<RtEvent>,
    ctx: eframe::egui::Context,
) {
    while !stop.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(800));
        crate::yara::release_if_idle(Duration::from_secs(90));
        crate::bazaar::release_if_idle(Duration::from_secs(90));
        let ready: Vec<PathBuf> = match pending.lock() {
            Ok(mut m) => {
                let now = Instant::now();
                let mut keys = Vec::new();
                let mut stale = Vec::new();
                for (k, e) in m.iter() {
                    if now.duration_since(e.last) < QUIET && now.duration_since(e.first) < MAX_WAIT {
                        continue;
                    }
                    if !k.is_file() {
                        stale.push(k.clone());
                        continue;
                    }
                    let meta = match k.metadata() {
                        Ok(x) if x.is_file() && x.len() > 0 && x.len() < MAX_FILE => x,
                        _ => {
                            stale.push(k.clone());
                            continue;
                        }
                    };
                    let _ = meta;
                    if !is_unlocked(k) && now.duration_since(e.first) < MAX_WAIT {
                        continue;
                    }
                    keys.push(k.clone());
                    if keys.len() >= 40 {
                        break;
                    }
                }
                for k in &stale {
                    m.remove(k);
                }
                for k in &keys {
                    m.remove(k);
                }
                keys
            }
            Err(_) => continue,
        };
        if ready.is_empty() || stop.load(Ordering::SeqCst) {
            continue;
        }
        // Motor residente (carga bajo demanda y se libera solo a los minutos); si no se puede, clamscan directo.
        let liviano = crate::settings::load().memory_mode == crate::settings::MemoryMode::Liviano;
        let use_daemon = !liviano && clam::clamdscan_exe().is_file() && clam::ensure_clamd();
        let ready: Vec<PathBuf> = if use_daemon {
            ready.into_iter().filter(|p| !crate::exclusions::is_excluded(p)).collect()
        } else {
            ready
        };
        if ready.is_empty() {
            continue;
        }
        let mut cmd;
        if use_daemon {
            cmd = Command::new(clam::clamdscan_exe());
            cmd.arg("--no-summary")
                .arg("--infected")
                .arg(format!("--config-file={}", clam::clamd_conf_path().display()))
                .current_dir(clam::clam_dir())
                .args(&ready);
        } else {
            let exe = clam::clamscan_exe();
            if !exe.is_file() {
                continue;
            }
            cmd = Command::new(&exe);
            cmd.arg("--no-summary")
                .arg("--infected")
                .arg(format!("--database={}", clam::db_dir().display()))
                .args(crate::exclusions::clamscan_args())
                .args(&ready);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            cmd.creation_flags(clam::CREATE_NO_WINDOW | 0x0000_4000);
        }
        let out = cmd.spawn().and_then(|child| {
            clam::bind_to_app_job(&child);
            child.wait_with_output()
        });
        if use_daemon {
            clam::touch_clamd();
        }
        if let Ok(out) = out {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut infected = std::collections::HashSet::new();
            for line in text.lines() {
                if let Some(t) = Threat::from_found_line(line.trim()) {
                    infected.insert(t.path.replace('/', "\\").to_lowercase());
                    let download = is_download(Path::new(&t.path));
                    let _ = tx.send(RtEvent::Threat { threat: t, download });
                }
            }
            // Revisión adicional (reglas y lista de malware conocido) de lo que el motor principal dio por limpio.
            if crate::settings::load().extra_engine {
                for p in &ready {
                    let key = p.to_string_lossy().replace('/', "\\").to_lowercase();
                    if infected.contains(&key) {
                        continue;
                    }
                    let download = is_download(p);
                    let mut hit: Option<Threat> = None;
                    if download {
                        hit = crate::bazaar::check_file(p);
                    }
                    if hit.is_none() && crate::yara::available() {
                        if let Some(rule) = crate::yara::scan_one(p) {
                            hit = Some(crate::yara::as_threat(p, &rule));
                        }
                    }
                    if let Some(t) = hit {
                        infected.insert(key);
                        let _ = tx.send(RtEvent::Threat { threat: t, download });
                    }
                }
            }
            for p in &ready {
                let key = p.to_string_lossy().replace('/', "\\").to_lowercase();
                if infected.contains(&key) {
                    continue;
                }
                if is_download(p) && is_exe_or_archive(p) {
                    let name = p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| p.display().to_string());
                    let _ = tx.send(RtEvent::CleanDownload { name });
                }
            }
            let _ = tx.send(RtEvent::Scanned(ready.len()));
            ctx.request_repaint();
        }
    }
}
