use chrono::{Datelike, DateTime, Duration, Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration as StdDuration, Instant, SystemTime};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;

/// Locate a ClamAV *installation* at runtime. Valkorguard never ships or links libclamav.
/// Order: env, valkorguard.json, registry, PATH, well-known directories.
pub fn clam_dir() -> PathBuf {
    CLAM_DIR.get_or_init(discover_clam_dir).clone()
}

static CLAM_DIR: OnceLock<PathBuf> = OnceLock::new();

fn looks_like_clam_dir(dir: &Path) -> bool {
    dir.join("clamscan.exe").is_file() && dir.join("freshclam.exe").is_file()
}

fn dir_from_exe(exe: PathBuf) -> Option<PathBuf> {
    let dir = exe.parent()?.to_path_buf();
    looks_like_clam_dir(&dir).then_some(dir)
}

fn from_registry() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        const UNINST: &[&str] = &[
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ];
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for path in UNINST {
            let Ok(uninst) = hklm.open_subkey(path) else { continue };
            for key in uninst.enum_keys().filter_map(|k| k.ok()) {
                let Ok(sub) = uninst.open_subkey(&key) else { continue };
                let name: String = sub.get_value("DisplayName").unwrap_or_default();
                if !name.to_lowercase().contains("clamav") {
                    continue;
                }
                if let Ok(loc) = sub.get_value::<String, _>("InstallLocation") {
                    let dir = PathBuf::from(loc.trim().trim_matches('"'));
                    if looks_like_clam_dir(&dir) {
                        return Some(dir);
                    }
                }
                if let Ok(icon) = sub.get_value::<String, _>("DisplayIcon") {
                    let icon = icon.trim().trim_matches('"');
                    let exe = PathBuf::from(icon.split(',').next().unwrap_or(icon));
                    if let Some(dir) = dir_from_exe(exe) {
                        return Some(dir);
                    }
                }
            }
        }
    }
    None
}

fn which_exe(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for p in std::env::split_paths(&paths) {
        let cand = p.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn discover_clam_dir() -> PathBuf {
    if let Ok(v) = std::env::var("VALKORGUARD_CLAMAV") {
        let p = PathBuf::from(v);
        if looks_like_clam_dir(&p) {
            return p;
        }
    }
    if let Ok(v) = std::env::var("CLAMAV_HOME").or_else(|_| std::env::var("CLAMAV_PATH")) {
        let p = PathBuf::from(v);
        if looks_like_clam_dir(&p) {
            return p;
        }
    }
    for cfg in [
        PathBuf::from(r"C:\ProgramData\Valkorguard\config\valkorguard.json"),
        PathBuf::from(r"C:\ClamAV-Scan\valkorguard.json"),
    ] {
        if let Ok(txt) = std::fs::read_to_string(&cfg) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                if let Some(s) = v.get("clamav_dir").and_then(|x| x.as_str()) {
                    if !s.is_empty() {
                        let p = PathBuf::from(s);
                        if looks_like_clam_dir(&p) {
                            return p;
                        }
                    }
                }
            }
        }
    }
    if let Some(p) = from_registry() {
        return p;
    }
    if let Some(found) = which_exe("clamscan.exe") {
        if let Some(dir) = dir_from_exe(found) {
            return dir;
        }
    }
    for cand in [
        r"C:\Program Files\ClamAV",
        r"C:\Program Files (x86)\ClamAV",
        r"C:\ClamAV",
    ] {
        let p = PathBuf::from(cand);
        if looks_like_clam_dir(&p) {
            return p;
        }
    }
    PathBuf::from(r"C:\Program Files\ClamAV")
}

pub const INSTALL_DIR: &str = r"C:\Program Files\Valkorguard";
pub const DATA_ROOT: &str = r"C:\ProgramData\Valkorguard";
pub const EXE_PATH: &str = r"C:\Program Files\Valkorguard\Valkorguard.exe";

pub fn install_dir() -> PathBuf {
    PathBuf::from(INSTALL_DIR)
}
pub fn data_root() -> PathBuf {
    PathBuf::from(DATA_ROOT)
}
/// App data root (quarantine, logs, config, signature database).
pub fn scan_root() -> PathBuf {
    data_root()
}
pub fn config_dir() -> PathBuf {
    data_root().join("config")
}
pub fn db_dir() -> PathBuf {
    data_root().join("database")
}
pub fn logs_dir() -> PathBuf {
    data_root().join("logs")
}
pub fn freshclam_conf() -> PathBuf {
    config_dir().join("freshclam.conf")
}
pub fn clamscan_exe() -> PathBuf {
    clam_dir().join("clamscan.exe")
}
pub fn freshclam_exe() -> PathBuf {
    clam_dir().join("freshclam.exe")
}
pub fn clamd_exe() -> PathBuf {
    clam_dir().join("clamd.exe")
}
pub fn clamdscan_exe() -> PathBuf {
    clam_dir().join("clamdscan.exe")
}
pub fn clamd_conf() -> PathBuf {
    clam_dir().join("clamd.conf")
}
pub fn last_scan_path() -> PathBuf {
    logs_dir().join("last-scan.json")
}

pub fn ensure_dirs() {
    for d in [
        data_root(),
        logs_dir(),
        db_dir(),
        config_dir(),
        data_root().join("cuarentena"),
    ] {
        let _ = fs::create_dir_all(&d);
    }
    write_freshclam_conf();
}

fn write_freshclam_conf() {
    let db = db_dir();
    let log = logs_dir().join("freshclam.log");
    // Forward slashes are accepted by freshclam on Windows and avoid escaping issues.
    let db_s = db.to_string_lossy().replace('\\', "/");
    let log_s = log.to_string_lossy().replace('\\', "/");
    let body = format!(
        "# Valkorguard — configuración de actualización de firmas\n\
DatabaseDirectory {db_s}\n\
UpdateLogFile {log_s}\n\
LogTime yes\n\
LogRotate yes\n\
DNSDatabaseInfo current.cvd.clamav.net\n\
DatabaseMirror database.clamav.net\n\
Foreground yes\n"
    );
    let path = freshclam_conf();
    match fs::read_to_string(&path) {
        Ok(existing) if existing.contains(&db_s) && existing.contains("DatabaseDirectory") => {}
        _ => {
            let _ = fs::write(&path, body);
        }
    }
}

const CLAMD_PORT: u16 = 3318;

struct ClamdCtrl {
    child: Option<Child>,
    last_use: Instant,
    /// True if this process started the daemon (so we may stop it when idle).
    ours: bool,
}

fn clamd_ctrl() -> &'static Mutex<ClamdCtrl> {
    static C: OnceLock<Mutex<ClamdCtrl>> = OnceLock::new();
    C.get_or_init(|| {
        Mutex::new(ClamdCtrl {
            child: None,
            last_use: Instant::now(),
            ours: false,
        })
    })
}

fn clamd_threads() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(2)
        .clamp(2, 8)
}

pub fn clamd_conf_path() -> PathBuf {
    config_dir().join("clamd.conf")
}

static CLAMD_MEDIA: AtomicBool = AtomicBool::new(false);

/// Tope para archivos de multimedia: clamdscan no puede leer (stat) archivos de más de 2 GB.
pub const MEDIA_MAX_BYTES: u64 = 2000 * 1024 * 1024;

fn write_clamd_conf(media: bool) {
    let db = db_dir().to_string_lossy().replace('\\', "/");
    let log = logs_dir().join("clamd.log").to_string_lossy().replace('\\', "/");
    let pid = data_root().join("clamd.pid").to_string_lossy().replace('\\', "/");
    let tmp = data_root().join("tmp").to_string_lossy().replace('\\', "/");
    let _ = fs::create_dir_all(data_root().join("tmp"));
    let threads = clamd_threads();
    let queue = (threads * 8).max(16);
    let excludes = crate::exclusions::clamd_exclude_lines();
    // Con multimedia: límites de ~2 GB y más tiempo por archivo. Solo se aplican cuando hace falta.
    let limits = if media {
        "MaxFileSize 2000M\nMaxScanSize 2000M\nStreamMaxLength 2000M\nMaxScanTime 900000\n"
    } else {
        ""
    };
    let body = format!(
        "# Valkorguard — motor residente (solo localhost)\n\
TCPSocket {CLAMD_PORT}\n\
TCPAddr 127.0.0.1\n\
DatabaseDirectory {db}\n\
LogFile {log}\n\
PidFile {pid}\n\
TemporaryDirectory {tmp}\n\
LogTime yes\n\
LogFileMaxSize 2M\n\
LogRotate yes\n\
MaxThreads {threads}\n\
MaxQueue {queue}\n\
ConcurrentDatabaseReload no\n\
Foreground yes\n\
ExitOnOOM yes\n\
{limits}{excludes}"
    );
    CLAMD_MEDIA.store(media, Ordering::SeqCst);
    let path = clamd_conf_path();
    let _ = fs::write(&path, body);
}

/// Is the resident engine answering on localhost?
pub fn clamd_ready() -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], CLAMD_PORT));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, StdDuration::from_millis(200)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(StdDuration::from_millis(400)));
    let _ = s.set_write_timeout(Some(StdDuration::from_millis(400)));
    if s.write_all(b"zPING\0").is_err() {
        return false;
    }
    let mut buf = [0u8; 32];
    match s.read(&mut buf) {
        Ok(n) if n >= 4 => String::from_utf8_lossy(&buf[..n]).contains("PONG"),
        _ => false,
    }
}

pub fn touch_clamd() {
    let pid = if let Ok(mut g) = clamd_ctrl().lock() {
        g.last_use = Instant::now();
        g.child.as_ref().map(|c| c.id())
    } else {
        None
    };
    if let Some(pid) = pid {
        apply_clamd_affinity(pid);
    }
}

/// En modo juego el motor residente usa un solo núcleo; fuera de él, todos.
#[cfg(windows)]
fn apply_clamd_affinity(pid: u32) {
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn GetProcessAffinityMask(h: isize, proc_mask: *mut usize, sys_mask: *mut usize) -> i32;
        fn SetProcessAffinityMask(h: isize, mask: usize) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_SET_INFORMATION: u32 = 0x0200;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, 0, pid);
        if h == 0 {
            return;
        }
        let (mut pm, mut sm) = (0usize, 0usize);
        if GetProcessAffinityMask(h, &mut pm, &mut sm) != 0 && sm != 0 {
            let want = if crate::game::is_active() {
                1usize << (usize::BITS - 1 - sm.leading_zeros())
            } else {
                sm
            };
            if pm != want {
                SetProcessAffinityMask(h, want);
            }
        }
        CloseHandle(h);
    }
}
#[cfg(not(windows))]
fn apply_clamd_affinity(_pid: u32) {}

fn reap_clamd(ctrl: &mut ClamdCtrl) {
    if let Some(c) = ctrl.child.as_mut() {
        if let Ok(Some(_)) = c.try_wait() {
            ctrl.child = None;
            ctrl.ours = false;
        }
    }
}

/// Start clamd if needed and wait until it answers (or give up). Safe to call often.
pub fn ensure_clamd() -> bool {
    ensure_clamd_with(false)
}

/// Igual que `ensure_clamd`, pero con `media` deja el motor con los límites altos (archivos grandes).
/// Si el motor ya corre con los límites normales y es nuestro, se reinicia una vez.
pub fn ensure_clamd_with(media: bool) -> bool {
    if clamd_ready() {
        if media && !CLAMD_MEDIA.load(Ordering::SeqCst) {
            let mut g = clamd_ctrl().lock().unwrap_or_else(|e| e.into_inner());
            if g.ours {
                if let Some(mut c) = g.child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                g.ours = false;
                drop(g);
                let t0 = Instant::now();
                while clamd_ready() && t0.elapsed() < StdDuration::from_secs(5) {
                    thread::sleep(StdDuration::from_millis(100));
                }
            } else {
                return true;
            }
        } else {
            touch_clamd();
            return true;
        }
    }
    let exe = clamd_exe();
    if !exe.is_file() {
        return false;
    }
    write_clamd_conf(media || CLAMD_MEDIA.load(Ordering::SeqCst));
    {
        let mut g = clamd_ctrl().lock().unwrap_or_else(|e| e.into_inner());
        reap_clamd(&mut g);
        if g.child.is_none() {
            let mut cmd = Command::new(&exe);
            cmd.arg(format!("--config-file={}", clamd_conf_path().display()))
                .current_dir(clam_dir())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(windows)]
            {
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            match cmd.spawn() {
                Ok(c) => {
                    bind_to_app_job(&c);
                    set_below_normal(&c);
                    g.child = Some(c);
                    g.ours = true;
                    g.last_use = Instant::now();
                }
                Err(_) => return false,
            }
        }
    }
    let deadline = Instant::now() + StdDuration::from_secs(20);
    while Instant::now() < deadline {
        if clamd_ready() {
            touch_clamd();
            return true;
        }
        thread::sleep(StdDuration::from_millis(200));
    }
    false
}

/// Load signatures in the background (only called when a second quick scan arrives soon after the first).
fn warm_clamd_async() {
    let _ = thread::Builder::new().name("clamd-warm".into()).spawn(|| {
        let _ = ensure_clamd();
    });
}

/// True while the resident engine process started by this app is alive.
pub fn clamd_running() -> bool {
    let mut g = clamd_ctrl().lock().unwrap_or_else(|e| e.into_inner());
    reap_clamd(&mut g);
    g.child.is_some()
}

/// Stop our resident engine after it has been idle. Never kills a clamd we did not start.
pub fn stop_clamd_if_idle(idle: StdDuration) {
    let mut g = clamd_ctrl().lock().unwrap_or_else(|e| e.into_inner());
    if !g.ours {
        return;
    }
    if g.last_use.elapsed() < idle {
        return;
    }
    if let Some(mut c) = g.child.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    g.ours = false;
    CLAMD_MEDIA.store(false, Ordering::SeqCst);
}

/// SHA-256 of a file via certutil (no extra crate). Returns lowercase hex.
pub fn sha256_file(path: &Path) -> Option<String> {
    let path_s = path.to_str()?;
    let mut cmd = Command::new("certutil");
    cmd.args(["-hashfile", path_s, "SHA256"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let hash: String = line
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_lowercase();
        if hash.len() == 64 {
            return Some(hash);
        }
    }
    None
}

pub fn reveal_in_explorer(path: &Path) {
    let target = if path.exists() {
        path.to_path_buf()
    } else {
        path.parent().unwrap_or(path).to_path_buf()
    };
    let mut cmd = Command::new("explorer");
    if target.is_file() {
        cmd.arg(format!("/select,{}", target.display()));
    } else {
        cmd.arg(&target);
    }
    let _ = cmd.spawn();
}

/// Single file or context-menu scan: use the resident engine when possible.
pub fn start_targeted_scan(targets: Vec<PathBuf>) -> Result<RunningJob, String> {
    if targets.is_empty() {
        return Err("No hay archivos para escanear.".into());
    }
    // Nunca bloquea la interfaz cargando el motor: si ya está listo se usa (1-2 s); si no, clamscan
    // directo (libera la memoria al terminar). Si llega otro análisis pronto, se deja el motor listo.
    if clamd_ready() && clamdscan_exe().is_file() {
        match start_clamdscan(targets.clone()) {
            Ok(job) => return Ok(job),
            Err(e) => {
                crate::applog(&format!("clamdscan no se pudo usar, se usa el motor directo: {e}"));
            }
        }
    } else {
        static LAST: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
        let m = LAST.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = m.lock() {
            if g.map(|t| t.elapsed() < StdDuration::from_secs(180)).unwrap_or(false) {
                warm_clamd_async();
            }
            *g = Some(Instant::now());
        }
    }
    start_scan_mode(targets, false)
}

fn start_clamdscan(targets: Vec<PathBuf>) -> Result<RunningJob, String> {
    ensure_dirs();
    let exe = clamdscan_exe();
    if !exe.is_file() {
        return Err("No se encontró clamdscan.".into());
    }
    let stamp = Local::now().format("%Y-%m-%d-%H%M%S").to_string();
    let log_path = logs_dir().join(format!("scan-{stamp}.log"));
    let mut cmd = Command::new(&exe);
    cmd.arg(format!("--config-file={}", clamd_conf_path().display()))
        .arg("--multiscan")
        .arg(format!("--log={}", log_path.display()))
        .current_dir(clam_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for t in &targets {
        cmd.arg(t);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    touch_clamd();
    let job = spawn_job(cmd, JobKind::Scan, Some(log_path), targets.clone())?;
    spawn_counter(targets, Arc::clone(&job.progress), Arc::clone(&job.cancel));
    Ok(job)
}

#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    pub scanned_files: u64,
    pub infected: u64,
    pub data_scanned: String,
    pub time_secs: f64,
}

pub fn parse_scan_summary(path: &Path) -> Option<ScanSummary> {
    let raw = fs::read(path).ok()?;
    let text = decode_bytes(&raw);
    let mut s = ScanSummary::default();
    let mut found = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Scanned files:") {
            s.scanned_files = rest.trim().replace(',', "").parse().unwrap_or(0);
            found = true;
        } else if let Some(rest) = line.strip_prefix("Infected files:") {
            s.infected = rest.trim().replace(',', "").parse().unwrap_or(0);
            found = true;
        } else if let Some(rest) = line.strip_prefix("Data scanned:") {
            s.data_scanned = rest.trim().to_string();
            found = true;
        } else if let Some(rest) = line.strip_prefix("Time:") {
            let t = rest.trim();
            if let Some(num) = t.split_whitespace().next() {
                s.time_secs = num.replace(',', ".").parse().unwrap_or(0.0);
            }
            found = true;
        }
    }
    found.then_some(s)
}

pub fn read_text_lossy(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    Some(decode_bytes(&raw))
}

fn decode_bytes(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    raw.iter().copied().map(cp1252_char).collect()
}

fn decode_line(raw: &[u8]) -> String {
    let end = raw
        .iter()
        .rposition(|b| *b != b'\n' && *b != b'\r')
        .map(|i| i + 1)
        .unwrap_or(0);
    decode_bytes(&raw[..end])
}

fn cp1252_char(b: u8) -> char {
    if b < 0x80 {
        return b as char;
    }
    // Windows-1252 for 0x80-0x9F; Latin-1 for 0xA0-0xFF.
    match b {
        0x80 => '\u{20AC}',
        0x81 => '\u{0081}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8D => '\u{008D}',
        0x8E => '\u{017D}',
        0x8F => '\u{008F}',
        0x90 => '\u{0090}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9D => '\u{009D}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        _ => b as char,
    }
}

pub fn is_noisy_engine_line(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("libclamav warning: can't open file")
        || l.contains("can't open file")
        || l.contains("can't get file status")
        || l.contains("can't access file")
        || l.contains("can't lstat")
        || l.contains("can't stat")
        || l.contains("lstat() failed")
        || l.contains("stat failed")
        || l.contains("empty file")
        || l.contains("warned about")
}


/// Análisis rápido: zonas donde suele llegar o arrancar malware.
pub fn quick_scan_targets() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if p.exists() && !v.iter().any(|x| x.as_os_str().eq_ignore_ascii_case(p.as_os_str())) {
            v.push(p);
        }
    };
    if let Some(p) = crate::settings::downloads_dir() { add(p); }
    if let Some(p) = crate::settings::desktop_dir() { add(p); }
    add(crate::settings::temp_dir());
    if let Ok(appdata) = std::env::var("APPDATA") {
        add(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        add(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    for exe in run_key_targets() {
        add(exe);
    }
    v
}

/// Ejecutables que arrancan con Windows (claves Run de usuario y máquina).
fn run_key_targets() -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;
        for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            let Ok(k) = RegKey::predef(root).open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run") else { continue };
            for (_, val) in k.enum_values().filter_map(|r| r.ok()) {
                let s = val.to_string();
                let s = s.trim();
                let path = if let Some(rest) = s.strip_prefix('"') {
                    rest.split('"').next().unwrap_or("").to_string()
                } else {
                    let lower = s.to_ascii_lowercase();
                    match lower.find(".exe") {
                        Some(i) => s[..i + 4].to_string(),
                        None => s.split_whitespace().next().unwrap_or("").to_string(),
                    }
                };
                let p = PathBuf::from(path);
                if p.is_file() {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Análisis profundo: todas las unidades fijas.
pub fn deep_scan_targets() -> Vec<PathBuf> {
    let mut v = Vec::new();
    for l in b'C'..=b'Z' {
        let root = PathBuf::from(format!("{}:\\", l as char));
        if root.exists() && is_fixed_drive(l as char) {
            v.push(root);
        }
    }
    if v.is_empty() {
        v = default_scan_targets();
    }
    v
}

fn is_fixed_drive(letter: char) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        extern "system" {
            fn GetDriveTypeW(root: *const u16) -> u32;
        }
        const DRIVE_FIXED: u32 = 3;
        let w: Vec<u16> = std::ffi::OsStr::new(&format!("{letter}:\\"))
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe { GetDriveTypeW(w.as_ptr()) == DRIVE_FIXED }
    }
    #[cfg(not(windows))]
    {
        let _ = letter;
        true
    }
}

pub fn default_scan_targets() -> Vec<PathBuf> {
    let mut targets = Vec::new();
    if Path::new(r"C:\Users").exists() {
        targets.push(PathBuf::from(r"C:\Users"));
    }
    if Path::new(r"D:\").exists() {
        targets.push(PathBuf::from(r"D:\"));
    }
    targets
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Protected,
    Threats,
    Stale,
    Ready,
    Missing,
}

#[derive(Debug, Clone)]
pub struct ClamInfo {
    pub installed: bool,
    pub version: String,
    pub daily_version: String,
    pub signatures: Option<u64>,
    pub sigs_updated: Option<DateTime<Local>>,
    pub sigs_fresh: bool,
    pub last_scan: Option<LastScan>,
}

impl Default for ClamInfo {
    fn default() -> Self {
        Self {
            installed: false,
            version: String::new(),
            daily_version: String::new(),
            signatures: None,
            sigs_updated: None,
            sigs_fresh: false,
            last_scan: None,
        }
    }
}

impl ClamInfo {
    pub fn health(&self) -> Health {
        if !self.installed {
            return Health::Missing;
        }
        if let Some(scan) = &self.last_scan {
            if scan.infected > 0 {
                return Health::Threats;
            }
            if self.sigs_fresh {
                return Health::Protected;
            }
            return Health::Stale;
        }
        if self.sigs_fresh {
            Health::Ready
        } else {
            Health::Stale
        }
    }

    pub fn headline(&self) -> &'static str {
        match self.health() {
            Health::Protected => "Protegido",
            Health::Threats => "Se encontraron amenazas",
            Health::Stale => "Firmas desactualizadas",
            Health::Ready => "Listo para escanear",
            Health::Missing => "No se encontró el motor de análisis",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastScan {
    pub ended_at: String,
    pub targets: Vec<String>,
    pub infected: u64,
    pub scanned_files: u64,
    pub log_path: String,
    pub exit_code: i32,
    pub cancelled: bool,
    #[serde(default)]
    pub duration_secs: u64,
    #[serde(default)]
    pub data_scanned: String,
}

impl LastScan {
    pub fn ended_local(&self) -> Option<DateTime<Local>> {
        DateTime::parse_from_rfc3339(&self.ended_at)
            .ok()
            .map(|d| d.with_timezone(&Local))
    }
}

pub fn load_info() -> ClamInfo {
    ensure_dirs();
    let mut info = ClamInfo::default();
    info.installed = clamscan_exe().is_file() && freshclam_exe().is_file();
    if !info.installed {
        info.last_scan = load_last_scan();
        return info;
    }

    info.version = query_version();
    // ClamAV 1.5.5/28199/Wed Dec  2 03:27:10 2026
    if let Some(rest) = info.version.strip_prefix("ClamAV ") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() >= 2 {
            info.daily_version = parts[1].trim().to_string();
        }
    }

    if let Ok(meta) = fs::metadata(db_dir().join("daily.cvd")) {
        if let Ok(mtime) = meta.modified() {
            info.sigs_updated = system_time_to_local(mtime);
        }
    }
    if info.sigs_updated.is_none() {
        if let Ok(meta) = fs::metadata(logs_dir().join("freshclam.log")) {
            if let Ok(mtime) = meta.modified() {
                info.sigs_updated = system_time_to_local(mtime);
            }
        }
    }
    if let Some(dt) = info.sigs_updated {
        let age = Local::now() - dt;
        info.sigs_fresh = age.num_hours() < 72;
    }

    info.signatures = count_signatures_hint();
    info.last_scan = load_last_scan();
    info
}

fn system_time_to_local(t: SystemTime) -> Option<DateTime<Local>> {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs() as i64;
    Local.timestamp_opt(secs, 0).single()
}

fn query_version() -> String {
    let mut cmd = Command::new(clamscan_exe());
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match cmd.output() {
        Ok(out) => {
            let s = String::from_utf8_lossy(&out.stdout);
            s.lines()
                .next()
                .unwrap_or("ClamAV")
                .trim()
                .to_string()
        }
        Err(_) => "ClamAV".to_string(),
    }
}

fn count_signatures_hint() -> Option<u64> {
    // Prefer last freshclam log line like "daily.cvd updated (version: 28199, sigs: 355836, ...)"
    let log = logs_dir().join("freshclam.log");
    let text = fs::read_to_string(log).ok()?;
    let mut total = 0u64;
    let mut found = false;
    for line in text.lines() {
        if let Some(n) = extract_sigs(line) {
            if line.contains("daily") || line.contains("main") || line.contains("bytecode") {
                total += n;
                found = true;
            }
        }
    }
    if found {
        Some(total)
    } else {
        None
    }
}

fn extract_sigs(line: &str) -> Option<u64> {
    let key = "sigs: ";
    let i = line.find(key)?;
    let rest = &line[i + key.len()..];
    let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

pub fn load_last_scan() -> Option<LastScan> {
    if let Ok(txt) = fs::read_to_string(last_scan_path()) {
        if let Ok(s) = serde_json::from_str::<LastScan>(&txt) {
            return Some(s);
        }
    }
    // Fallback: newest scan-*.log
    let dir = logs_dir();
    let mut logs: Vec<_> = fs::read_dir(&dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("scan-") && n.ends_with(".log"))
                .unwrap_or(false)
        })
        .collect();
    logs.sort();
    let path = logs.pop()?;
    parse_summary_from_log(&path)
}

fn parse_summary_from_log(path: &Path) -> Option<LastScan> {
    let text = read_text_lossy(path)?;
    let mut infected = 0u64;
    let mut scanned = 0u64;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Infected files: ") {
            infected = v.trim().parse().unwrap_or(0);
        }
        if let Some(v) = line.strip_prefix("Scanned files: ") {
            scanned = v.trim().parse().unwrap_or(0);
        }
    }
    let ended = path
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(system_time_to_local)
        .unwrap_or_else(Local::now);
    Some(LastScan {
        ended_at: ended.to_rfc3339(),
        targets: Vec::new(),
        infected,
        scanned_files: scanned,
        log_path: path.display().to_string(),
        exit_code: if infected > 0 { 1 } else { 0 },
        cancelled: false,
        duration_secs: 0,
        data_scanned: String::new(),
    })
}

pub fn save_last_scan(scan: &LastScan) {
    ensure_dirs();
    if let Ok(txt) = serde_json::to_string_pretty(scan) {
        let _ = fs::write(last_scan_path(), txt);
    }
}

pub fn newest_log() -> Option<PathBuf> {
    let dir = logs_dir();
    let mut logs: Vec<_> = fs::read_dir(&dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("scan-") && n.ends_with(".log"))
                .unwrap_or(false)
        })
        .collect();
    logs.sort();
    logs.pop()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threat {
    pub path: String,
    pub virus: String,
}

impl Threat {
    pub fn from_found_line(line: &str) -> Option<Self> {
        let line = line.trim();
        let rest = line.strip_suffix(" FOUND")?;
        let idx = rest.rfind(": ")?;
        let path = rest[..idx].trim().to_string();
        let virus = rest[idx + 2..].trim().to_string();
        if path.is_empty() || virus.is_empty() || crate::exclusions::is_excluded_str(&path) {
            return None;
        }
        Some(Self { path, virus })
    }
}

pub fn threats_from_log(path: &Path) -> Vec<Threat> {
    let Some(text) = read_text_lossy(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(t) = Threat::from_found_line(line) {
            if !out.iter().any(|x: &Threat| x.path.eq_ignore_ascii_case(&t.path)) {
                out.push(t);
            }
        }
    }
    out
}

pub fn all_scan_logs() -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(logs_dir()) else {
        return Vec::new();
    };
    let mut logs: Vec<_> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("scan-") && n.ends_with(".log"))
                .unwrap_or(false)
        })
        .collect();
    logs.sort();
    logs.reverse();
    logs
}

pub fn threats_from_recent_logs() -> Vec<Threat> {
    let mut out = Vec::new();
    for path in all_scan_logs() {
        for t in threats_from_log(&path) {
            if !out.iter().any(|x: &Threat| x.path.eq_ignore_ascii_case(&t.path)) {
                out.push(t);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub enum JobEvent {
    Line(String),
    File { path: String },
    Threat(Threat),
    Finished { code: i32, cancelled: bool },
    Error(String),
}

pub struct ScanProgress {
    pub files_seen: AtomicU64,
    /// Total de archivos a revisar (0 mientras se cuenta).
    pub total_files: AtomicU64,
    pub counting: AtomicBool,
    pub threats: AtomicU64,
    /// Archivos que se saltaron (media grande, no se pudo leer, etc.).
    pub skipped: AtomicU64,
    /// De los omitidos, los que son demasiado grandes (más de ~2 GB).
    pub skipped_large: AtomicU64,
    pub current_file: Mutex<String>,
    pub tech_log: Mutex<VecDeque<String>>,
    pub finished: Mutex<Option<(i32, bool)>>,
}

impl ScanProgress {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            files_seen: AtomicU64::new(0),
            total_files: AtomicU64::new(0),
            counting: AtomicBool::new(true),
            threats: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            skipped_large: AtomicU64::new(0),
            current_file: Mutex::new(String::new()),
            tech_log: Mutex::new(VecDeque::new()),
            finished: Mutex::new(None),
        })
    }

    fn push_tech(&self, line: String) {
        if let Ok(mut log) = self.tech_log.lock() {
            log.push_back(line);
            while log.len() > 500 {
                log.pop_front();
            }
        }
    }

    pub fn snapshot_tech(&self) -> Vec<String> {
        self.tech_log
            .lock()
            .map(|l| l.iter().cloned().collect())
            .unwrap_or_default()
    }
}

pub struct RunningJob {
    pub rx: Receiver<JobEvent>,
    pub kind: JobKind,
    pub log_path: Option<PathBuf>,
    pub targets: Vec<PathBuf>,
    pub progress: Arc<ScanProgress>,
    pid: u32,
    #[allow(dead_code)]
    child: Arc<Mutex<Option<Child>>>,
    cancel: Arc<AtomicBool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    Update,
    Scan,
}

impl RunningJob {
    /// Never blocks the UI: kills the engine process tree in the background.
    /// Reader threads finish on EOF and the wait thread reports Finished.
    pub fn cancel(&self) {
        kill_job(&self.cancel, self.pid);
    }

    /// Función para cancelar desde otra ventana o hilo.
    pub fn canceller(&self) -> Arc<dyn Fn() + Send + Sync> {
        let cancel = Arc::clone(&self.cancel);
        let pid = self.pid;
        Arc::new(move || kill_job(&cancel, pid))
    }
}

fn kill_job(cancel: &AtomicBool, pid: u32) {
    {
        if cancel.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = thread::Builder::new().name("clam-kill".into()).spawn(move || {
            let mut cmd = Command::new("taskkill");
            cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(windows)]
            {
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let _ = cmd.status();
        });
    }
}

pub fn start_update() -> Result<RunningJob, String> {
    ensure_dirs();
    let exe = freshclam_exe();
    if !exe.is_file() {
        return Err("No se encontró el motor de actualización de firmas.".into());
    }
    let mut cmd = Command::new(&exe);
    cmd.arg(format!("--config-file={}", freshclam_conf().display()))
        .arg(format!("--datadir={}", db_dir().display()))
        .current_dir(clam_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    spawn_job(cmd, JobKind::Update, None, Vec::new())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanProfile {
    /// Análisis rápido: filtra media/archivos grandes y reutiliza el caché de limpios.
    Quick,
    /// Análisis profundo de unidades fijas.
    Deep,
    /// Carpeta o lista concreta: todo el contenido, sin el filtro del rápido.
    Standard,
    /// USB: igual que el estándar, pero omite videos, audio y fotos grandes (mismo tope que el rápido),
    /// salvo que en Ajustes esté activado incluir multimedia.
    Usb,
    /// USB con "Analizar todo": incluye videos, audio y fotos.
    UsbFull,
}

/// Cómo filtra y trabaja el análisis por lotes.
#[derive(Clone, Copy)]
struct FilterMode {
    media: bool,
    cache: bool,
}

pub fn start_scan(targets: Vec<PathBuf>) -> Result<RunningJob, String> {
    start_scan_profile(targets, ScanProfile::Standard)
}

pub fn start_scan_mode(targets: Vec<PathBuf>, deep: bool) -> Result<RunningJob, String> {
    start_scan_profile(
        targets,
        if deep {
            ScanProfile::Deep
        } else {
            ScanProfile::Standard
        },
    )
}

pub fn start_scan_profile(targets: Vec<PathBuf>, profile: ScanProfile) -> Result<RunningJob, String> {
    ensure_dirs();
    if targets.is_empty() {
        return Err("No hay carpetas para escanear.".into());
    }
    let stamp = Local::now().format("%Y-%m-%d-%H%M%S").to_string();
    let log_path = logs_dir().join(format!("scan-{stamp}.log"));

    let media_setting = crate::settings::load().include_media;
    if profile == ScanProfile::Quick && media_setting {
        return start_filtered_scan(targets, log_path, FilterMode { media: true, cache: true });
    }
    if profile == ScanProfile::Quick {
        let list_path = logs_dir().join(format!("scan-{stamp}.lst"));
        let prep = prepare_quick_list(&targets, &list_path)?;
        crate::applog(&format!(
            "análisis rápido: {} a revisar, {} en caché, {} en total",
            prep.to_scan, prep.cached, prep.total
        ));
        if prep.to_scan == 0 {
            return Ok(instant_clean_job(log_path, targets, prep.total));
        }
        if let Some(job) = try_clamdscan_list(&list_path, &log_path, targets.clone(), &prep) {
            return Ok(job);
        }
        return start_clamscan_list(&list_path, &log_path, targets, false, &prep);
    }

    if profile == ScanProfile::Usb || profile == ScanProfile::UsbFull {
        let media = profile == ScanProfile::UsbFull || media_setting;
        return start_filtered_scan(targets, log_path, FilterMode { media, cache: false });
    }

    // El profundo siempre incluye multimedia; carpetas y demás, solo si el ajuste está activo.
    let media = profile == ScanProfile::Deep || media_setting;
    if let Some(job) = try_clamdscan_roots(&targets, &log_path, media) {
        return Ok(job);
    }
    start_clamscan_roots(targets, log_path, profile == ScanProfile::Deep || media_setting)
}

struct PreparedList {
    total: u64,
    cached: u64,
    to_scan: u64,
}

const QUICK_MAX_BYTES: u64 = 80 * 1024 * 1024;
const QUICK_PHOTO_MAX: u64 = 4 * 1024 * 1024;

fn is_quick_media_skip(path: &Path, len: u64) -> bool {
    if len == 0 || len > QUICK_MAX_BYTES {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "webm" | "m4v" | "mpeg" | "mpg"
            | "flv" | "3gp" | "ts" | "m2ts" | "vob"
            | "mp3" | "flac" | "wav" | "aac" | "ogg" | "wma" | "m4a"
    ) || (len > QUICK_PHOTO_MAX
        && matches!(
            ext.as_str(),
            "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "heif" | "bmp" | "tif" | "tiff" | "raw" | "cr2" | "nef"
        ))
}

fn prepare_quick_list(targets: &[PathBuf], list_path: &Path) -> Result<PreparedList, String> {
    let mut to_scan: Vec<PathBuf> = Vec::new();
    let mut cached: u64 = 0;
    let mut stack: Vec<PathBuf> = Vec::new();
    for t in targets {
        if crate::exclusions::is_excluded(t) {
            continue;
        }
        if t.is_file() {
            match t.metadata() {
                Ok(m) if !is_quick_media_skip(t, m.len()) => {
                    let mt = crate::scan_cache::mtime_secs(&m);
                    if crate::scan_cache::is_clean(t, m.len(), mt) {
                        cached += 1;
                    } else {
                        to_scan.push(t.clone());
                    }
                }
                _ => {}
            }
        } else if t.is_dir() {
            stack.push(t.clone());
        }
    }
    while let Some(dir) = stack.pop() {
        if crate::exclusions::is_excluded(&dir) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() || crate::exclusions::is_excluded(&path) {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Ok(m) = entry.metadata() else { continue };
            if is_quick_media_skip(&path, m.len()) {
                continue;
            }
            let mt = crate::scan_cache::mtime_secs(&m);
            if crate::scan_cache::is_clean(&path, m.len(), mt) {
                cached += 1;
            } else {
                to_scan.push(path);
            }
        }
    }
    let mut body = String::new();
    for p in &to_scan {
        body.push_str(&p.to_string_lossy());
        body.push('\n');
    }
    fs::write(list_path, body).map_err(|e| format!("No se pudo preparar la lista de análisis: {e}"))?;
    Ok(PreparedList {
        total: cached + to_scan.len() as u64,
        cached,
        to_scan: to_scan.len() as u64,
    })
}

fn seed_progress(job: &RunningJob, prep: &PreparedList) {
    job.progress
        .total_files
        .store(prep.total.max(1), Ordering::Relaxed);
    job.progress
        .files_seen
        .store(prep.cached, Ordering::Relaxed);
    job.progress.counting.store(false, Ordering::Relaxed);
}

fn instant_clean_job(log_path: PathBuf, targets: Vec<PathBuf>, total: u64) -> RunningJob {
    let _ = fs::write(
        &log_path,
        format!("Scanned files: {total}\nInfected files: 0\nData scanned: 0.00 MB\nTime: 0.000 sec\n"),
    );
    let (tx, rx) = mpsc::sync_channel(8);
    let progress = ScanProgress::new();
    progress.total_files.store(total.max(1), Ordering::Relaxed);
    progress.files_seen.store(total, Ordering::Relaxed);
    progress.counting.store(false, Ordering::Relaxed);
    if let Ok(mut fin) = progress.finished.lock() {
        *fin = Some((0, false));
    }
    let _ = tx.send(JobEvent::Finished {
        code: 0,
        cancelled: false,
    });
    RunningJob {
        rx,
        kind: JobKind::Scan,
        log_path: Some(log_path),
        targets,
        progress,
        pid: 0,
        child: Arc::new(Mutex::new(None)),
        cancel: Arc::new(AtomicBool::new(false)),
    }
}

fn try_clamdscan_list(
    list_path: &Path,
    log_path: &Path,
    targets: Vec<PathBuf>,
    prep: &PreparedList,
) -> Option<RunningJob> {
    if !clamdscan_exe().is_file() || !ensure_clamd() {
        return None;
    }
    let mut cmd = Command::new(clamdscan_exe());
    cmd.arg(format!("--config-file={}", clamd_conf_path().display()))
        .arg("--multiscan")
        .arg(format!("--file-list={}", list_path.display()))
        .arg(format!("--log={}", log_path.display()))
        .current_dir(clam_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    touch_clamd();
    match spawn_job(cmd, JobKind::Scan, Some(log_path.to_path_buf()), targets) {
        Ok(job) => {
            seed_progress(&job, prep);
            Some(job)
        }
        Err(e) => {
            crate::applog(&format!("clamdscan no se pudo usar, se usa el motor directo: {e}"));
            None
        }
    }
}

fn start_clamscan_list(
    list_path: &Path,
    log_path: &Path,
    targets: Vec<PathBuf>,
    deep: bool,
    prep: &PreparedList,
) -> Result<RunningJob, String> {
    let exe = clamscan_exe();
    if !exe.is_file() {
        return Err("No se encontró el motor de análisis.".into());
    }
    let mut cmd = Command::new(&exe);
    if deep {
        cmd.arg("--scan-archive=yes")
            .arg("--max-filesize=2000M")
            .arg("--max-scansize=2000M")
            .arg("--max-recursion=20")
            .arg("--cross-fs=yes");
    }
    cmd.args(crate::exclusions::clamscan_args());
    cmd.arg(format!("--database={}", db_dir().display()))
        .arg(format!("--file-list={}", list_path.display()))
        .arg(format!("--log={}", log_path.display()))
        .current_dir(clam_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let job = spawn_job(cmd, JobKind::Scan, Some(log_path.to_path_buf()), targets)?;
    seed_progress(&job, prep);
    Ok(job)
}

fn try_clamdscan_roots(targets: &[PathBuf], log_path: &Path, media: bool) -> Option<RunningJob> {
    if !clamdscan_exe().is_file() || !ensure_clamd_with(media) {
        return None;
    }
    let mut cmd = Command::new(clamdscan_exe());
    cmd.arg(format!("--config-file={}", clamd_conf_path().display()))
        .arg("--multiscan")
        .arg(format!("--log={}", log_path.display()))
        .current_dir(clam_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for t in targets {
        cmd.arg(t);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    touch_clamd();
    match spawn_job(
        cmd,
        JobKind::Scan,
        Some(log_path.to_path_buf()),
        targets.to_vec(),
    ) {
        Ok(job) => {
            spawn_counter(targets.to_vec(), Arc::clone(&job.progress), Arc::clone(&job.cancel));
            Some(job)
        }
        Err(e) => {
            crate::applog(&format!("clamdscan no se pudo usar, se usa el motor directo: {e}"));
            None
        }
    }
}

fn start_clamscan_roots(
    targets: Vec<PathBuf>,
    log_path: PathBuf,
    deep: bool,
) -> Result<RunningJob, String> {
    let exe = clamscan_exe();
    if !exe.is_file() {
        return Err("No se encontró el motor de análisis.".into());
    }
    let mut cmd = Command::new(&exe);
    cmd.arg("-r");
    if deep {
        cmd.arg("--scan-archive=yes")
            .arg("--max-filesize=2000M")
            .arg("--max-scansize=2000M")
            .arg("--max-recursion=20")
            .arg("--cross-fs=yes");
    }
    cmd.args(crate::exclusions::clamscan_args());
    cmd.arg(format!("--database={}", db_dir().display()))
        .arg(format!("--log={}", log_path.display()))
        .current_dir(clam_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for t in &targets {
        cmd.arg(t);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let job = spawn_job(cmd, JobKind::Scan, Some(log_path), targets.clone())?;
    spawn_counter(targets, Arc::clone(&job.progress), Arc::clone(&job.cancel));
    Ok(job)
}

/// ¿Se analiza este archivo? Cuenta los omitidos. Con caché, los limpios ya conocidos suman como revisados.
fn filter_decide(path: &Path, m: &fs::Metadata, mode: FilterMode, progress: &ScanProgress) -> bool {
    let len = m.len();
    let skip = if mode.media {
        if len > MEDIA_MAX_BYTES {
            progress.skipped_large.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            len == 0
        }
    } else {
        is_quick_media_skip(path, len)
    };
    if skip {
        progress.skipped.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if mode.cache && crate::scan_cache::is_clean(path, len, crate::scan_cache::mtime_secs(m)) {
        progress.files_seen.fetch_add(1, Ordering::Relaxed);
        progress.total_files.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    true
}

/// USB: empieza a escanear en lotes mientras cuenta, y omite media por encima del tope del análisis rápido.
fn start_filtered_scan(targets: Vec<PathBuf>, log_path: PathBuf, mode: FilterMode) -> Result<RunningJob, String> {
    let media = mode.media;
    let _ = thread::Builder::new().name("clamd-warm".into()).spawn(move || {
        let _ = ensure_clamd_with(media);
    });
    let progress = ScanProgress::new();
    let (tx, rx) = mpsc::sync_channel(512);
    let cancel = Arc::new(AtomicBool::new(false));
    let child = Arc::new(Mutex::new(None));
    let progress_w = Arc::clone(&progress);
    let cancel_w = Arc::clone(&cancel);
    let tx_w = tx;
    let targets_w = targets.clone();
    let log_w = log_path.clone();
    thread::Builder::new()
        .name("usb-scan".into())
        .spawn(move || {
            crate::yara::lower_priority();
            filtered_scan_loop(targets_w, log_w, progress_w, cancel_w, tx_w, mode);
        })
        .map_err(|e| format!("No se pudo iniciar el análisis: {e}"))?;
    Ok(RunningJob {
        rx,
        kind: JobKind::Scan,
        log_path: Some(log_path),
        targets,
        progress,
        pid: 0,
        child,
        cancel,
    })
}

fn filtered_scan_loop(
    targets: Vec<PathBuf>,
    log_path: PathBuf,
    progress: Arc<ScanProgress>,
    cancel: Arc<AtomicBool>,
    tx: SyncSender<JobEvent>,
    mode: FilterMode,
) {
    let mut batch: Vec<PathBuf> = Vec::new();
    let mut extra_files: Vec<PathBuf> = Vec::new();
    let mut first = true;
    let mut to_scan: u64 = 0;
    let mut stack: Vec<PathBuf> = Vec::new();
    for t in targets {
        if crate::exclusions::is_excluded(&t) {
            continue;
        }
        if t.is_file() {
            match t.metadata() {
                Ok(m) => {
                    if filter_decide(&t, &m, mode, &progress) {
                        to_scan += 1;
                        progress.total_files.fetch_add(1, Ordering::Relaxed);
                        if crate::yara::scannable_ext(&t) {
                            extra_files.push(t.clone());
                        }
                        batch.push(t);
                    }
                }
                Err(_) => {
                    progress.skipped.fetch_add(1, Ordering::Relaxed);
                }
            }
        } else {
            stack.push(t);
        }
    }
    let mut steps: u32 = 0;
    while let Some(dir) = stack.pop() {
        steps += 1;
        if steps % 16 == 0
            && (cancel.load(Ordering::Relaxed)
                || progress.finished.lock().map(|f| f.is_some()).unwrap_or(false))
        {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if crate::exclusions::is_excluded(&path) {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Ok(m) = entry.metadata() else {
                progress.skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if !filter_decide(&path, &m, mode, &progress) {
                continue;
            }
            to_scan += 1;
            progress.total_files.fetch_add(1, Ordering::Relaxed);
            if crate::yara::scannable_ext(&path) {
                extra_files.push(path.clone());
            }
            batch.push(path);
            let cap = if first { 80 } else { 400 };
            if batch.len() >= cap {
                run_filtered_batch(&batch, &log_path, first, &progress, &cancel, &tx, mode);
                batch.clear();
                first = false;
            }
        }
    }
    if !batch.is_empty() && !cancel.load(Ordering::Relaxed) {
        run_filtered_batch(&batch, &log_path, first, &progress, &cancel, &tx, mode);
    }
    progress.counting.store(false, Ordering::Relaxed);
    if to_scan == 0 && progress.total_files.load(Ordering::Relaxed) == 0 {
        progress
            .total_files
            .store(progress.skipped.load(Ordering::Relaxed).max(1), Ordering::Relaxed);
    }
    if !cancel.load(Ordering::SeqCst) {
        run_extra_stage(ExtraSrc::Files(extra_files), Some(&log_path), &progress, &cancel, &tx);
    }
    let cancelled = cancel.load(Ordering::SeqCst);
    if let Ok(mut fin) = progress.finished.lock() {
        *fin = Some((0, cancelled));
    }
    let _ = tx.send(JobEvent::Finished { code: 0, cancelled });
}

fn run_filtered_batch(
    batch: &[PathBuf],
    log_path: &Path,
    first: bool,
    progress: &Arc<ScanProgress>,
    cancel: &Arc<AtomicBool>,
    tx: &SyncSender<JobEvent>,
    mode: FilterMode,
) {
    if batch.is_empty() || cancel.load(Ordering::Relaxed) {
        return;
    }
    let list_path = log_path.with_extension("batch.lst");
    let mut body = String::new();
    for p in batch {
        body.push_str(&p.to_string_lossy());
        body.push('\n');
    }
    if fs::write(&list_path, &body).is_err() {
        return;
    }
    if mode.cache {
        // Lista acumulada: al terminar la app guarda en el caché los archivos limpios.
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(log_path.with_extension("lst")) {
            let _ = f.write_all(body.as_bytes());
        }
    }
    let batch_log = if first {
        log_path.to_path_buf()
    } else {
        log_path.with_extension("part.log")
    };
    let use_clamd = clamdscan_exe().is_file() && ensure_clamd_with(mode.media);
    let mut cmd = if use_clamd {
        let mut c = Command::new(clamdscan_exe());
        c.arg(format!("--config-file={}", clamd_conf_path().display()))
            .arg("--multiscan");
        c
    } else if clamscan_exe().is_file() {
        let mut c = Command::new(clamscan_exe());
        c.args(crate::exclusions::clamscan_args())
            .arg(format!("--database={}", db_dir().display()));
        if mode.media {
            c.arg("--max-filesize=2000M").arg("--max-scansize=2000M");
        }
        c
    } else {
        crate::applog("usb: no hay motor de análisis disponible para este lote");
        return;
    };
    cmd.arg(format!("--file-list={}", list_path.display()))
        .arg(format!("--log={}", batch_log.display()))
        .current_dir(clam_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    if use_clamd {
        touch_clamd();
    }
    let Ok(mut child) = cmd.spawn() else { return };
    bind_to_app_job(&child);
    set_below_normal(&child);
    if let Some(out) = child.stdout.take() {
        spawn_reader(tx.clone(), out, JobKind::Scan, false, Arc::clone(progress));
    }
    if let Some(err) = child.stderr.take() {
        spawn_reader(tx.clone(), err, JobKind::Scan, true, Arc::clone(progress));
    }
    loop {
        if cancel.load(Ordering::Relaxed) {
            let pid = child.id();
            let mut k = Command::new("taskkill");
            k.args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(windows)]
            {
                k.creation_flags(CREATE_NO_WINDOW);
            }
            let _ = k.status();
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => thread::sleep(StdDuration::from_millis(40)),
            Err(_) => break,
        }
    }
}

/// Cuenta los archivos de los destinos en segundo plano para poder mostrar un porcentaje.
fn spawn_counter(targets: Vec<PathBuf>, progress: Arc<ScanProgress>, cancel: Arc<AtomicBool>) {
    let _ = thread::Builder::new().name("scan-count".into()).spawn(move || {
        crate::yara::lower_priority();
        let mut total: u64 = 0;
        let mut stack: Vec<PathBuf> = Vec::new();
        for t in targets {
            if t.is_file() {
                total += 1;
            } else {
                stack.push(t);
            }
        }
        let mut steps: u32 = 0;
        while let Some(dir) = stack.pop() {
            steps += 1;
            if steps % 64 == 0 {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                if progress.finished.lock().map(|f| f.is_some()).unwrap_or(false) {
                    return;
                }
            }
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                if crate::exclusions::is_excluded(&entry.path()) {
                    continue;
                }
                if ft.is_dir() {
                    stack.push(entry.path());
                } else if ft.is_file() {
                    total += 1;
                    if total % 32 == 0 {
                        progress.total_files.store(total, Ordering::Relaxed);
                    }
                }
            }
        }
        progress.total_files.store(total.max(1), Ordering::Relaxed);
        progress.counting.store(false, Ordering::Relaxed);
    });
}

/// De dónde sale la lista de archivos para la revisión adicional.
enum ExtraSrc {
    None,
    List(PathBuf),
    Roots(Vec<PathBuf>),
    Files(Vec<PathBuf>),
}

/// Rutas ya marcadas por el motor principal en este análisis (el registro y sus partes).
fn already_flagged(log_path: Option<&Path>) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    let Some(lp) = log_path else { return set };
    let mut logs = vec![lp.to_path_buf()];
    if let (Some(dir), Some(stem)) = (lp.parent(), lp.file_stem().and_then(|s| s.to_str())) {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with(stem) && n.ends_with(".part.log") {
                    logs.push(e.path());
                }
            }
        }
    }
    for l in logs {
        for t in threats_from_log(&l) {
            set.insert(t.path.replace('/', "\\").to_lowercase());
        }
    }
    set
}

/// Segunda revisión (reglas y lista de malware conocido) sobre los archivos que acaba de revisar el motor
/// principal. Los hallazgos entran al mismo flujo que los demás (registro, amenazas, cuarentena).
fn run_extra_stage(
    src: ExtraSrc,
    log_path: Option<&Path>,
    progress: &Arc<ScanProgress>,
    cancel: &Arc<AtomicBool>,
    tx: &SyncSender<JobEvent>,
) {
    if matches!(src, ExtraSrc::None) || !crate::settings::load().extra_engine {
        return;
    }
    let use_yara = crate::yara::available();
    let use_hash = crate::bazaar::enabled();
    if !use_yara && !use_hash {
        return;
    }
    let t0 = Instant::now();
    let files: Vec<PathBuf> = match src {
        ExtraSrc::None => return,
        ExtraSrc::Files(f) => f,
        ExtraSrc::List(lst) => read_text_lossy(&lst)
            .map(|s| s.lines().map(|l| PathBuf::from(l.trim())).filter(|p| crate::yara::scannable_ext(p)).collect())
            .unwrap_or_default(),
        ExtraSrc::Roots(r) => crate::yara::collect_scannable(&r, cancel, 400_000),
    };
    if files.is_empty() || cancel.load(Ordering::Relaxed) {
        return;
    }
    let flagged = already_flagged(log_path);
    let found = std::sync::atomic::AtomicU64::new(0);
    let emit = |path: &Path, virus: String| {
        let key = path.to_string_lossy().replace('/', "\\").to_lowercase();
        if flagged.contains(&key) {
            return;
        }
        let line = format!("{}: {virus} FOUND", path.display());
        if let Some(lp) = log_path {
            if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(lp) {
                let _ = writeln!(f, "{line}");
            }
        }
        found.fetch_add(1, Ordering::Relaxed);
        dispatch_line(tx, &line, JobKind::Scan, progress);
    };
    let on_file = |p: &Path| {
        if let Ok(mut cur) = progress.current_file.lock() {
            *cur = p.to_string_lossy().to_string();
        }
    };
    if use_hash && files.len() <= 5000 {
        for p in &files {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if let Some(t) = crate::bazaar::check_file(p) {
                emit(p, t.virus);
            }
        }
    }
    if use_yara {
        crate::yara::scan_files(&files, cancel, &on_file, &|p, rule| emit(p, format!("YARA.{rule}")));
        crate::yara::release_if_idle(StdDuration::from_secs(0));
    }
    crate::applog(&format!(
        "revisión adicional: {} archivos, {} hallazgos, {:.1} s",
        files.len(),
        found.load(Ordering::Relaxed),
        t0.elapsed().as_secs_f32()
    ));
}

fn spawn_job(
    mut cmd: Command,
    kind: JobKind,
    log_path: Option<PathBuf>,
    targets: Vec<PathBuf>,
) -> Result<RunningJob, String> {
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("No se pudo iniciar el proceso: {e}"))?;
    set_below_normal(&child);
    bind_to_app_job(&child);

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "No se pudo capturar la salida.".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "No se pudo capturar los errores.".to_string())?;

    let pid = child.id();
    let child = Arc::new(Mutex::new(Some(child)));
    let cancel = Arc::new(AtomicBool::new(false));
    let progress = ScanProgress::new();
    // Bounded so a fast scan cannot grow RAM without limit (this was crashing the UI).
    let (tx, rx) = mpsc::sync_channel(512);

    spawn_reader(tx.clone(), stdout, kind, false, Arc::clone(&progress));
    spawn_reader(tx.clone(), stderr, kind, true, Arc::clone(&progress));

    let child_w = Arc::clone(&child);
    let cancel_w = Arc::clone(&cancel);
    let progress_w = Arc::clone(&progress);
    let extra_src = if kind == JobKind::Scan {
        match &log_path {
            Some(lp) if lp.with_extension("lst").is_file() => ExtraSrc::List(lp.with_extension("lst")),
            _ => ExtraSrc::Roots(targets.clone()),
        }
    } else {
        ExtraSrc::None
    };
    let log_w = log_path.clone();
    thread::Builder::new()
        .name("clam-wait".into())
        .spawn(move || {
            crate::yara::lower_priority();
            // Take the child out so the mutex is never held while waiting.
            let taken = child_w
                .lock()
                .map(|mut g| g.take())
                .unwrap_or_else(|e| e.into_inner().take());
            let code = match taken {
                Some(mut c) => match c.wait() {
                    Ok(status) => status.code().unwrap_or(1),
                    Err(_) => 1,
                },
                None => 1,
            };
            if !cancel_w.load(Ordering::SeqCst) && (code == 0 || code == 1) {
                run_extra_stage(extra_src, log_w.as_deref(), &progress_w, &cancel_w, &tx);
            }
            let cancelled = cancel_w.load(Ordering::SeqCst);
            if let Ok(mut fin) = progress_w.finished.lock() {
                *fin = Some((code, cancelled));
            }
            let _ = tx.send(JobEvent::Finished { code, cancelled });
        })
        .map_err(|e| format!("No se pudo crear el hilo: {e}"))?;

    Ok(RunningJob {
        rx,
        kind,
        log_path,
        targets,
        progress,
        pid,
        child,
        cancel,
    })
}

fn spawn_reader<R: std::io::Read + Send + 'static>(
    tx: SyncSender<JobEvent>,
    reader: R,
    kind: JobKind,
    is_err: bool,
    progress: Arc<ScanProgress>,
) {
    thread::Builder::new()
        .name(if is_err {
            "clam-stderr".into()
        } else {
            "clam-stdout".into()
        })
        .spawn(move || {
            let mut reader = BufReader::new(reader);
            let mut buf = Vec::with_capacity(1024);
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
                if buf.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                let line = decode_line(&buf);
                if line.is_empty() {
                    continue;
                }
                // Never let a single huge path/line blow up egui or RAM.
                let line = if line.len() > 2000 {
                    let mut s: String = line.chars().take(2000).collect();
                    s.push('…');
                    s
                } else {
                    line
                };
                dispatch_line(&tx, &line, kind, &progress);
            }
        })
        .ok();
}

fn dispatch_line(
    tx: &SyncSender<JobEvent>,
    line: &str,
    kind: JobKind,
    progress: &ScanProgress,
) {
    if kind == JobKind::Scan {
        if let Some(threat) = Threat::from_found_line(line) {
            progress.push_tech(line.to_string());
            progress.threats.fetch_add(1, Ordering::Relaxed);
            let _ = tx.try_send(JobEvent::Threat(threat));
            return;
        }
        if let Some(path) = parse_ok(line) {
            progress.push_tech(line.to_string());
            progress.files_seen.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut cur) = progress.current_file.lock() {
                *cur = path;
            }
            // Do not send per-file events: a full-user scan would flood the channel and crash.
            return;
        }
        if let Some(path) = parse_skip_error(line) {
            progress.skipped.fetch_add(1, Ordering::Relaxed);
            if std::fs::metadata(&path).map(|m| m.len() > MEDIA_MAX_BYTES).unwrap_or(false) {
                progress.skipped_large.fetch_add(1, Ordering::Relaxed);
            }
            if let Ok(mut cur) = progress.current_file.lock() {
                *cur = path.clone();
            }
            progress.push_tech(format!("Omitido: {path} (no se pudo leer)"));
            return;
        }
    }
    progress.push_tech(line.to_string());
    if is_noisy_engine_line(line) {
        return;
    }
    if line.contains("ETA:") && line.contains("KiB") {
        return;
    }
    // Status lines only; drop if the UI is behind.
    let _ = tx.try_send(JobEvent::Line(line.to_string()));
}

fn parse_ok(line: &str) -> Option<String> {
    if let Some(path) = line.strip_suffix(": OK") {
        return Some(path.to_string());
    }
    None
}

fn parse_skip_error(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    let skip = l.contains("can't get file status")
        || l.contains("can't access file")
        || l.contains("can't open file")
        || l.contains("can't lstat")
        || l.contains("can't stat")
        || l.contains("lstat() failed")
        || l.contains("stat failed")
        || l.contains("access denied")
        || l.contains("permission denied")
        || l.contains("no such file")
        || l.contains("the system cannot find")
        || l.contains("not supported file type")
        || l.contains("file path check failure")
        || (l.contains(": error")
            && !l.contains("found")
            && !l.starts_with("error:")
            && !l.contains("can't connect")
            && !l.contains("broken pipe")
            && !l.contains("connection"));
    if !skip {
        return None;
    }
    let path = if let Some((left, _)) = line.split_once(": Can't") {
        left.trim()
    } else if let Some((left, _)) = line.split_once(": can't") {
        left.trim()
    } else if let Some((left, _)) = line.rsplit_once(':') {
        left.trim()
    } else {
        ""
    };
    if path.is_empty() || path.len() > 1800 {
        None
    } else {
        Some(path.to_string())
    }
}

/// Mete el proceso hijo en un Job de Windows con KILL_ON_JOB_CLOSE: si Valkorguard
/// se cierra o se termina a la fuerza, el sistema cierra también los análisis en curso
/// (antes quedaban procesos huérfanos consumiendo CPU).
pub fn bind_to_app_job(child: &Child) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use std::sync::OnceLock;
        type H = *mut core::ffi::c_void;
        #[repr(C)]
        struct BasicLimit {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }
        #[repr(C)]
        struct IoCounters([u64; 6]);
        #[repr(C)]
        struct ExtLimit {
            basic: BasicLimit,
            io: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }
        extern "system" {
            fn CreateJobObjectW(attrs: H, name: *const u16) -> H;
            fn SetInformationJobObject(job: H, class: i32, info: *const core::ffi::c_void, len: u32) -> i32;
            fn AssignProcessToJobObject(job: H, process: H) -> i32;
        }
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
        const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0800;
        const EXTENDED_LIMIT_INFORMATION: i32 = 9;
        static JOB: OnceLock<usize> = OnceLock::new();
        let job = *JOB.get_or_init(|| unsafe {
            let h = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if h.is_null() {
                return 0;
            }
            let mut info: ExtLimit = std::mem::zeroed();
            info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
            SetInformationJobObject(
                h,
                EXTENDED_LIMIT_INFORMATION,
                &info as *const ExtLimit as *const _,
                std::mem::size_of::<ExtLimit>() as u32,
            );
            h as usize
        });
        if job != 0 {
            unsafe {
                let _ = AssignProcessToJobObject(job as H, child.as_raw_handle() as H);
            }
        }
    }
    #[cfg(not(windows))]
    let _ = child;
}

fn set_below_normal(child: &Child) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        extern "system" {
            fn SetPriorityClass(handle: *mut core::ffi::c_void, class: u32) -> i32;
        }
        unsafe {
            let _ = SetPriorityClass(child.as_raw_handle() as *mut _, BELOW_NORMAL_PRIORITY_CLASS);
        }
    }
    #[cfg(not(windows))]
    let _ = child;
}

pub fn format_when(dt: DateTime<Local>) -> String {
    const MESES: [&str; 12] = [
        "ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic",
    ];
    let now = Local::now();
    let today = now.date_naive();
    let d = dt.date_naive();
    if d == today {
        format!("hoy a las {}", dt.format("%H:%M"))
    } else if d + Duration::days(1) == today {
        format!("ayer a las {}", dt.format("%H:%M"))
    } else {
        let mes = MESES[(dt.month0() as usize).min(11)];
        format!("{} {} {}, {}", dt.format("%d"), mes, dt.format("%Y"), dt.format("%H:%M"))
            .trim_start_matches('0')
            .to_string()
    }
}

pub fn format_number(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push('.');
        }
        out.push(c);
    }
    out.chars().rev().collect()
}

pub fn open_file(path: &Path) {
    let _ = Command::new("notepad.exe").arg(path).spawn();
}
