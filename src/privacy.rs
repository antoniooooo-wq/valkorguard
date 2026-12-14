//! Privacidad › Cámara y micrófono: bloqueo para todas las apps (ConsentStore de Windows)
//! y aviso cuando una app los usa. Historial en config\privacy-history.json (solo nombre de app y horas).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use winreg::enums::*;
use winreg::RegKey;

const BASE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cap {
    Webcam,
    Microphone,
}

impl Cap {
    fn key(self) -> &'static str {
        match self {
            Cap::Webcam => "webcam",
            Cap::Microphone => "microphone",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Cap::Webcam => "Cámara",
            Cap::Microphone => "Micrófono",
        }
    }
}

fn saved_file() -> PathBuf {
    crate::clam::config_dir().join("privacy-consent.json")
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    /// Valor anterior de cada clave antes de bloquear ("HKCU|webcam" -> "Allow").
    prev: std::collections::BTreeMap<String, String>,
}

fn load_saved() -> Saved {
    std::fs::read_to_string(saved_file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn value_of(root: isize, cap: Cap) -> Option<String> {
    let root = if root == 0 { RegKey::predef(HKEY_CURRENT_USER) } else { RegKey::predef(HKEY_LOCAL_MACHINE) };
    root.open_subkey(format!(r"{BASE}\{}", cap.key())).ok()?.get_value::<String, _>("Value").ok()
}

const POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy";

fn policy_name(cap: Cap) -> &'static str {
    match cap {
        Cap::Webcam => "LetAppsAccessCamera",
        Cap::Microphone => "LetAppsAccessMicrophone",
    }
}

/// Directiva de Windows "Permitir que las apps accedan a…" (2 = denegar a la fuerza).
fn policy_value(cap: Cap) -> Option<u32> {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(POLICY_KEY).ok()?.get_value::<u32, _>(policy_name(cap)).ok()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Windows deja usar el dispositivo.
    Free,
    /// Bloqueo real: la directiva de Windows deniega el acceso a todas las apps (UWP y de escritorio).
    Blocked,
    /// Solo está el valor "Deny" del ConsentStore; Windows lo ignora en varias apps (p. ej. la app Cámara).
    Weak,
}

/// Estado leído del registro (no de lo que el botón dice).
pub fn state(cap: Cap) -> State {
    if policy_value(cap) == Some(2) {
        State::Blocked
    } else if [0, 1].iter().any(|r| value_of(*r, cap).map(|v| v.eq_ignore_ascii_case("Deny")).unwrap_or(false)) {
        State::Weak
    } else {
        State::Free
    }
}

pub fn is_blocked(cap: Cap) -> bool {
    state(cap) == State::Blocked
}

#[repr(C)]
struct ShellExecuteInfoW {
    cb_size: u32,
    mask: u32,
    hwnd: isize,
    verb: *const u16,
    file: *const u16,
    params: *const u16,
    dir: *const u16,
    show: i32,
    inst: isize,
    id_list: *mut core::ffi::c_void,
    class: *const u16,
    hkey_class: isize,
    hot_key: u32,
    icon: isize,
    process: isize,
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    #[link_name = "WaitForSingleObject"]
    fn wait_obj(h: isize, ms: u32) -> u32;
    #[link_name = "CloseHandle"]
    fn close_h(h: isize) -> i32;
}

/// Ejecuta `cmd.exe /c <línea>` como administrador (UAC) y espera. Sin PowerShell ni archivos temporales.
fn elevated_cmd(line: &str) -> Result<(), String> {
    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    let (verb, file, params) = (w("runas"), w("cmd.exe"), w(&format!("/c {line}")));
    unsafe {
        let mut info: ShellExecuteInfoW = std::mem::zeroed();
        info.cb_size = std::mem::size_of::<ShellExecuteInfoW>() as u32;
        info.mask = 0x40; // SEE_MASK_NOCLOSEPROCESS
        info.verb = verb.as_ptr();
        info.file = file.as_ptr();
        info.params = params.as_ptr();
        info.show = 0; // SW_HIDE
        if ShellExecuteExW(&mut info) == 0 || info.process == 0 {
            return Err("No se aceptó el permiso de administrador.".into());
        }
        wait_obj(info.process, 60_000);
        close_h(info.process);
    }
    Ok(())
}

/// Bloquea o desbloquea cámara/micrófono para todas las apps.
/// Bloqueo = directiva de Windows (LetAppsAccess… = 2, lo único que frena también a la app Cámara y a las apps de
/// escritorio) + valor Deny del ConsentStore. Pide UAC. Al terminar se vuelve a leer el registro para confirmar.
pub fn set_blocked(cap: Cap, block: bool) -> Result<(), String> {
    let mut saved = load_saved();
    let k = cap.key();
    let pname = policy_name(cap);
    // HKCU (sin elevar)
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(format!(r"{BASE}\{k}")).map_err(|e| e.to_string())?;
    let id_u = format!("HKCU|{k}");
    let id_m = format!("HKLM|{k}");
    let id_p = format!("POL|{k}");
    let pol_key = format!(r"HKLM\{POLICY_KEY}");
    let cs_key = format!(r"HKLM\{BASE}\{k}");
    let line;
    if block {
        if !saved.prev.contains_key(&id_u) {
            let cur: String = key.get_value("Value").unwrap_or_else(|_| "Allow".into());
            saved.prev.insert(id_u.clone(), if cur.eq_ignore_ascii_case("Deny") { "Allow".into() } else { cur });
        }
        if !saved.prev.contains_key(&id_m) {
            let cur = value_of(1, cap).unwrap_or_else(|| "Allow".into());
            saved.prev.insert(id_m.clone(), if cur.eq_ignore_ascii_case("Deny") { "Allow".into() } else { cur });
        }
        if !saved.prev.contains_key(&id_p) {
            let cur = policy_value(cap).filter(|v| *v != 2).map(|v| v.to_string()).unwrap_or_else(|| "none".into());
            saved.prev.insert(id_p.clone(), cur);
        }
        key.set_value("Value", &"Deny").map_err(|e| e.to_string())?;
        line = format!(
            r#"reg add "{pol_key}" /v {pname} /t REG_DWORD /d 2 /f && reg add "{cs_key}" /v Value /t REG_SZ /d Deny /f"#
        );
    } else {
        let prev_u = saved.prev.remove(&id_u).unwrap_or_else(|| "Allow".into());
        key.set_value("Value", &prev_u).map_err(|e| e.to_string())?;
        let prev_m = saved.prev.remove(&id_m).unwrap_or_else(|| "Allow".into());
        let prev_p = saved.prev.remove(&id_p).unwrap_or_else(|| "none".into());
        let pol = match prev_p.parse::<u32>() {
            Ok(v) => format!(r#"reg add "{pol_key}" /v {pname} /t REG_DWORD /d {v} /f"#),
            Err(_) => format!(r#"reg delete "{pol_key}" /v {pname} /f"#),
        };
        line = format!(r#"{pol} & reg add "{cs_key}" /v Value /t REG_SZ /d {prev_m} /f"#);
    }
    let _ = std::fs::create_dir_all(crate::clam::config_dir());
    let _ = std::fs::write(saved_file(), serde_json::to_string_pretty(&saved).unwrap_or_default());
    elevated_cmd(&line)?;
    // Verificar de verdad lo que dejó Windows.
    let ok = if block { is_blocked(cap) } else { policy_value(cap) != Some(2) };
    if ok {
        Ok(())
    } else if block {
        Err("Windows no aplicó el bloqueo (no se aceptó el permiso de administrador).".into())
    } else {
        Err("Windows no quitó el bloqueo (no se aceptó el permiso de administrador).".into())
    }
}

// ---------------------------------------------------------------- uso actual e historial

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UseEvent {
    pub cap: String,
    pub app: String,
    pub start: u64, // segundos unix
    pub end: Option<u64>,
    /// Intento con el dispositivo bloqueado (la app se abrió pero Windows no la dejó usarlo).
    #[serde(default)]
    pub blocked: bool,
}

fn ft_to_unix(ft: u64) -> u64 {
    (ft / 10_000_000).saturating_sub(11_644_473_600)
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn friendly(name: &str) -> String {
    // NonPackaged: "C:#Users#x#app.exe" ; empaquetadas: "Microsoft.WindowsCamera_8wekyb3d8bbwe"
    let n = name.replace('#', "\\");
    let last = n.rsplit('\\').next().unwrap_or(&n);
    let last = last.split('_').next().unwrap_or(last);
    last.to_string()
}

/// Apps que están usando ahora cada capacidad: (cap, app).
pub fn in_use() -> Vec<(Cap, String)> {
    let mut out = Vec::new();
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let root = RegKey::predef(root);
        for cap in [Cap::Webcam, Cap::Microphone] {
            let Ok(k) = root.open_subkey(format!(r"{BASE}\{}", cap.key())) else { continue };
            scan_apps(&k, cap, "", &mut |app, start, stop| {
                if start > 0 && start > stop && !out.iter().any(|(c, a)| *c == cap && a == app) {
                    out.push((cap, app.to_string()));
                }
            });
        }
    }
    out
}

fn scan_apps(k: &RegKey, _cap: Cap, prefix: &str, f: &mut dyn FnMut(&str, u64, u64)) {
    for sub in k.enum_keys().flatten() {
        let Ok(s) = k.open_subkey(&sub) else { continue };
        if sub.eq_ignore_ascii_case("NonPackaged") {
            scan_apps(&s, _cap, "np", f);
            continue;
        }
        let start: u64 = s.get_value("LastUsedTimeStart").unwrap_or(0);
        let stop: u64 = s.get_value("LastUsedTimeStop").unwrap_or(0);
        let name = friendly(&sub);
        let _ = prefix;
        f(&name, start, stop);
    }
}

fn history_file() -> PathBuf {
    crate::clam::config_dir().join("privacy-history.json")
}

/// Días que se conserva el historial.
pub const KEEP_DAYS: u64 = 7;
const MAX_ENTRIES: usize = 200;

fn prune(h: &mut Vec<UseEvent>) {
    let limit = now_unix().saturating_sub(KEEP_DAYS * 86400);
    h.retain(|e| e.start >= limit);
    h.sort_by(|a, b| b.start.cmp(&a.start));
    h.truncate(MAX_ENTRIES);
}

fn load_history() -> Vec<UseEvent> {
    std::fs::read_to_string(history_file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

static HIST_CACHE: std::sync::Mutex<Option<(std::time::Instant, Vec<UseEvent>)>> = std::sync::Mutex::new(None);

/// Historial de los últimos 7 días (con caché de 2 s para no leer el archivo en cada fotograma).
pub fn history() -> Vec<UseEvent> {
    if let Ok(mut g) = HIST_CACHE.lock() {
        if let Some((t, v)) = g.as_ref() {
            if t.elapsed().as_secs() < 2 {
                return v.clone();
            }
        }
        let mut h = load_history();
        prune(&mut h);
        *g = Some((std::time::Instant::now(), h.clone()));
        return h;
    }
    Vec::new()
}

fn save_history(h: &[UseEvent]) {
    let _ = std::fs::create_dir_all(crate::clam::config_dir());
    let _ = std::fs::write(history_file(), serde_json::to_string(&h).unwrap_or_default());
    if let Ok(mut g) = HIST_CACHE.lock() {
        *g = None;
    }
}

/// Borra todo el historial guardado.
pub fn clear_history() {
    save_history(&[]);
}

/// Una fila por app: qué usó, cuándo fue la última vez y cuántas veces hoy.
#[derive(Clone, Debug)]
pub struct AppRow {
    pub app: String,
    pub cam: bool,
    pub mic: bool,
    pub last: u64,
    pub today: usize,
    /// El último evento fue un intento con el dispositivo bloqueado.
    pub blocked: bool,
}

pub fn grouped(h: &[UseEvent]) -> Vec<AppRow> {
    use chrono::TimeZone;
    let day = |t: u64| chrono::Local.timestamp_opt(t as i64, 0).single().map(|d| d.date_naive());
    let today = chrono::Local::now().date_naive();
    let mut rows: Vec<AppRow> = Vec::new();
    let mut starts_today: Vec<(String, std::collections::BTreeSet<u64>)> = Vec::new();
    for e in h {
        let idx = match rows.iter().position(|r| r.app == e.app) {
            Some(i) => i,
            None => {
                rows.push(AppRow { app: e.app.clone(), cam: false, mic: false, last: 0, today: 0, blocked: false });
                starts_today.push((e.app.clone(), Default::default()));
                rows.len() - 1
            }
        };
        let r = &mut rows[idx];
        if e.cap == Cap::Webcam.label() {
            r.cam = true;
        } else {
            r.mic = true;
        }
        if e.start > r.last {
            r.last = e.start;
            r.blocked = e.blocked;
        }
        if day(e.start) == Some(today) {
            // La app Cámara abre cámara y micrófono a la vez: cuenta como un solo uso.
            starts_today[idx].1.insert(e.start / 10);
        }
    }
    for (i, r) in rows.iter_mut().enumerate() {
        r.today = starts_today[i].1.len();
    }
    rows.sort_by(|a, b| b.last.cmp(&a.last));
    rows
}

/// Revisa el uso; devuelve avisos nuevos (app empezó a usar cámara/micrófono).
pub fn poll() -> Vec<String> {
    let mut notes = Vec::new();
    let mut hist = load_history();
    let before = hist.len();
    prune(&mut hist);
    let mut seen: Vec<(Cap, String, u64, u64)> = Vec::new();
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let root = RegKey::predef(root);
        for cap in [Cap::Webcam, Cap::Microphone] {
            let Ok(k) = root.open_subkey(format!(r"{BASE}\{}", cap.key())) else { continue };
            scan_apps(&k, cap, "", &mut |app, start, stop| {
                if start > 0 {
                    seen.push((cap, app.to_string(), ft_to_unix(start), if stop > start { ft_to_unix(stop) } else { 0 }));
                }
            });
        }
    }
    let mut changed = hist.len() != before;
    for (cap, app, start, stop) in seen {
        let label = cap.label().to_string();
        let existing = hist.iter_mut().find(|e| e.cap == label && e.app == app && e.start == start);
        match existing {
            Some(e) => {
                if e.end.is_none() && stop > 0 {
                    e.end = Some(stop);
                    changed = true;
                }
            }
            None => {
                // Solo registrar usos recientes (últimas 24 h) la primera vez para no llenar con historial viejo.
                if now_unix().saturating_sub(start) < 86400 {
                    notes.push(format!("{app} está usando: {}", label.to_lowercase()));
                    hist.push(UseEvent { cap: label, app, start, end: if stop > 0 { Some(stop) } else { None }, blocked: false });
                    changed = true;
                }
            }
        }
    }
    // Con el bloqueo activo Windows no registra nada; avisar cuando se abre una app que suele usarlos.
    for (cap, app) in blocked_attempts() {
        let label = cap.label().to_string();
        let now = now_unix();
        if hist.iter().any(|e| e.cap == label && e.app == app && e.blocked && now.saturating_sub(e.start) < 30) {
            continue;
        }
        notes.push(format!("{app} se abrió y quiere usar: {} (bloqueado)", label.to_lowercase()));
        hist.push(UseEvent { cap: label, app, start: now, end: Some(now), blocked: true });
        changed = true;
    }
    if changed {
        prune(&mut hist);
        save_history(&hist);
    }
    notes
}

pub fn fmt_time(t: u64) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(t as i64, 0).single().map(|d| d.format("%d-%m %H:%M").to_string()).unwrap_or_default()
}

// ---------------------------------------------------------------- intentos con el bloqueo activo

/// Apps conocidas que usan cámara/micrófono: (exe en minúsculas, cámara, micrófono).
const KNOWN: &[(&str, bool, bool)] = &[
    ("windowscamera.exe", true, true),
    ("zoom.exe", true, true),
    ("teams.exe", true, true),
    ("ms-teams.exe", true, true),
    ("skype.exe", true, true),
    ("discord.exe", true, true),
    ("whatsapp.exe", true, true),
    ("webex.exe", true, true),
    ("obs64.exe", true, true),
    ("obs32.exe", true, true),
    ("soundrecorder.exe", false, true),
    ("voicerecorder.exe", false, true),
    ("audacity.exe", false, true),
    ("meetily.exe", false, true),
];

const NOT_APPS: &[&str] = &["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "svchost.exe", "audiodg.exe"];

fn learned(cap: Cap) -> Vec<String> {
    // Apps de escritorio que ya usaron el dispositivo según Windows (HKCU\...\NonPackaged).
    let mut out = Vec::new();
    let root = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(k) = root.open_subkey(format!(r"{BASE}\{}\NonPackaged", cap.key())) {
        for sub in k.enum_keys().flatten() {
            let low = sub.to_lowercase();
            if low.contains("driverstore") || low.contains("#windows#") {
                continue;
            }
            if let Some(n) = low.rsplit('#').next() {
                if n.ends_with(".exe") && !NOT_APPS.contains(&n) {
                    out.push(n.to_string());
                }
            }
        }
    }
    out
}

fn pretty(exe: &str) -> String {
    match exe {
        "windowscamera.exe" => "Cámara de Windows".to_string(),
        "soundrecorder.exe" | "voicerecorder.exe" => "Grabadora de sonidos".to_string(),
        e => {
            let stem = e.trim_end_matches(".exe");
            let mut c = stem.chars();
            c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
        }
    }
}

static SEEN: std::sync::Mutex<Option<std::collections::HashSet<u32>>> = std::sync::Mutex::new(None);

/// Procesos nuevos de apps que usan cámara/micrófono mientras ese dispositivo está bloqueado.
fn blocked_attempts() -> Vec<(Cap, String)> {
    let blocked: Vec<Cap> = [Cap::Webcam, Cap::Microphone].into_iter().filter(|c| is_blocked(*c)).collect();
    let procs = crate::behavior::snapshot();
    let now: std::collections::HashSet<u32> = procs.iter().map(|p| p.0).collect();
    let prev = {
        let mut g = match SEEN.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        g.replace(now).unwrap_or_default()
    };
    let first_run = prev.is_empty();
    if blocked.is_empty() || first_run {
        return Vec::new();
    }
    let learned_cam = learned(Cap::Webcam);
    let learned_mic = learned(Cap::Microphone);
    let mut out: Vec<(Cap, String)> = Vec::new();
    for (pid, _, exe) in procs {
        if prev.contains(&pid) {
            continue;
        }
        let low = exe.to_lowercase();
        let (mut cam, mut mic) = KNOWN.iter().find(|k| k.0 == low).map(|k| (k.1, k.2)).unwrap_or((false, false));
        cam |= learned_cam.contains(&low);
        mic |= learned_mic.contains(&low);
        let name = pretty(&low);
        if cam && blocked.contains(&Cap::Webcam) && !out.iter().any(|(c, a)| *c == Cap::Webcam && *a == name) {
            out.push((Cap::Webcam, name.clone()));
        }
        if mic && blocked.contains(&Cap::Microphone) && !out.iter().any(|(c, a)| *c == Cap::Microphone && *a == name) {
            out.push((Cap::Microphone, name));
        }
    }
    out
}

/// Vigila en segundo plano (también con la ventana oculta en la bandeja) y avisa con una notificación.
pub fn start_monitor() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = std::thread::Builder::new().name("log-prune".into()).spawn(|| crate::prune_old_logs());
        let _ = std::thread::Builder::new().name("privacy-monitor".into()).spawn(|| loop {
            for n in poll() {
                crate::tray::toast(&n);
            }
            std::thread::sleep(std::time::Duration::from_secs(3));
        });
    });
}
