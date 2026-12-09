//! Anti-ransomware: Acceso controlado a carpetas de Windows (Defender) + vigilancia de
//! cambios masivos en las carpetas protegidas. Todo se hace con procesos externos
//! (PowerShell) y un observador de archivos liviano.
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Estado real del Acceso controlado a carpetas, leído de Defender.
#[derive(Clone, Debug, Default)]
pub struct CfaState {
    /// 0 = desactivado, 1 = activado, 2 = solo auditoría; None = no se pudo leer.
    pub mode: Option<u8>,
    /// Carpetas agregadas por el usuario (las de Windows van siempre).
    pub custom_folders: Vec<String>,
    /// Defender es el antivirus activo.
    pub defender_active: bool,
    /// Otros antivirus registrados en el Centro de seguridad.
    pub other_av: Vec<String>,
    pub tamper: bool,
    /// Una directiva de grupo controla el ajuste.
    pub policy: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct BlockEvent {
    pub when: String,
    pub audit: bool,
    pub process: String,
    pub target: String,
}

fn ps(script: &str) -> Result<String, String> {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(crate::clam::CREATE_NO_WINDOW);
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

const STATUS_PS: &str = r#"[Console]::OutputEncoding=[Text.Encoding]::UTF8
try { $p = Get-MpPreference -EA Stop; "MODE=$([int]$p.EnableControlledFolderAccess)"; foreach($f in $p.ControlledFolderAccessProtectedFolders){ if($f){ "FOLDER=$f" } } } catch { "ERR=$($_.Exception.Message)" }
try { $s = Get-MpComputerStatus -EA Stop; "AM=$($s.AMRunningMode)"; "TAMPER=$($s.IsTamperProtected)" } catch {}
try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -EA Stop | % { "AV=$($_.displayName)|$($_.productState)" } } catch {}
if (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access') { $k = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access'; if ($null -ne $k.EnableControlledFolderAccess) { 'POLICY=1' } }
"#;

pub fn read_status() -> CfaState {
    let mut st = CfaState::default();
    let out = match ps(STATUS_PS) {
        Ok(o) => o,
        Err(e) => {
            st.error = Some(format!("No se pudo consultar Windows Defender: {e}"));
            return st;
        }
    };
    let mut am_normal = false;
    for line in out.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("MODE=") {
            st.mode = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("FOLDER=") {
            st.custom_folders.push(v.to_string());
        } else if let Some(v) = line.strip_prefix("AM=") {
            am_normal = v.eq_ignore_ascii_case("Normal");
        } else if let Some(v) = line.strip_prefix("TAMPER=") {
            st.tamper = v.eq_ignore_ascii_case("True");
        } else if let Some(v) = line.strip_prefix("AV=") {
            let (name, state) = v.split_once('|').unwrap_or((v, "0"));
            let state: u32 = state.parse().unwrap_or(0);
            let enabled = (state >> 12) & 0xF == 1;
            let is_def = name.to_lowercase().contains("defender");
            if !is_def && enabled {
                st.other_av.push(name.to_string());
            }
        } else if line == "POLICY=1" {
            st.policy = true;
        } else if let Some(v) = line.strip_prefix("ERR=") {
            st.error = Some(v.to_string());
        }
    }
    st.defender_active = am_normal && st.other_av.is_empty();
    if st.mode.is_none() && st.error.is_none() {
        st.error = Some("Windows Defender no respondió.".into());
    }
    st
}

/// Bloqueos recientes del Acceso controlado (eventos 1123 = bloqueado, 1124 = auditado).
pub fn read_events(max: usize) -> Vec<BlockEvent> {
    let script = format!(
        r#"[Console]::OutputEncoding=[Text.Encoding]::UTF8
try {{ Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1123,1124}} -MaxEvents {max} -EA Stop | % {{ $x=[xml]$_.ToXml(); $d=@{{}}; foreach($n in $x.Event.EventData.Data){{ $d[$n.Name]=$n.'#text' }}; "EV=$($_.TimeCreated.ToString('yyyy-MM-ddTHH:mm:sszzz'))|$($_.Id)|$($d['Process Name'])|$($d['Path'])" }} }} catch {{}}"#
    );
    let Ok(out) = ps(&script) else { return Vec::new() };
    out.lines()
        .filter_map(|l| l.trim().strip_prefix("EV="))
        .filter_map(|v| {
            let mut it = v.splitn(4, '|');
            Some(BlockEvent {
                when: it.next()?.to_string(),
                audit: it.next()? == "1124",
                process: it.next().unwrap_or("").to_string(),
                target: it.next().unwrap_or("").to_string(),
            })
        })
        .collect()
}

pub enum Change {
    SetMode(bool),
    AddFolder(String),
    RemoveFolder(String),
    AddApp(String),
    RemoveApp(String),
}

fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Aplica un cambio con permisos de administrador (Windows muestra el aviso UAC).
/// Devuelve la lista de apps permitidas (solo visible como admin) si se pudo leer.
pub fn apply_elevated(change: &Change) -> Result<Option<Vec<String>>, String> {
    let dir = crate::clam::config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let script_path = dir.join("cfa-apply.ps1");
    let result_path = dir.join("cfa-result.txt");
    let _ = std::fs::remove_file(&result_path);
    let action = match change {
        Change::SetMode(true) => "Set-MpPreference -EnableControlledFolderAccess Enabled -EA Stop".to_string(),
        Change::SetMode(false) => "Set-MpPreference -EnableControlledFolderAccess Disabled -EA Stop".to_string(),
        Change::AddFolder(f) => format!("Add-MpPreference -ControlledFolderAccessProtectedFolders {} -EA Stop", q(f)),
        Change::RemoveFolder(f) => format!("Remove-MpPreference -ControlledFolderAccessProtectedFolders {} -EA Stop", q(f)),
        Change::AddApp(a) => format!("Add-MpPreference -ControlledFolderAccessAllowedApplications {} -EA Stop", q(a)),
        Change::RemoveApp(a) => format!("Remove-MpPreference -ControlledFolderAccessAllowedApplications {} -EA Stop", q(a)),
    };
    let check = match change {
        Change::SetMode(on) => format!(
            "if ([int](Get-MpPreference).EnableControlledFolderAccess -ne {}) {{ throw 'Windows no aplicó el cambio (lo bloquea la protección contra alteraciones o una directiva).' }}",
            if *on { 1 } else { 0 }
        ),
        _ => String::new(),
    };
    let res = q(&result_path.display().to_string());
    let script = format!(
        "$r = {res}\r\ntry {{ {action}; Start-Sleep -Milliseconds 400; {check}; $o = @('OK'); foreach($a in (Get-MpPreference).ControlledFolderAccessAllowedApplications){{ if($a){{ $o += \"APP=$a\" }} }}; [IO.File]::WriteAllLines($r, $o) }} catch {{ [IO.File]::WriteAllLines($r, @(\"ERR=$($_.Exception.Message)\")) }}\r\n"
    );
    // BOM UTF-8 para que PowerShell 5 lea bien los acentos de las rutas.
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(script.as_bytes());
    std::fs::write(&script_path, bytes).map_err(|e| e.to_string())?;
    let launcher = format!(
        "try {{ Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',{} -EA Stop; 'LAUNCHED' }} catch {{ 'DENIED' }}",
        q(&format!("\"{}\"", script_path.display()))
    );
    let out = ps(&launcher)?;
    if out.contains("DENIED") {
        return Err("No se aplicó: se canceló el permiso de administrador.".into());
    }
    let text = std::fs::read_to_string(&result_path).unwrap_or_default();
    let text = text.trim_start_matches('\u{feff}');
    if let Some(e) = text.lines().find_map(|l| l.strip_prefix("ERR=")) {
        return Err(friendly_error(e));
    }
    if !text.lines().any(|l| l.trim() == "OK") {
        return Err("Windows no confirmó el cambio.".into());
    }
    Ok(Some(text.lines().filter_map(|l| l.strip_prefix("APP=")).map(str::to_string).collect()))
}

fn friendly_error(e: &str) -> String {
    let l = e.to_lowercase();
    if l.contains("0x800106ba") || l.contains("not running") || l.contains("no se está ejecutando") {
        "Windows Defender no es el antivirus activo, así que Windows no permite cambiar el Acceso controlado.".into()
    } else if l.contains("0x80070005") || l.contains("denied") || l.contains("denegado") {
        "Windows rechazó el cambio (protección contra alteraciones o una directiva de la organización).".into()
    } else {
        e.to_string()
    }
}

/// Carpetas que Windows protege siempre con el Acceso controlado.
pub fn default_folders() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        for sub in ["Documents", "Pictures", "Videos", "Music", "Desktop", "Favorites"] {
            let p = home.join(sub);
            if p.is_dir() {
                v.push(p);
            }
        }
    }
    if let Some(pubdir) = std::env::var_os("PUBLIC").map(PathBuf::from) {
        for sub in ["Documents", "Pictures", "Videos", "Music"] {
            let p = pubdir.join(sub);
            if p.is_dir() {
                v.push(p);
            }
        }
    }
    v
}

pub fn folder_label(p: &Path) -> &'static str {
    match p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase().as_str() {
        "documents" => "Documentos",
        "pictures" => "Imágenes",
        "videos" => "Videos",
        "music" => "Música",
        "desktop" => "Escritorio",
        "favorites" => "Favoritos",
        _ => "",
    }
}

// ---------------- Vigilancia de cambios masivos ----------------

/// Ventana y umbral: N archivos distintos cambiados/renombrados en pocos segundos.
pub const WINDOW_SECS: u64 = 10;
pub const MASS_THRESHOLD: usize = 40;

const RANSOM_EXTS: &[&str] = &[
    "locked", "encrypted", "enc", "crypt", "crypted", "crypto", "cryp1", "crinf", "cerber", "cerber3",
    "locky", "zepto", "odin", "thor", "aesir", "wncry", "wnry", "wcry", "wncryt", "ryk", "ryuk",
    "conti", "lockbit", "lockbit3", "abcd", "djvu", "stop", "ecc", "ezz", "exx", "vvv", "micro",
    "zzzzz", "xtbl", "crab", "gdcb", "krab", "kraken", "darkness", "nochance", "sage", "globe",
    "petya", "hive", "blackcat", "akira", "babuk", "makop", "phobos", "dharma", "wallet", "onion",
    "medusa", "royal", "rhysida", "8base", "play", "basta",
];

const NOTE_HINTS: &[&str] = &[
    "readme_decrypt", "readme-decrypt", "how_to_decrypt", "how-to-decrypt", "how to decrypt",
    "decrypt_instructions", "decrypt-instructions", "decrypt_files", "restore_files", "restore-my-files",
    "recover_files", "recover-files", "how_to_recover", "how to recover", "help_decrypt",
    "_readme.txt", "!!!_read_me", "read_me_to_decrypt", "your_files_are_encrypted", "files_encrypted",
    "ransom_note", "decryption_instructions", "#decrypt", "!recovery", "readme_for_decrypt",
];

pub fn is_ransom_ext(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            let e = e.to_lowercase();
            RANSOM_EXTS.contains(&e.as_str()) && !matches!(e.as_str(), "play" | "stop" | "micro" | "wallet" | "globe" | "sage" | "royal")
        })
        .unwrap_or(false)
}

pub fn is_ransom_note(p: &Path) -> bool {
    let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
    NOTE_HINTS.iter().any(|h| n.contains(h))
}

#[derive(Clone, Debug)]
pub struct Alert {
    pub reason: String,
    pub folder: String,
    pub sample: Vec<String>,
}

pub struct Monitor {
    _watcher: notify::RecommendedWatcher,
    stop: Arc<AtomicBool>,
    pub rx: Receiver<Alert>,
    pub folders: Vec<PathBuf>,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

struct Window {
    events: VecDeque<(Instant, PathBuf)>,
    /// Archivos recién creados (copias, descargas, descompresión): sus cambios no cuentan.
    created: std::collections::HashMap<PathBuf, Instant>,
    last_alert: Option<Instant>,
}

pub fn start(folders: Vec<PathBuf>, ctx: eframe::egui::Context) -> Result<Monitor, String> {
    let (tx, rx) = mpsc::channel::<Alert>();
    let stop = Arc::new(AtomicBool::new(false));
    let win = Arc::new(Mutex::new(Window { events: VecDeque::new(), created: std::collections::HashMap::new(), last_alert: None }));
    let w2 = Arc::clone(&win);
    let tx2 = tx.clone();
    let ctx2 = ctx.clone();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let Ok(ev) = res else { return };
        let relevant = matches!(
            ev.kind,
            EventKind::Create(_) | EventKind::Modify(notify::event::ModifyKind::Name(_)) | EventKind::Modify(notify::event::ModifyKind::Data(_)) | EventKind::Modify(notify::event::ModifyKind::Any)
        );
        if !relevant {
            return;
        }
        let Ok(mut w) = w2.lock() else { return };
        let now = Instant::now();
        let cooled = w.last_alert.map(|t| now.duration_since(t) > Duration::from_secs(60)).unwrap_or(true);
        for p in ev.paths {
            let ps = p.to_string_lossy().to_lowercase();
            if ps.contains(r"\programdata\valkorguard") || ps.contains(r"\appdata\") || ps.ends_with(".tmp") || ps.contains("~$") {
                continue;
            }
            if crate::exclusions::is_excluded(&p) {
                continue;
            }
            if cooled && (is_ransom_ext(&p) || is_ransom_note(&p)) {
                let reason = if is_ransom_note(&p) {
                    "Apareció una nota de rescate típica de ransomware".to_string()
                } else {
                    "Apareció un archivo con extensión típica de ransomware".to_string()
                };
                w.last_alert = Some(now);
                let _ = tx2.send(Alert {
                    reason,
                    folder: p.parent().map(|x| x.display().to_string()).unwrap_or_default(),
                    sample: vec![p.display().to_string()],
                });
                ctx2.request_repaint();
                return;
            }
            if matches!(ev.kind, EventKind::Create(_)) {
                if w.created.len() > 5000 {
                    w.created.retain(|_, t| now.duration_since(*t) < Duration::from_secs(30));
                }
                w.created.insert(p, now);
                continue;
            }
            if w.created.get(&p).map(|t| now.duration_since(*t) < Duration::from_secs(30)).unwrap_or(false) {
                continue;
            }
            w.events.push_back((now, p));
        }
        while let Some((t, _)) = w.events.front() {
            if now.duration_since(*t) > Duration::from_secs(WINDOW_SECS) || w.events.len() > 2000 {
                w.events.pop_front();
            } else {
                break;
            }
        }
        if cooled {
            let distinct: HashSet<&PathBuf> = w.events.iter().map(|(_, p)| p).collect();
            if distinct.len() >= MASS_THRESHOLD {
                let sample: Vec<String> = distinct.iter().take(3).map(|p| p.display().to_string()).collect();
                let folder = w
                    .events
                    .back()
                    .and_then(|(_, p)| p.parent())
                    .map(|x| x.display().to_string())
                    .unwrap_or_default();
                let n = distinct.len();
                w.last_alert = Some(now);
                w.events.clear();
                let _ = tx2.send(Alert {
                    reason: format!("{n} archivos cambiaron en menos de {WINDOW_SECS} segundos"),
                    folder,
                    sample,
                });
                ctx2.request_repaint();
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
    drop(tx);
    crate::applog(&format!("anti-ransomware: vigilando {} carpetas", watching.len()));
    Ok(Monitor { _watcher: watcher, stop, rx, folders: watching })
}
