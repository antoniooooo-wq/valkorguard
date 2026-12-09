//! Monitor de comportamiento (EDR liviano) y revisión de programas de inicio.
//! Todo es sondeo de bajo costo: registro, carpetas de Inicio, tareas, servicios,
//! lista de procesos (Toolhelp) y un observador de la carpeta Temp.
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use winreg::enums::*;
use winreg::{RegKey, HKEY};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

// ---------------- Entradas de inicio ----------------

#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    RunUser,
    RunOnceUser,
    RunMachine,
    RunMachine32,
    RunOnceMachine,
    FolderUser,
    FolderCommon,
    Task,
    Service,
}

impl Source {
    pub fn label(&self) -> &'static str {
        match self {
            Source::RunUser => "Registro · usuario",
            Source::RunOnceUser => "Registro · una vez (usuario)",
            Source::RunMachine => "Registro · todos los usuarios",
            Source::RunMachine32 => "Registro · todos (32 bits)",
            Source::RunOnceMachine => "Registro · una vez (todos)",
            Source::FolderUser => "Carpeta Inicio · usuario",
            Source::FolderCommon => "Carpeta Inicio · todos",
            Source::Task => "Tarea programada",
            Source::Service => "Servicio",
        }
    }
    /// Cambiarlo requiere permisos de administrador.
    pub fn machine(&self) -> bool {
        matches!(self, Source::RunMachine | Source::RunMachine32 | Source::RunOnceMachine | Source::FolderCommon | Source::Task | Source::Service)
    }
    /// Clave StartupApproved que usa el Administrador de tareas para activar/desactivar.
    fn approved(&self) -> Option<(&'static str, &'static str)> {
        const A: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
        let _ = A;
        match self {
            Source::RunUser => Some(("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run")),
            Source::RunMachine => Some(("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run")),
            Source::RunMachine32 => Some(("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32")),
            Source::FolderUser => Some(("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder")),
            Source::FolderCommon => Some(("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder")),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AutoEntry {
    pub source: Source,
    pub name: String,
    pub command: String,
    /// Ejecutable o archivo que se abre (si se pudo deducir).
    pub target: Option<PathBuf>,
    pub enabled: bool,
}

impl AutoEntry {
    pub fn key(&self) -> String {
        format!("{:?}|{}|{}", self.source, self.name.to_lowercase(), self.command.to_lowercase())
    }
    pub fn can_toggle(&self) -> bool {
        self.source.approved().is_some()
    }
}

fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        if let Some(j) = after.find('%') {
            let var = &after[..j];
            match std::env::var(var) {
                Ok(v) if !var.is_empty() => out.push_str(&v),
                _ => {
                    out.push('%');
                    out.push_str(var);
                    out.push('%');
                }
            }
            rest = &after[j + 1..];
        } else {
            out.push('%');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Deduce el ejecutable de una línea de comandos ("C:\a b\x.exe" -arg, C:\x.exe /y, rundll32 …).
pub fn exe_from_command(cmd: &str) -> Option<PathBuf> {
    let c = expand_env(cmd.trim());
    let path = if let Some(r) = c.strip_prefix('"') {
        r.split('"').next().unwrap_or("").to_string()
    } else {
        let l = c.to_lowercase();
        let mut end = None;
        for ext in [".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".lnk", ".com", ".scr"] {
            if let Some(i) = l.find(ext) {
                let e = i + ext.len();
                if end.map(|x| e < x).unwrap_or(true) {
                    end = Some(e);
                }
            }
        }
        match end {
            Some(e) => c[..e].to_string(),
            None => c.split_whitespace().next().unwrap_or("").to_string(),
        }
    };
    if path.is_empty() {
        return None;
    }
    let p = PathBuf::from(&path);
    if p.is_absolute() {
        return Some(p);
    }
    // Nombre suelto: buscar en System32.
    let sys = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32").join(&path);
    if sys.is_file() {
        Some(sys)
    } else {
        Some(p)
    }
}

fn read_approved(hive: &str, key: &str) -> HashMap<String, bool> {
    let mut m = HashMap::new();
    let root = RegKey::predef(if hive == "HKCU" { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE });
    if let Ok(k) = root.open_subkey_with_flags(key, KEY_READ) {
        for (name, val) in k.enum_values().flatten() {
            let first = val.bytes.first().copied().unwrap_or(2);
            m.insert(name.to_lowercase(), first & 1 == 0);
        }
    }
    m
}

fn run_values(root: HKEY, path: &str, src: Source, out: &mut Vec<AutoEntry>) {
    let r = RegKey::predef(root);
    let Ok(k) = r.open_subkey_with_flags(path, KEY_READ) else { return };
    let approved = src.approved().map(|(h, a)| read_approved(h, a)).unwrap_or_default();
    for (name, _) in k.enum_values().flatten() {
        let cmd: String = k.get_value(&name).unwrap_or_default();
        if cmd.trim().is_empty() {
            continue;
        }
        let enabled = approved.get(&name.to_lowercase()).copied().unwrap_or(true);
        out.push(AutoEntry { target: exe_from_command(&cmd), source: src.clone(), name, command: cmd, enabled });
    }
}

fn folder_entries(dir: &Path, src: Source, out: &mut Vec<AutoEntry>) {
    let approved = src.approved().map(|(h, a)| read_approved(h, a)).unwrap_or_default();
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.eq_ignore_ascii_case("desktop.ini") || !e.path().is_file() {
            continue;
        }
        let enabled = approved.get(&name.to_lowercase()).copied().unwrap_or(true);
        out.push(AutoEntry {
            source: src.clone(),
            command: e.path().display().to_string(),
            target: Some(e.path()),
            name,
            enabled,
        });
    }
}

pub fn user_startup_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\Startup"))
}

pub fn common_startup_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join(r"Microsoft\Windows\Start Menu\Programs\StartUp")
}

/// Programas de inicio "clásicos" (los del Administrador de tareas).
pub fn startup_programs() -> Vec<AutoEntry> {
    let mut v = Vec::new();
    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUNONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    run_values(HKEY_CURRENT_USER, RUN, Source::RunUser, &mut v);
    run_values(HKEY_CURRENT_USER, RUNONCE, Source::RunOnceUser, &mut v);
    run_values(HKEY_LOCAL_MACHINE, RUN, Source::RunMachine, &mut v);
    run_values(HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", Source::RunMachine32, &mut v);
    run_values(HKEY_LOCAL_MACHINE, RUNONCE, Source::RunOnceMachine, &mut v);
    if let Some(d) = user_startup_dir() {
        folder_entries(&d, Source::FolderUser, &mut v);
    }
    folder_entries(&common_startup_dir(), Source::FolderCommon, &mut v);
    v
}

fn hidden_cmd(exe: &str) -> Command {
    let mut c = Command::new(exe);
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        c.creation_flags(crate::clam::CREATE_NO_WINDOW);
    }
    c
}

pub fn scheduled_tasks() -> Vec<String> {
    let Ok(out) = hidden_cmd("schtasks.exe").args(["/query", "/fo", "csv", "/nh"]).output() else { return Vec::new() };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut v: Vec<String> = text
        .lines()
        .filter_map(|l| l.strip_prefix('"').and_then(|r| r.split('"').next()))
        .filter(|n| n.starts_with('\\'))
        .map(str::to_string)
        .collect();
    v.sort();
    v.dedup();
    v
}

pub fn services() -> Vec<(String, String)> {
    let mut v = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(root) = hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ) else { return v };
    for name in root.enum_keys().flatten() {
        let Ok(k) = root.open_subkey_with_flags(&name, KEY_READ) else { continue };
        let ty: u32 = k.get_value("Type").unwrap_or(0);
        if ty & 0x30 == 0 {
            continue; // solo servicios Win32 (no drivers)
        }
        let img: String = k.get_value("ImagePath").unwrap_or_default();
        if img.is_empty() {
            continue;
        }
        v.push((name, img));
    }
    v
}

/// Activa o desactiva como lo hace el Administrador de tareas (reversible).
pub fn set_enabled(e: &AutoEntry, on: bool) -> Result<(), String> {
    let Some((hive, key)) = e.source.approved() else {
        return Err("Esta entrada no se puede desactivar desde aquí.".into());
    };
    let data = if on { "020000000000000000000000".to_string() } else {
        // 03 + FILETIME de ahora (como Windows).
        let ft = (chrono::Utc::now().timestamp() as u64 + 11_644_473_600) * 10_000_000;
        let mut s = String::from("03000000");
        for b in ft.to_le_bytes() {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    let args = [
        "add".to_string(),
        format!("{hive}\\{key}"),
        "/v".into(),
        e.name.clone(),
        "/t".into(),
        "REG_BINARY".into(),
        "/d".into(),
        data,
        "/f".into(),
    ];
    if hive == "HKCU" {
        let st = hidden_cmd("reg.exe").args(&args).status().map_err(|e| e.to_string())?;
        if st.success() { Ok(()) } else { Err("Windows no permitió el cambio.".into()) }
    } else {
        let line = args.iter().map(|a| format!("'{}'", a.replace('\'', "''"))).collect::<Vec<_>>().join(",");
        elevated(&format!("& reg.exe @({line}) | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw 'reg falló' }}"))
    }
}

/// Ejecuta un bloque de PowerShell como administrador (un aviso UAC) y espera.
pub fn elevated(body: &str) -> Result<(), String> {
    let dir = crate::clam::config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let script = dir.join("vg-elevated.ps1");
    let result = dir.join("vg-elevated.txt");
    let _ = std::fs::remove_file(&result);
    let res = result.display().to_string().replace('\'', "''");
    let text = format!("try {{ {body}; [IO.File]::WriteAllText('{res}','OK') }} catch {{ [IO.File]::WriteAllText('{res}', \"ERR=$($_.Exception.Message)\") }}\r\n");
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(text.as_bytes());
    std::fs::write(&script, bytes).map_err(|e| e.to_string())?;
    let launcher = format!(
        "try {{ Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{}\"' -EA Stop; 'OK' }} catch {{ 'DENIED' }}",
        script.display().to_string().replace('\'', "''")
    );
    let out = hidden_cmd("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &launcher])
        .output()
        .map_err(|e| e.to_string())?;
    if String::from_utf8_lossy(&out.stdout).contains("DENIED") {
        return Err("Se canceló el permiso de administrador.".into());
    }
    let r = std::fs::read_to_string(&result).unwrap_or_default();
    if r.trim() == "OK" {
        Ok(())
    } else if let Some(e) = r.strip_prefix("ERR=") {
        Err(e.trim().to_string())
    } else {
        Err("Windows no confirmó el cambio.".into())
    }
}

pub fn disable_task(name: &str) -> Result<(), String> {
    elevated(&format!("schtasks.exe /Change /TN '{}' /Disable | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw 'schtasks falló' }}", name.replace('\'', "''")))
}

pub fn disable_service(name: &str) -> Result<(), String> {
    elevated(&format!("Stop-Service -Name '{0}' -Force -EA SilentlyContinue; Set-Service -Name '{0}' -StartupType Disabled -EA Stop", name.replace('\'', "''")))
}

// ---------------- Firmas digitales ----------------

#[derive(Clone, Debug, Default)]
pub struct SigInfo {
    /// "Valid", "NotSigned", "HashMismatch", "UnknownError", "Missing"…
    pub status: String,
    pub publisher: String,
    /// Destino real (para accesos directos .lnk).
    pub resolved: Option<PathBuf>,
}

/// Lee firma y editor de varios archivos en una sola llamada a PowerShell.
pub fn signatures(paths: &[PathBuf]) -> HashMap<String, SigInfo> {
    let mut m = HashMap::new();
    if paths.is_empty() {
        return m;
    }
    let list = paths.iter().map(|p| format!("'{}'", p.display().to_string().replace('\'', "''"))).collect::<Vec<_>>().join(",");
    let script = format!(
        r#"[Console]::OutputEncoding=[Text.Encoding]::UTF8
$sh = New-Object -ComObject WScript.Shell
foreach($p in @({list})) {{ $t = $p; if ($p -like '*.lnk') {{ try {{ $t = $sh.CreateShortcut($p).TargetPath }} catch {{}} }}
 if (-not $t -or -not (Test-Path -LiteralPath $t)) {{ "SIG=$p|Missing||$t"; continue }}
 $s = Get-AuthenticodeSignature -LiteralPath $t -EA SilentlyContinue; $pub = ''
 if ($s.SignerCertificate) {{ if ($s.SignerCertificate.Subject -match 'CN="?([^",]+)') {{ $pub = $matches[1] }} }}
 if (-not $pub) {{ try {{ $pub = (Get-Item -LiteralPath $t).VersionInfo.CompanyName }} catch {{}} }}
 "SIG=$p|$($s.Status)|$pub|$t" }}"#
    );
    let Ok(out) = hidden_cmd("powershell.exe").args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script]).output() else { return m };
    for l in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(v) = l.trim().strip_prefix("SIG=") else { continue };
        let mut it = v.splitn(4, '|');
        let p = it.next().unwrap_or("").to_lowercase();
        let status = it.next().unwrap_or("").to_string();
        let publisher = it.next().unwrap_or("").trim().to_string();
        let resolved = it.next().filter(|s| !s.is_empty()).map(PathBuf::from);
        m.insert(p, SigInfo { status, publisher, resolved });
    }
    m
}

// ---------------- Procesos ----------------

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    pid: u32,
    heap_id: usize,
    module_id: u32,
    threads: u32,
    ppid: u32,
    pri: i32,
    flags: u32,
    exe: [u16; 260],
}

extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Process32FirstW(h: isize, e: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h: isize, e: *mut ProcessEntry32W) -> i32;
    fn CloseHandle(h: isize) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn TerminateProcess(h: isize, code: u32) -> i32;
    fn QueryFullProcessImageNameW(h: isize, flags: u32, buf: *mut u16, len: *mut u32) -> i32;
}
#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(h: isize, class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> i32;
}

pub fn snapshot() -> Vec<(u32, u32, String)> {
    let mut v = Vec::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(2, 0);
        if h == -1 || h == 0 {
            return v;
        }
        let mut e: ProcessEntry32W = std::mem::zeroed();
        e.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        if Process32FirstW(h, &mut e) != 0 {
            loop {
                let n = e.exe.iter().position(|&c| c == 0).unwrap_or(260);
                v.push((e.pid, e.ppid, String::from_utf16_lossy(&e.exe[..n])));
                if Process32NextW(h, &mut e) == 0 {
                    break;
                }
            }
        }
        CloseHandle(h);
    }
    v
}

pub fn image_and_cmd(pid: u32) -> (String, String) {
    proc_info(pid)
}

fn proc_info(pid: u32) -> (String, String) {
    unsafe {
        let h = OpenProcess(0x1000, 0, pid);
        if h == 0 {
            return (String::new(), String::new());
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let path = if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            String::new()
        };
        let mut raw = vec![0u8; 8192];
        let mut ret = 0u32;
        let mut cmd = String::new();
        if NtQueryInformationProcess(h, 60, raw.as_mut_ptr(), raw.len() as u32, &mut ret) >= 0 {
            let l = u16::from_le_bytes([raw[0], raw[1]]) as usize;
            let ptr = *(raw.as_ptr().add(8) as *const *const u16);
            if !ptr.is_null() && l > 0 && l < 16000 {
                let s = std::slice::from_raw_parts(ptr, l / 2);
                cmd = String::from_utf16_lossy(s);
            }
        }
        CloseHandle(h);
        (path, cmd)
    }
}

pub fn kill(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(0x0001, 0, pid);
        if h == 0 {
            return false;
        }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        ok
    }
}

const SHELLS: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"];
const OFFICE: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe"];

/// Devuelve el motivo si el proceso es sospechoso.
pub fn judge(name: &str, cmd: &str, parent: &str) -> Option<String> {
    let n = name.to_lowercase();
    let c = cmd.to_lowercase();
    let p = parent.to_lowercase();
    if OFFICE.contains(&p.as_str()) && SHELLS.contains(&n.as_str()) {
        return Some(format!("{} abrió {}, algo típico de documentos con macros maliciosas", parent, name));
    }
    if n == "powershell.exe" || n == "pwsh.exe" {
        let toks: Vec<&str> = c.split_whitespace().collect();
        let flag = |t: &str| -> Option<String> {
            if t.starts_with('-') || t.starts_with('/') {
                Some(t.trim_start_matches(['-', '/']).to_string())
            } else {
                None
            }
        };
        let enc = toks.iter().filter_map(|t| flag(t)).any(|f| f == "ec" || (!f.is_empty() && "encodedcommand".starts_with(f.as_str())));
        if enc {
            return Some("PowerShell con un comando codificado (oculta lo que ejecuta)".into());
        }
        let hidden = toks.windows(2).any(|w| {
            flag(w[0]).map(|f| f.len() >= 1 && "windowstyle".starts_with(f.as_str())).unwrap_or(false) && w[1].starts_with('h')
        });
        if hidden {
            return Some("PowerShell ejecutándose en una ventana oculta".into());
        }
        if (c.contains("downloadstring") || c.contains("iex(") || c.contains("invoke-expression")) && c.contains("http") {
            return Some("PowerShell descargando y ejecutando código de internet".into());
        }
    }
    if matches!(n.as_str(), "wscript.exe" | "cscript.exe" | "mshta.exe") && (c.contains("\\temp\\") || c.contains("\\appdata\\local\\temp")) {
        return Some(format!("{name} ejecutando un script desde la carpeta Temp"));
    }
    if n == "mshta.exe" && (c.contains("http:") || c.contains("https:") || c.contains("javascript:") || c.contains("vbscript:")) {
        return Some("mshta ejecutando código remoto".into());
    }
    None
}

// ---------------- Eventos del monitor ----------------

#[derive(Clone, Debug)]
pub enum Kind {
    Autostart(AutoEntry),
    Task(String),
    Service(String, String),
    Script(PathBuf),
    Process { pid: u32, exe: String, cmd: String },
}

#[derive(Clone, Debug)]
pub struct Event {
    pub kind: Kind,
    pub title: String,
    pub detail: String,
    /// Clave para "Permitir" (no volver a avisar).
    pub allow_key: String,
}

pub struct Monitor {
    stop: Arc<AtomicBool>,
    pub rx: Receiver<Event>,
    _temp: Option<notify::RecommendedWatcher>,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn baseline_path() -> PathBuf {
    crate::clam::config_dir().join("autostart-baseline.txt")
}

fn load_baseline() -> Option<HashSet<String>> {
    std::fs::read_to_string(baseline_path()).ok().map(|t| t.lines().map(str::to_string).collect())
}

fn save_baseline(b: &HashSet<String>) {
    let mut v: Vec<&String> = b.iter().collect();
    v.sort();
    let _ = std::fs::write(baseline_path(), v.into_iter().cloned().collect::<Vec<_>>().join("\n"));
}

const SCRIPT_EXTS: &[&str] = &["ps1", "vbs", "vbe", "js", "jse", "bat", "cmd", "hta", "wsf"];

fn script_is_noise(p: &Path) -> bool {
    let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
    n.starts_with("__psscriptpolicytest") || n.starts_with("ps-script-") || n.contains("valkorguard")
}

pub fn start(allow: Vec<String>, ctx: eframe::egui::Context) -> Result<Monitor, String> {
    let (tx, rx) = mpsc::channel::<Event>();
    let stop = Arc::new(AtomicBool::new(false));
    let allow: HashSet<String> = allow.into_iter().map(|s| s.to_lowercase()).collect();

    // Scripts creados en Temp.
    let temp = crate::settings::temp_dir();
    let tx_t = tx.clone();
    let ctx_t = ctx.clone();
    let allow_t = allow.clone();
    let mut last_script: Option<Instant> = None;
    let mut temp_watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let Ok(ev) = res else { return };
        if !matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(notify::event::ModifyKind::Name(_))) {
            return;
        }
        for p in ev.paths {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
            if !SCRIPT_EXTS.contains(&ext.as_str()) || script_is_noise(&p) || !p.is_file() {
                continue;
            }
            let key = format!("script:{}", p.display().to_string().to_lowercase());
            if allow_t.contains(&key) {
                continue;
            }
            if last_script.map(|t| t.elapsed() < Duration::from_secs(20)).unwrap_or(false) {
                continue;
            }
            last_script = Some(Instant::now());
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let _ = tx_t.send(Event {
                title: format!("Script nuevo en Temp: {name}"),
                detail: p.display().to_string(),
                allow_key: key,
                kind: Kind::Script(p.clone()),
            });
            ctx_t.request_repaint();
        }
    })
    .ok();
    if let Some(w) = temp_watcher.as_mut() {
        if w.watch(&temp, RecursiveMode::Recursive).is_err() {
            temp_watcher = None;
        }
    }

    let stop2 = Arc::clone(&stop);
    thread::Builder::new()
        .name("behavior".into())
        .spawn(move || poll_loop(stop2, tx, ctx, allow))
        .map_err(|e| e.to_string())?;
    crate::applog("comportamiento: monitor iniciado");
    Ok(Monitor { stop, rx, _temp: temp_watcher })
}

fn poll_loop(stop: Arc<AtomicBool>, tx: Sender<Event>, ctx: eframe::egui::Context, allow: HashSet<String>) {
    let me = std::process::id();
    let mut seen: HashSet<u32> = snapshot().into_iter().map(|(p, _, _)| p).collect();
    let mut baseline = load_baseline();
    let mut first = baseline.is_none();
    let mut base = baseline.take().unwrap_or_default();
    let mut tick: u64 = 0;
    let send = |e: Event| {
        let _ = tx.send(e);
        ctx.request_repaint();
    };
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        // Procesos nuevos (cada 2 s).
        let snap = snapshot();
        let names: HashMap<u32, String> = snap.iter().map(|(p, _, n)| (*p, n.clone())).collect();
        let mut now_seen = HashSet::with_capacity(snap.len());
        for (pid, ppid, name) in &snap {
            now_seen.insert(*pid);
            if seen.contains(pid) || *ppid == me {
                continue;
            }
            let ln = name.to_lowercase();
            if !SHELLS.contains(&ln.as_str()) {
                continue;
            }
            let parent = names.get(ppid).cloned().unwrap_or_default();
            let (exe, cmd) = proc_info(*pid);
            if let Some(reason) = judge(name, &cmd, &parent) {
                let key = format!("proc:{}|{}", ln, reason.to_lowercase());
                if allow.contains(&key) {
                    continue;
                }
                send(Event {
                    title: reason,
                    detail: if cmd.is_empty() { exe.clone() } else { cmd.clone() },
                    allow_key: key,
                    kind: Kind::Process { pid: *pid, exe, cmd },
                });
            }
        }
        seen = now_seen;

        // Entradas de inicio (cada ~20 s), tareas y servicios (cada ~2 min).
        if tick % 10 == 0 {
            let mut keys: Vec<(String, Event)> = Vec::new();
            for e in startup_programs() {
                let k = format!("auto:{}", e.key());
                let ev = Event {
                    title: format!("Nuevo programa de inicio: {}", e.name),
                    detail: format!("{} · {}", e.source.label(), e.command),
                    allow_key: k.clone(),
                    kind: Kind::Autostart(e),
                };
                keys.push((k, ev));
            }
            if tick % 60 == 0 {
                for t in scheduled_tasks() {
                    let k = format!("task:{}", t.to_lowercase());
                    keys.push((k.clone(), Event { title: format!("Nueva tarea programada: {}", t.rsplit('\\').next().unwrap_or(&t)), detail: t.clone(), allow_key: k, kind: Kind::Task(t) }));
                }
                for (n, img) in services() {
                    let k = format!("svc:{}", n.to_lowercase());
                    keys.push((k.clone(), Event { title: format!("Nuevo servicio: {n}"), detail: img.clone(), allow_key: k, kind: Kind::Service(n, img) }));
                }
            }
            let mut changed = false;
            for (k, ev) in keys {
                if base.insert(k.clone()) {
                    changed = true;
                    if !first && !allow.contains(&k) && !(tick == 0 && !k.starts_with("auto:")) {
                        send(ev);
                    }
                }
            }
            // En el primer arranque solo se toma la foto inicial.
            if changed || first {
                save_baseline(&base);
            }
            first = false;
        }
        tick += 1;
        for _ in 0..4 {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            thread::sleep(Duration::from_millis(500));
        }
    }
}
