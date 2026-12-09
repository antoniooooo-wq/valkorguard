//! Modo juego: silencia avisos y pospone análisis pesados en pantalla completa.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const QUNS_BUSY: i32 = 2;
const QUNS_D3D_FULLSCREEN: i32 = 3;
const QUNS_PRESENTATION: i32 = 4;

static AUTO: AtomicBool = AtomicBool::new(true);
static MANUAL: AtomicBool = AtomicBool::new(false);
static SUPPRESS_AUTO: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static DEFERRED: Mutex<Vec<String>> = Mutex::new(Vec::new());
static OPT_SILENCE: AtomicBool = AtomicBool::new(true);
static OPT_POSTPONE: AtomicBool = AtomicBool::new(true);
static OPT_PRIO: AtomicBool = AtomicBool::new(true);
static OPT_POWER: AtomicBool = AtomicBool::new(false);
static OPT_RAM: AtomicBool = AtomicBool::new(true);
static AUTO_APP: Mutex<String> = Mutex::new(String::new());
static POWER_ORIG: Mutex<Option<String>> = Mutex::new(None);
const HIGH_PERF: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

#[link(name = "shell32")]
#[link(name = "user32")]
extern "system" {
    fn SHQueryUserNotificationState(state: *mut i32) -> i32;
    fn GetForegroundWindow() -> isize;
    fn GetWindowRect(h: isize, r: *mut Rect) -> i32;
    fn GetWindowThreadProcessId(h: isize, pid: *mut u32) -> u32;
    fn MonitorFromWindow(h: isize, flags: u32) -> isize;
    fn GetMonitorInfoW(h: isize, i: *mut MonitorInfo) -> i32;
    fn GetClassNameW(h: isize, s: *mut u16, n: i32) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn IsWindowVisible(h: isize) -> i32;
}

#[repr(C)]
struct Rect { left: i32, top: i32, right: i32, bottom: i32 }

#[repr(C)]
struct MonitorInfo {
    size: u32,
    monitor: Rect,
    work: Rect,
    flags: u32,
}

/// Opciones del modo juego (se leen de Ajustes).
pub fn set_options(silence: bool, postpone: bool, prio: bool, power: bool, ram: bool) {
    OPT_SILENCE.store(silence, Ordering::SeqCst);
    OPT_POSTPONE.store(postpone, Ordering::SeqCst);
    OPT_PRIO.store(prio, Ordering::SeqCst);
    OPT_POWER.store(power, Ordering::SeqCst);
    OPT_RAM.store(ram, Ordering::SeqCst);
}

/// ¿Hay que silenciar avisos ahora?
pub fn silencing() -> bool {
    is_active() && OPT_SILENCE.load(Ordering::SeqCst)
}

/// ¿Hay que posponer análisis ahora?
pub fn postponing() -> bool {
    is_active() && OPT_POSTPONE.load(Ordering::SeqCst)
}

pub fn wants_free_ram() -> bool {
    OPT_RAM.load(Ordering::SeqCst)
}

/// Programa que activó el modo juego solo (None si se encendió a mano).
pub fn auto_app() -> Option<String> {
    if !is_active() || manual() {
        return None;
    }
    AUTO_APP.lock().ok().map(|g| g.clone()).filter(|s| !s.is_empty())
}

pub fn set_auto(on: bool) {
    AUTO.store(on, Ordering::SeqCst);
    if on {
        SUPPRESS_AUTO.store(false, Ordering::SeqCst);
    }
}

pub fn auto_enabled() -> bool {
    AUTO.load(Ordering::SeqCst)
}

pub fn set_manual(on: bool) {
    MANUAL.store(on, Ordering::SeqCst);
    if !on && fullscreen_now() {
        SUPPRESS_AUTO.store(true, Ordering::SeqCst);
    }
    if on {
        SUPPRESS_AUTO.store(false, Ordering::SeqCst);
    }
}

pub fn manual() -> bool {
    MANUAL.load(Ordering::SeqCst)
}

pub fn is_active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

/// Cambia el interruptor del menú: si está activo lo apaga; si no, lo enciende a mano.
pub fn toggle_manual() -> bool {
    let next = !is_active();
    set_manual(next);
    let _ = poll();
    is_active()
}

pub fn defer_toast(body: &str) {
    if body.trim().is_empty() {
        return;
    }
    if let Ok(mut g) = DEFERRED.lock() {
        if !g.iter().any(|s| s == body) {
            g.push(body.to_string());
        }
    }
}

pub fn take_deferred() -> Vec<String> {
    DEFERRED.lock().map(|mut g| g.drain(..).collect()).unwrap_or_default()
}

/// Actualiza el estado. Devuelve true si cambió (activo / inactivo).
pub fn poll() -> bool {
    if AUTO.load(Ordering::SeqCst) && !fullscreen_now() {
        SUPPRESS_AUTO.store(false, Ordering::SeqCst);
    }
    let auto = AUTO.load(Ordering::SeqCst)
        && !SUPPRESS_AUTO.load(Ordering::SeqCst)
        && fullscreen_now();
    let now = MANUAL.load(Ordering::SeqCst) || auto;
    let prev = ACTIVE.swap(now, Ordering::SeqCst);
    if now && !prev && auto {
        if let Ok(mut g) = AUTO_APP.lock() {
            *g = foreground_exe();
        }
    }
    prev != now
}

fn fullscreen_now() -> bool {
    let mut state: i32 = 0;
    unsafe {
        if SHQueryUserNotificationState(&mut state) >= 0
            && matches!(state, QUNS_BUSY | QUNS_D3D_FULLSCREEN | QUNS_PRESENTATION)
        {
            return true;
        }
    }
    foreground_covers_monitor()
}

fn foreground_covers_monitor() -> bool {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd == 0 || IsWindowVisible(hwnd) == 0 {
            return false;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == GetCurrentProcessId() {
            return false;
        }
        let mut class = [0u16; 64];
        GetClassNameW(hwnd, class.as_mut_ptr(), 64);
        let class = String::from_utf16_lossy(&class).trim_end_matches('\0').to_string();
        if matches!(
            class.as_str(),
            "Shell_TrayWnd" | "Shell_SecondaryTrayWnd" | "Progman" | "WorkerW"
                | "Windows.UI.Core.CoreWindow" | "XamlExplorerHostIslandWindow"
                | "ForegroundStaging" | "MultitaskingViewFrame"
        ) {
            return false;
        }
        let mut wr = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        if GetWindowRect(hwnd, &mut wr) == 0 {
            return false;
        }
        let mon = MonitorFromWindow(hwnd, 2); // MONITOR_DEFAULTTONEAREST
        if mon == 0 {
            return false;
        }
        let mut mi = MonitorInfo {
            size: std::mem::size_of::<MonitorInfo>() as u32,
            monitor: Rect { left: 0, top: 0, right: 0, bottom: 0 },
            work: Rect { left: 0, top: 0, right: 0, bottom: 0 },
            flags: 0,
        };
        if GetMonitorInfoW(mon, &mut mi) == 0 {
            return false;
        }
        let m = mi.monitor;
        // Cubre casi todo el monitor (juego sin bordes o exclusivo), no una ventana maximizada normal.
        let tol = 8;
        wr.left <= m.left + tol
            && wr.top <= m.top + tol
            && wr.right >= m.right - tol
            && wr.bottom >= m.bottom - tol
    }
}

/// Evita consultar el API más de una vez por intervalo desde el hilo de la UI.
pub struct Ticker {
    last: Option<Instant>,
}

impl Ticker {
    pub fn new() -> Self {
        Self { last: None }
    }

    pub fn due(&mut self) -> bool {
        match self.last {
            Some(t) if t.elapsed() < Duration::from_millis(900) => false,
            _ => {
                self.last = Some(Instant::now());
                true
            }
        }
    }
}


#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn CloseHandle(h: isize) -> i32;
    fn QueryFullProcessImageNameW(h: isize, flags: u32, name: *mut u16, len: *mut u32) -> i32;
    fn GetCurrentProcess() -> isize;
    fn SetPriorityClass(h: isize, class: u32) -> i32;
    fn K32GetProcessMemoryInfo(h: isize, c: *mut MemCounters, cb: u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Process32FirstW(snap: isize, e: *mut ProcEntry) -> i32;
    fn Process32NextW(snap: isize, e: *mut ProcEntry) -> i32;
}

#[repr(C)]
struct MemCounters {
    cb: u32,
    page_faults: u32,
    peak_ws: usize,
    ws: usize,
    q1: usize,
    q2: usize,
    q3: usize,
    q4: usize,
    pagefile: usize,
    peak_pagefile: usize,
}

#[repr(C)]
struct ProcEntry {
    size: u32,
    usage: u32,
    pid: u32,
    heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    pri: i32,
    flags: u32,
    exe: [u16; 260],
}

/// Nombre del programa en primer plano (sin ruta ni .exe).
fn foreground_exe() -> String {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd == 0 {
            return String::new();
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let h = OpenProcess(0x1000, 0, pid);
        if h == 0 {
            return String::new();
        }
        let mut buf = [0u16; 520];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return String::new();
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        let name = full.rsplit('\\').next().unwrap_or("").to_string();
        name.trim_end_matches(".exe").trim_end_matches(".EXE").to_string()
    }
}

fn working_set_mb(h: isize) -> u64 {
    let mut c = MemCounters { cb: std::mem::size_of::<MemCounters>() as u32, page_faults: 0, peak_ws: 0, ws: 0, q1: 0, q2: 0, q3: 0, q4: 0, pagefile: 0, peak_pagefile: 0 };
    unsafe {
        if K32GetProcessMemoryInfo(h, &mut c, c.cb) != 0 {
            return (c.ws / (1024 * 1024)) as u64;
        }
    }
    0
}

/// Memoria en uso (MB): Valkorguard y, si está corriendo, el motor de análisis.
pub fn mem_report() -> (u64, Option<u64>) {
    let app = unsafe { working_set_mb(GetCurrentProcess()) };
    let mut engine: Option<u64> = None;
    unsafe {
        let snap = CreateToolhelp32Snapshot(0x2, 0);
        if snap != -1 && snap != 0 {
            let mut e: ProcEntry = std::mem::zeroed();
            e.size = std::mem::size_of::<ProcEntry>() as u32;
            let mut more = Process32FirstW(snap, &mut e) != 0;
            while more {
                let n = String::from_utf16_lossy(&e.exe);
                let n = n.trim_end_matches('\0');
                if n.eq_ignore_ascii_case("clamd.exe") {
                    let h = OpenProcess(0x1000, 0, e.pid);
                    if h != 0 {
                        engine = Some(engine.unwrap_or(0) + working_set_mb(h));
                        CloseHandle(h);
                    }
                }
                more = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
        }
    }
    (app, engine)
}

fn power_file() -> std::path::PathBuf {
    crate::clam::config_dir().join("game-power.txt")
}

fn powercfg(args: &[&str]) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("powercfg")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(crate::clam::CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn guid_in(s: &str) -> Option<String> {
    s.split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .find(|t| t.len() == 36 && t.matches('-').count() == 4)
        .map(|t| t.to_string())
}

/// Si quedó un plan de energía sin restaurar (cierre inesperado), lo devuelve.
pub fn recover_power() {
    if is_active() {
        return;
    }
    if let Ok(orig) = std::fs::read_to_string(power_file()) {
        let orig = orig.trim().to_string();
        if !orig.is_empty() {
            let _ = powercfg(&["/setactive", &orig]);
        }
        let _ = std::fs::remove_file(power_file());
    }
}

/// Efectos del modo juego al activarse o desactivarse (en un hilo: no bloquea la ventana).
pub fn apply_effects(active: bool) {
    unsafe {
        if active && OPT_PRIO.load(Ordering::SeqCst) {
            SetPriorityClass(GetCurrentProcess(), 0x4000); // por debajo de lo normal
        } else if !active {
            SetPriorityClass(GetCurrentProcess(), 0x20); // normal
        }
    }
    let power = OPT_POWER.load(Ordering::SeqCst);
    let _ = std::thread::Builder::new().name("game-effects".into()).spawn(move || {
        if active {
            if power {
                let mut g = POWER_ORIG.lock().unwrap_or_else(|e| e.into_inner());
                if g.is_none() {
                    if let Some(cur) = powercfg(&["/getactivescheme"]).and_then(|s| guid_in(&s)) {
                        if !cur.eq_ignore_ascii_case(HIGH_PERF) && powercfg(&["/setactive", HIGH_PERF]).is_some() {
                            let _ = std::fs::write(power_file(), &cur);
                            *g = Some(cur);
                        }
                    }
                }
            }
        } else {
            let mut g = POWER_ORIG.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(orig) = g.take() {
                let _ = powercfg(&["/setactive", &orig]);
                let _ = std::fs::remove_file(power_file());
            }
        }
    });
}
