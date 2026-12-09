use crate::theme;
use eframe::egui::Context;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE, KEY_WRITE};
use winreg::RegKey;

pub const EXE_PATH: &str = r"C:\Program Files\Valkorguard\Valkorguard.exe";
pub const SHOW_FLAG: &str = r"C:\ProgramData\Valkorguard\show-window";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_NAME: &str = "Valkorguard";
const WAKE_EVENT: &str = "Local\\ValkorguardWake";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Ok,
    Alert,
    Warn,
    Idle,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCmd {
    Open,
    Scan,
    ToggleGameMode,
    Pause15,
    Pause1h,
    PauseReboot,
    ResumeProtection,
    Quit,
}

pub struct Tray {
    _tray: TrayIcon,
    menu: Menu,
    header: MenuItem,
    game: CheckMenuItem,
    pause_sub: Submenu,
    resume: MenuItem,
    current: TrayStatus,
    off: bool,
    pause_is_resume: bool,
    scan_tip: Option<String>,
}

static PENDING: OnceLock<Mutex<Vec<TrayCmd>>> = OnceLock::new();
static CTX: OnceLock<Context> = OnceLock::new();
static WAKE_STARTED: AtomicBool = AtomicBool::new(false);

fn pending() -> &'static Mutex<Vec<TrayCmd>> {
    PENDING.get_or_init(|| Mutex::new(Vec::new()))
}

/// Inserta un comando como si viniera de la bandeja (usado por la autoprueba).
pub fn inject_cmd(cmd: TrayCmd) {
    push_cmd(cmd);
    wake_ui();
}

fn push_cmd(cmd: TrayCmd) {
    if let Ok(mut g) = pending().lock() {
        // Avoid a burst of identical Open events from click+double-click.
        if cmd == TrayCmd::Open && g.last().copied() == Some(TrayCmd::Open) {
            return;
        }
        g.push(cmd);
    }
}

pub fn attach_context(ctx: &Context) {
    let _ = CTX.set(ctx.clone());
    start_wake_thread(ctx.clone());
}

fn wake_ui() {
    if let Some(ctx) = CTX.get() {
        ctx.request_repaint();
    }
    signal_wake_event();
}

fn start_wake_thread(ctx: Context) {
    if WAKE_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    thread::Builder::new()
        .name("tray-wake".into())
        .spawn(move || {
            let handle = create_wake_event();
            loop {
                if !handle.is_null() {
                    wait_wake_event(handle, 1000);
                } else {
                    thread::sleep(Duration::from_millis(1000));
                }
                // If a second instance (or the tray handler) asked us to show, wake egui.
                ctx.request_repaint();
            }
        })
        .ok();
}

impl Tray {
    pub fn new() -> Result<Self, String> {
        let header = MenuItem::with_id("vg-header", "Valkorguard · Protegido", false, None);
        let open = MenuItem::with_id("vg-open", "Abrir Valkorguard", true, None);
        let scan = MenuItem::with_id("vg-quick", "Análisis rápido", true, None);
        let game = CheckMenuItem::with_id("vg-game", "Modo juego", true, false, None);
        let pause15 = MenuItem::with_id("vg-pause-15", "15 minutos", true, None);
        let pause1h = MenuItem::with_id("vg-pause-1h", "1 hora", true, None);
        let pause_reboot = MenuItem::with_id("vg-pause-reboot", "Hasta reiniciar", true, None);
        let pause_sub = Submenu::with_id_and_items(
            "vg-pause",
            "Pausar protección",
            true,
            &[&pause15, &pause1h, &pause_reboot],
        )
        .map_err(|e| e.to_string())?;
        let resume = MenuItem::with_id("vg-resume", "Reanudar protección", true, None);
        let quit = MenuItem::with_id("vg-quit", "Salir", true, None);
        let menu = Menu::new();
        menu.append(&header).map_err(|e| e.to_string())?;
        menu.append(&open).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&scan).map_err(|e| e.to_string())?;
        menu.append(&game).map_err(|e| e.to_string())?;
        menu.append(&pause_sub).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&quit).map_err(|e| e.to_string())?;

        let open_id = open.id().clone();
        let scan_id = scan.id().clone();
        let game_id = game.id().clone();
        let p15_id = pause15.id().clone();
        let p1h_id = pause1h.id().clone();
        let pr_id = pause_reboot.id().clone();
        let resume_id = resume.id().clone();
        let quit_id = quit.id().clone();

        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let cmd = if event.id == open_id {
                Some(TrayCmd::Open)
            } else if event.id == scan_id {
                Some(TrayCmd::Scan)
            } else if event.id == game_id {
                Some(TrayCmd::ToggleGameMode)
            } else if event.id == p15_id {
                Some(TrayCmd::Pause15)
            } else if event.id == p1h_id {
                Some(TrayCmd::Pause1h)
            } else if event.id == pr_id {
                Some(TrayCmd::PauseReboot)
            } else if event.id == resume_id {
                Some(TrayCmd::ResumeProtection)
            } else if event.id == quit_id {
                Some(TrayCmd::Quit)
            } else {
                None
            };
            if let Some(cmd) = cmd {
                if matches!(cmd, TrayCmd::Open | TrayCmd::Scan) {
                    native_show_valkorguard_windows();
                }
                push_cmd(cmd);
                wake_ui();
            }
        }));

        TrayIconEvent::set_event_handler(Some(|event: TrayIconEvent| {
            let open = match event {
                TrayIconEvent::DoubleClick { .. } => true,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } => true,
                _ => false,
            };
            if open {
                native_show_valkorguard_windows();
                push_cmd(TrayCmd::Open);
                wake_ui();
            }
        }));

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu.clone()))
            .with_tooltip(tooltip(TrayStatus::Idle))
            .with_icon(icon_rgba(TrayStatus::Idle))
            .with_title("Valkorguard")
            .build()
            .map_err(|e| format!("No se pudo crear el ícono de la bandeja: {e}"))?;

        // Keep items alive by leaking? MenuItem needs to stay if we store ids only.
        // TrayIcon holds the menu; MenuItem copies are kept in this function's
        // dropped locals — on some versions the menu owns the items. Store them
        // via mem::forget so IDs remain valid for the handler? The handler already
        // captured MenuId values, not the items. The menu is owned by the tray.
        let _ = (open, scan, quit, pause15, pause1h, pause_reboot);

        Ok(Self {
            _tray: tray,
            menu,
            header,
            game,
            pause_sub,
            resume,
            current: TrayStatus::Idle,
            off: false,
            pause_is_resume: false,
            scan_tip: None,
        })
    }

    pub fn set_header(&mut self, text: &str) {
        self.header.set_text(text);
    }

    pub fn set_game_checked(&mut self, on: bool) {
        self.game.set_checked(on);
    }

    pub fn set_protection_label(&mut self, on: bool) {
        self.off = !on;
        self.sync_pause_item(on);
        if !on {
            self.set_status(TrayStatus::Off);
        }
    }

    fn sync_pause_item(&mut self, protection_on: bool) {
        let want_resume = !protection_on;
        if self.pause_is_resume == want_resume {
            return;
        }
        if want_resume {
            let _ = self.menu.remove(&self.pause_sub);
            let _ = self.menu.insert(&self.resume, 5);
        } else {
            let _ = self.menu.remove(&self.resume);
            let _ = self.menu.insert(&self.pause_sub, 5);
        }
        self.pause_is_resume = want_resume;
    }

    /// Tooltip completo (varias líneas). Windows admite 127 caracteres como máximo.
    pub fn set_tooltip_text(&mut self, text: &str) {
        let text = clamp_tip(text);
        if self.scan_tip.as_deref() == Some(text.as_str()) {
            return;
        }
        let _ = self._tray.set_tooltip(Some(text.clone()));
        self.scan_tip = Some(text);
    }

    pub fn set_status(&mut self, status: TrayStatus) {
        let status = if self.off { TrayStatus::Off } else { status };
        if self.current == status {
            return;
        }
        self.current = status;
        let _ = self._tray.set_icon(Some(icon_rgba(status)));
        // Texto básico por si la ventana está oculta; la app lo enriquece en sync_tray.
        self.set_tooltip_text(tooltip(status));
    }

    pub fn poll(&self) -> Vec<TrayCmd> {
        let mut cmds = Vec::new();
        if let Ok(mut g) = pending().lock() {
            cmds.append(&mut *g);
        }
        // Fallback if a handler was not installed (or events also went to the default receiver).
        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
            if matches!(
                event,
                TrayIconEvent::DoubleClick { .. }
                    | TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
            ) {
                cmds.push(TrayCmd::Open);
            }
        }
        // Menu events may not arrive here if set_event_handler replaced the channel.
        let _ = MenuEvent::receiver();
        cmds
    }
}

const TRAY_SIZES: [u32; 7] = [16, 20, 24, 32, 40, 48, 64];

/// Tamaño de ícono pequeño del sistema (16 px al 100 %, 24 px al 150 %, etc.).
fn small_icon_size() -> u32 {
    extern "system" {
        fn GetSystemMetrics(index: i32) -> i32;
    }
    let v = unsafe { GetSystemMetrics(49) }; // SM_CXSMICON
    if v > 0 { v as u32 } else { 16 }
}

fn icon_rgba(status: TrayStatus) -> Icon {
    let set: &[u8] = match status {
        TrayStatus::Ok => include_bytes!("../assets/tray-ok.trayset"),
        TrayStatus::Alert => include_bytes!("../assets/tray-threat.trayset"),
        TrayStatus::Warn => include_bytes!("../assets/tray-warn.trayset"),
        TrayStatus::Idle => include_bytes!("../assets/tray.trayset"),
        TrayStatus::Off => include_bytes!("../assets/tray-off.trayset"),
    };
    let want = small_icon_size();
    let size = TRAY_SIZES.iter().copied().find(|s| *s >= want).unwrap_or(64);
    let mut offset = 0usize;
    for s in TRAY_SIZES {
        let len = (s * s * 4) as usize;
        if s == size {
            if let Ok(icon) = Icon::from_rgba(set[offset..offset + len].to_vec(), s, s) {
                return icon;
            }
        }
        offset += len;
    }
    let len = 32 * 32 * 4;
    let start = (16 * 16 + 20 * 20 + 24 * 24) * 4;
    Icon::from_rgba(set[start..start + len].to_vec(), 32, 32).expect("icono de bandeja")
}

/// Pone en las ventanas de Valkorguard el ícono multi-tamaño del .exe (nítido en la barra de tareas).
pub fn apply_window_icons() {
    type Wnd = *mut core::ffi::c_void;
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Wnd;
        fn LoadImageW(inst: Wnd, name: *const u16, kind: u32, cx: i32, cy: i32, flags: u32) -> Wnd;
        fn GetSystemMetrics(index: i32) -> i32;
        fn EnumWindows(cb: unsafe extern "system" fn(Wnd, isize) -> i32, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(h: Wnd, pid: *mut u32) -> u32;
        fn GetCurrentProcessId() -> u32;
        fn SendMessageW(h: Wnd, msg: u32, w: usize, l: isize) -> isize;
    }
    static ICONS: OnceLock<(usize, usize)> = OnceLock::new();
    let (big, small) = *ICONS.get_or_init(|| unsafe {
        let inst = GetModuleHandleW(core::ptr::null());
        let id = 1usize as *const u16; // MAKEINTRESOURCE(1), ícono incrustado por winres
        let big = LoadImageW(inst, id, 1, GetSystemMetrics(11), GetSystemMetrics(12), 0);
        let small = LoadImageW(inst, id, 1, GetSystemMetrics(49), GetSystemMetrics(50), 0);
        (big as usize, small as usize)
    });
    if big == 0 && small == 0 {
        return;
    }
    unsafe extern "system" fn each(h: Wnd, lp: isize) -> i32 {
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(h, &mut pid);
            if pid == GetCurrentProcessId() {
                let (big, small) = *(lp as *const (usize, usize));
                if big != 0 {
                    SendMessageW(h, 0x0080, 1, big as isize); // WM_SETICON, ICON_BIG
                }
                if small != 0 {
                    SendMessageW(h, 0x0080, 0, small as isize); // ICON_SMALL
                }
            }
        }
        1
    }
    let pair = (big, small);
    unsafe {
        EnumWindows(each, &pair as *const (usize, usize) as isize);
    }
}

fn tooltip(status: TrayStatus) -> &'static str {
    match status {
        TrayStatus::Ok => "Valkorguard\n\u{2713} Protección activa",
        TrayStatus::Alert => "Valkorguard\n\u{26A0} Amenaza detectada",
        TrayStatus::Warn => "Valkorguard\n\u{2713} Protección activa\n\u{26A0} Conviene actualizar o escanear",
        TrayStatus::Idle => "Valkorguard",
        TrayStatus::Off => "Valkorguard\n\u{26A0} Protección desactivada",
    }
}

/// Recorta a 127 unidades UTF-16 (límite de szTip) sin cortar un carácter.
fn clamp_tip(text: &str) -> String {
    let mut out = String::new();
    let mut units = 0;
    for c in text.chars() {
        let n = c.len_utf16();
        if units + n > 127 {
            break;
        }
        units += n;
        out.push(c);
    }
    out
}

pub fn toast(body: &str) {
    if crate::game::silencing() {
        crate::game::defer_toast(body);
        return;
    }
    let _ = tauri_winrt_notification::Toast::new(tauri_winrt_notification::Toast::POWERSHELL_APP_ID)
        .title("Valkorguard")
        .text1(body)
        .show();
}

pub fn autostart_enabled() -> bool {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    hkcu.open_subkey(RUN_KEY)
        .and_then(|k| k.get_value::<String, _>(RUN_NAME))
        .is_ok()
}

pub fn set_autostart(on: bool) {
    if on {
        ensure_autostart();
    } else {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(run) = hkcu.open_subkey_with_flags(RUN_KEY, KEY_WRITE | KEY_SET_VALUE) {
            let _ = run.delete_value(RUN_NAME);
        }
    }
}

pub fn ensure_autostart() {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(run) = hkcu.open_subkey_with_flags(RUN_KEY, KEY_WRITE | KEY_SET_VALUE) {
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| EXE_PATH.to_string());
        let value = format!("\"{exe}\" --tray");
        let _ = run.set_value(RUN_NAME, &value);
    }
}

pub fn request_show() {
    let _ = std::fs::create_dir_all(r"C:\ProgramData\Valkorguard");
    let _ = std::fs::write(SHOW_FLAG, "1");
    signal_wake_event();
    native_show_valkorguard_windows();
}

pub const SCHED_FLAG: &str = r"C:\ProgramData\Valkorguard\scheduled-scan";

/// Pide a la instancia abierta que haga el análisis programado (sin mostrar la ventana).
pub fn request_scheduled_scan(deep: bool) {
    let _ = std::fs::create_dir_all(r"C:\ProgramData\Valkorguard");
    let _ = std::fs::write(SCHED_FLAG, if deep { "deep" } else { "quick" });
    signal_wake_event();
}

pub fn take_scheduled_request() -> Option<bool> {
    let txt = std::fs::read_to_string(SCHED_FLAG).ok()?;
    let _ = std::fs::remove_file(SCHED_FLAG);
    Some(txt.trim() == "deep")
}

pub const SCAN_FLAG: &str = r"C:\ProgramData\Valkorguard\scan-request";

/// Pide a la instancia abierta que analice un archivo o carpeta y muestre la ventana.
pub fn request_scan(path: &str) {
    let _ = std::fs::create_dir_all(r"C:\ProgramData\Valkorguard");
    let _ = std::fs::write(SCAN_FLAG, path);
    let _ = std::fs::write(SHOW_FLAG, "1");
    signal_wake_event();
    native_show_valkorguard_windows();
}

pub fn take_scan_request() -> Option<std::path::PathBuf> {
    let txt = std::fs::read_to_string(SCAN_FLAG).ok()?;
    let _ = std::fs::remove_file(SCAN_FLAG);
    let p = std::path::PathBuf::from(txt.trim().trim_matches('"'));
    if p.as_os_str().is_empty() { None } else { Some(p) }
}

pub fn take_show_request() -> bool {
    let path = std::path::Path::new(SHOW_FLAG);
    if path.exists() {
        let _ = std::fs::remove_file(path);
        true
    } else {
        false
    }
}

/// ¿Hay ya una instancia principal (bandeja) en marcha?
pub fn instance_running() -> bool {
    #[cfg(windows)]
    {
        extern "system" {
            fn OpenMutexW(access: u32, inherit: i32, name: *const u16) -> *mut core::ffi::c_void;
            fn CloseHandle(h: *mut core::ffi::c_void) -> i32;
        }
        let name = wide("Local\\Valkorguard");
        unsafe {
            let h = OpenMutexW(0x0010_0000, 0, name.as_ptr());
            if h.is_null() {
                return false;
            }
            let _ = CloseHandle(h);
            true
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// ¿La ventana principal "Valkorguard" está abierta, visible y no minimizada?
pub fn main_window_visible() -> bool {
    #[cfg(windows)]
    {
        type Wnd = *mut core::ffi::c_void;
        #[repr(C)]
        struct R {
            l: i32,
            t: i32,
            r: i32,
            b: i32,
        }
        extern "system" {
            fn EnumWindows(cb: unsafe extern "system" fn(Wnd, isize) -> i32, lparam: isize) -> i32;
            fn GetWindowTextW(h: Wnd, buf: *mut u16, max: i32) -> i32;
            fn IsWindowVisible(h: Wnd) -> i32;
            fn IsIconic(h: Wnd) -> i32;
            fn GetWindowRect(h: Wnd, r: *mut R) -> i32;
        }
        unsafe extern "system" fn each(h: Wnd, lp: isize) -> i32 {
            let mut buf = [0u16; 64];
            let n = unsafe { GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32) };
            if n <= 0 || String::from_utf16_lossy(&buf[..n as usize]) != "Valkorguard" {
                return 1;
            }
            let mut r = R { l: 0, t: 0, r: 0, b: 0 };
            unsafe {
                if IsWindowVisible(h) != 0 && IsIconic(h) == 0 && GetWindowRect(h, &mut r) != 0 && (r.r - r.l) > 200 && (r.b - r.t) > 200 {
                    *(lp as *mut bool) = true;
                }
            }
            1
        }
        let mut found = false;
        unsafe {
            let _ = EnumWindows(each, &mut found as *mut bool as isize);
        }
        found
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Named mutex so a second launch asks the first instance to show the window.
pub fn try_single_instance(sched: Option<bool>, scan: Option<&str>) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;
        const ERROR_ALREADY_EXISTS: u32 = 183;
        extern "system" {
            fn CreateMutexW(
                attr: *const core::ffi::c_void,
                initial: i32,
                name: *const u16,
            ) -> *mut core::ffi::c_void;
            fn GetLastError() -> u32;
        }
        let name: Vec<u16> = std::ffi::OsStr::new("Local\\Valkorguard")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let handle = CreateMutexW(ptr::null(), 1, name.as_ptr());
            if handle.is_null() {
                return true;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                if let Some(p) = scan {
                    request_scan(p);
                } else if let Some(deep) = sched {
                    request_scheduled_scan(deep);
                } else {
                    request_show();
                }
                return false;
            }
            std::mem::forget(handle);
        }
        true
    }
    #[cfg(not(windows))]
    {
        true
    }
}

#[allow(dead_code)]
fn _colors() -> (eframe::egui::Color32,) {
    (theme::ACCENT,)
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn create_wake_event() -> *mut core::ffi::c_void {
    extern "system" {
        fn CreateEventW(
            attr: *const core::ffi::c_void,
            manual: i32,
            initial: i32,
            name: *const u16,
        ) -> *mut core::ffi::c_void;
    }
    let name = wide(WAKE_EVENT);
    unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) }
}

#[cfg(not(windows))]
fn create_wake_event() -> *mut core::ffi::c_void {
    std::ptr::null_mut()
}

#[cfg(windows)]
fn signal_wake_event() {
    extern "system" {
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> *mut core::ffi::c_void;
        fn SetEvent(h: *mut core::ffi::c_void) -> i32;
        fn CloseHandle(h: *mut core::ffi::c_void) -> i32;
        fn CreateEventW(
            attr: *const core::ffi::c_void,
            manual: i32,
            initial: i32,
            name: *const u16,
        ) -> *mut core::ffi::c_void;
    }
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    let name = wide(WAKE_EVENT);
    unsafe {
        let mut h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        if h.is_null() {
            h = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
        }
        if !h.is_null() {
            let _ = SetEvent(h);
            let _ = CloseHandle(h);
        }
    }
}

#[cfg(not(windows))]
fn signal_wake_event() {}

#[cfg(windows)]
fn wait_wake_event(handle: *mut core::ffi::c_void, ms: u32) {
    extern "system" {
        fn WaitForSingleObject(h: *mut core::ffi::c_void, ms: u32) -> u32;
    }
    unsafe {
        let _ = WaitForSingleObject(handle, ms);
    }
}

#[cfg(not(windows))]
fn wait_wake_event(_handle: *mut core::ffi::c_void, ms: u32) {
    thread::sleep(Duration::from_millis(ms as u64));
}

/// Show and focus any top-level window whose title starts with "Valkorguard".
/// Called from the tray handler (same process) and from a second launch.
/// Respaldo de la bienvenida: coloca al centro la ventana principal (nace fuera de la pantalla) y la muestra.
pub fn native_center_main_window() {
    #[cfg(windows)]
    {
        type Wnd = *mut core::ffi::c_void;
        #[repr(C)]
        struct Rc {
            l: i32,
            t: i32,
            r: i32,
            b: i32,
        }
        extern "system" {
            fn EnumWindows(cb: unsafe extern "system" fn(Wnd, isize) -> i32, lparam: isize) -> i32;
            fn GetWindowTextW(h: Wnd, buf: *mut u16, max: i32) -> i32;
            fn GetWindowRect(h: Wnd, r: *mut Rc) -> i32;
            fn SetWindowPos(h: Wnd, after: Wnd, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
            fn GetSystemMetrics(i: i32) -> i32;
        }
        unsafe extern "system" fn each(h: Wnd, _lp: isize) -> i32 {
            let mut buf = [0u16; 128];
            let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32);
            if n <= 0 || !String::from_utf16_lossy(&buf[..n as usize]).starts_with("Valkorguard") {
                return 1;
            }
            let mut rc = Rc { l: 0, t: 0, r: 0, b: 0 };
            if GetWindowRect(h, &mut rc) == 0 {
                return 1;
            }
            let (w, hgt) = (rc.r - rc.l, rc.b - rc.t);
            if w < 600 {
                return 1; // la bienvenida (400 px) no se mueve
            }
            if rc.l < -10000 || rc.t < -10000 {
                let sw = GetSystemMetrics(0);
                let sh = GetSystemMetrics(1);
                // SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE
                SetWindowPos(h, std::ptr::null_mut(), ((sw - w) / 2).max(0), ((sh - hgt) / 2).max(0), 0, 0, 0x0001 | 0x0004 | 0x0010);
            }
            1
        }
        unsafe {
            let _ = EnumWindows(each, 0);
        }
    }
}

pub fn native_show_valkorguard_windows() {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const SW_RESTORE: i32 = 9;
        const SW_SHOW: i32 = 5;
        type Wnd = *mut core::ffi::c_void;
        extern "system" {
            fn EnumWindows(
                cb: unsafe extern "system" fn(Wnd, isize) -> i32,
                lparam: isize,
            ) -> i32;
            fn GetWindowTextW(h: Wnd, buf: *mut u16, max: i32) -> i32;
            fn ShowWindow(h: Wnd, cmd: i32) -> i32;
            fn SetForegroundWindow(h: Wnd) -> i32;
            fn IsIconic(h: Wnd) -> i32;
            fn IsWindowVisible(h: Wnd) -> i32;
        }
        unsafe extern "system" fn each(h: Wnd, _lp: isize) -> i32 {
            let mut buf = [0u16; 256];
            let n = unsafe { GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32) };
            if n <= 0 {
                return 1;
            }
            let title = String::from_utf16_lossy(&buf[..n as usize]);
            if !title.starts_with("Valkorguard") {
                return 1;
            }
            unsafe {
                if IsIconic(h) != 0 {
                    let _ = ShowWindow(h, SW_RESTORE);
                }
                let _ = ShowWindow(h, SW_SHOW);
                let _ = SetForegroundWindow(h);
                let _ = IsWindowVisible(h);
            }
            1 // continue (in case there is more than one)
        }
        unsafe {
            let _ = EnumWindows(each, 0);
        }
        let _ = OsStrExt::encode_wide(std::ffi::OsStr::new(""));
    }
}

// silence unused import if MenuId isn't used directly in some builds
#[allow(dead_code)]

/// Área de trabajo del monitor principal (sin la barra de tareas), en píxeles físicos.
pub fn work_area() -> Option<(i32, i32, i32, i32)> {
    #[repr(C)]
    struct Rect {
        l: i32,
        t: i32,
        r: i32,
        b: i32,
    }
    extern "system" {
        fn SystemParametersInfoW(action: u32, param: u32, pv: *mut core::ffi::c_void, win_ini: u32) -> i32;
    }
    let mut r = Rect { l: 0, t: 0, r: 0, b: 0 };
    let ok = unsafe { SystemParametersInfoW(0x0030, 0, &mut r as *mut Rect as *mut core::ffi::c_void, 0) };
    if ok != 0 && r.r > r.l {
        Some((r.l, r.t, r.r, r.b))
    } else {
        None
    }
}
