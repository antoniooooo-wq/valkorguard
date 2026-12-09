//! Escaneo automático de USB, inspección de la raíz y menú del clic derecho.
use crate::clam::Threat;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

#[derive(Clone)]
pub struct Drive {
    pub letter: char,
    pub path: PathBuf,
    pub label: String,
    pub id: String,
}

pub fn removable_drives() -> Vec<Drive> {
    removable_drives_ex().0
}

/// Unidades listas y letras que Windows ya presenta como USB pero que aún no responden (no están listas).
pub fn removable_drives_ex() -> (Vec<Drive>, Vec<char>) {
    #[cfg(not(windows))]
    {
        return (Vec::new(), Vec::new());
    }
    #[cfg(windows)]
    {
        let mut not_ready: Vec<char> = Vec::new();
        extern "system" {
            fn GetLogicalDrives() -> u32;
            fn GetDriveTypeW(root: *const u16) -> u32;
            fn GetVolumeInformationW(
                root: *const u16,
                name: *mut u16,
                name_len: u32,
                serial: *mut u32,
                max_comp: *mut u32,
                flags: *mut u32,
                fs: *mut u16,
                fs_len: u32,
            ) -> i32;
        }
        const DRIVE_REMOVABLE: u32 = 2;
        const DRIVE_FIXED: u32 = 3;
        let mut out = Vec::new();
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i) as char;
            let root = format!("{}:\\", letter);
            let w: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            let kind = unsafe { GetDriveTypeW(w.as_ptr()) };
            // Muchos pendrives y discos USB se presentan como "fijos": se detectan por el tipo de bus.
            if kind != DRIVE_REMOVABLE && !(kind == DRIVE_FIXED && is_usb_bus(letter)) {
                continue;
            }
            let mut name = [0u16; 64];
            let mut serial = 0u32;
            let mut maxc = 0u32;
            let mut flags = 0u32;
            let ok = unsafe {
                GetVolumeInformationW(
                    w.as_ptr(),
                    name.as_mut_ptr(),
                    name.len() as u32,
                    &mut serial,
                    &mut maxc,
                    &mut flags,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if ok == 0 {
                not_ready.push(letter); // aún no lista: se reintenta en el siguiente ciclo
                continue;
            }
            let n = name.iter().position(|&c| c == 0).unwrap_or(0);
            let label = String::from_utf16_lossy(&name[..n]);
            out.push(Drive {
                letter,
                path: PathBuf::from(&root),
                label,
                id: format!("{letter}:{serial:08X}"),
            });
        }
        if let Some(d) = fake_drive() {
            out.push(d);
        }
        (out, not_ready)
    }
}

/// Gancho de pruebas: si existe `config\fake-usb.flag` con una ruta (por ejemplo `S:\`), se trata como un USB conectado.
#[cfg(windows)]
fn fake_drive() -> Option<Drive> {
    let flag = crate::clam::config_dir().join("fake-usb.flag");
    let txt = std::fs::read_to_string(flag).ok()?;
    let p = PathBuf::from(txt.trim().trim_start_matches('\u{feff}'));
    if !p.is_dir() {
        return None;
    }
    let letter = p.to_string_lossy().chars().next().unwrap_or('Z').to_ascii_uppercase();
    Some(Drive { letter, path: p, label: "PRUEBA".into(), id: format!("{letter}:FAKE") })
}

/// ¿El volumen está en un disco con bus USB? (IOCTL_STORAGE_QUERY_PROPERTY, BusType 7).
#[cfg(windows)]
fn is_usb_bus(letter: char) -> bool {
    extern "system" {
        fn CreateFileW(name: *const u16, access: u32, share: u32, sec: *mut core::ffi::c_void, disp: u32, flags: u32, tmpl: isize) -> isize;
        fn DeviceIoControl(h: isize, code: u32, inb: *const core::ffi::c_void, inn: u32, outb: *mut core::ffi::c_void, outn: u32, ret: *mut u32, ov: *mut core::ffi::c_void) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }
    let path: Vec<u16> = format!("\\\\.\\{letter}:").encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let h = CreateFileW(path.as_ptr(), 0, 3, std::ptr::null_mut(), 3, 0, 0);
        if h == -1 || h == 0 {
            return false;
        }
        // STORAGE_PROPERTY_QUERY { PropertyId = StorageDeviceProperty (0), QueryType = PropertyStandardQuery (0) }
        let query = [0u32; 3];
        let mut out = [0u8; 1024];
        let mut ret = 0u32;
        let ok = DeviceIoControl(
            h,
            0x002D_1400,
            query.as_ptr() as *const _,
            12,
            out.as_mut_ptr() as *mut _,
            out.len() as u32,
            &mut ret,
            std::ptr::null_mut(),
        );
        CloseHandle(h);
        if ok == 0 || ret < 32 {
            return false;
        }
        let bus = u32::from_le_bytes([out[28], out[29], out[30], out[31]]);
        bus == 7
    }
}

/// autorun.inf y .lnk/.exe ocultos en la raíz del volumen.
pub fn inspect_root(root: &Path) -> Vec<Threat> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(root) else {
        return v;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let lower = name.to_lowercase();
        if lower == "autorun.inf" {
            v.push(Threat {
                path: p.display().to_string(),
                virus: "Valkorguard.USB.Autorun".into(),
            });
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        if !matches!(ext.as_str(), "exe" | "lnk" | "scr" | "com" | "pif" | "msi") {
            continue;
        }
        if is_hidden(&p) {
            v.push(Threat {
                path: p.display().to_string(),
                virus: "Valkorguard.USB.Oculto".into(),
            });
        }
    }
    v
}

fn is_hidden(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        extern "system" {
            fn GetFileAttributesW(p: *const u16) -> u32;
        }
        const INVALID: u32 = 0xFFFF_FFFF;
        const HIDDEN: u32 = 0x2;
        let w: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let a = unsafe { GetFileAttributesW(w.as_ptr()) };
        a != INVALID && (a & HIDDEN) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

pub fn letter_label(d: &Drive) -> String {
    if d.label.trim().is_empty() {
        format!("{}:", d.letter)
    } else {
        format!("{}: ({})", d.letter, d.label)
    }
}

/// Instala o quita "Escanear con Valkorguard" en el menú contextual (HKCU, sin admin).
pub fn set_context_menu(on: bool) -> Result<(), String> {
    use winreg::enums::*;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let classes = [
        r"Software\Classes\*\shell\Valkorguard",
        r"Software\Classes\Directory\shell\Valkorguard",
        r"Software\Classes\Drive\shell\Valkorguard",
    ];
    if !on {
        for p in classes {
            let parent = p.rsplit_once('\\').map(|(a, _)| a).unwrap_or(p);
            if let Ok(key) = hkcu.open_subkey_with_flags(parent, KEY_WRITE) {
                let _ = key.delete_subkey_all("Valkorguard");
            }
        }
        return Ok(());
    }
    let exe = std::env::current_exe()
        .ok()
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Valkorguard\Valkorguard.exe"));
    let exe_s = exe.display().to_string();
    for p in classes {
        let (key, _) = hkcu
            .create_subkey(p)
            .map_err(|e| format!("No se pudo crear el menú contextual: {e}"))?;
        let _ = key.set_value("MUIVerb", &"Escanear con Valkorguard");
        let _ = key.set_value("Icon", &format!("{},0", exe_s));
        let (cmd, _) = key
            .create_subkey("command")
            .map_err(|e| format!("No se pudo crear el comando del menú: {e}"))?;
        let _ = cmd.set_value("", &format!("\"{exe_s}\" --scan \"%1\""));
    }
    Ok(())
}

pub fn context_menu_installed() -> bool {
    use winreg::enums::*;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    hkcu.open_subkey(r"Software\Classes\*\shell\Valkorguard\command")
        .is_ok()
}

// ---------------------------------------------------------------------------
// Escaneo USB en curso e historial

use std::sync::{Mutex, OnceLock};

fn active_slot() -> &'static Mutex<Option<String>> {
    static A: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    A.get_or_init(|| Mutex::new(None))
}

/// Etiqueta de la unidad que se está analizando (por ejemplo `E: (KINGSTON)`), si hay un análisis USB.
pub fn active() -> Option<String> {
    active_slot().lock().ok().and_then(|g| g.clone())
}

pub fn set_active(label: Option<String>) {
    if let Ok(mut g) = active_slot().lock() {
        *g = label;
    }
}

/// Solo la letra y los dos puntos, por ejemplo `E:`.
pub fn short_letter(label: &str) -> String {
    label.split_whitespace().next().unwrap_or(label).to_string()
}

#[derive(Clone)]
pub struct HistEntry {
    pub when: String,
    pub ok: bool,
    pub text: String,
}

fn history_path() -> PathBuf {
    crate::clam::config_dir().join("usb-history.txt")
}

pub fn history_load() -> Vec<HistEntry> {
    let Ok(txt) = std::fs::read_to_string(history_path()) else { return Vec::new() };
    let mut v: Vec<HistEntry> = txt
        .lines()
        .filter_map(|l| {
            let mut it = l.splitn(3, '\t');
            let when = it.next()?.to_string();
            let ok = it.next()? == "1";
            let text = it.next()?.to_string();
            Some(HistEntry { when, ok, text })
        })
        .collect();
    let n = v.len();
    if n > 30 {
        v.drain(0..n - 30);
    }
    v
}

pub fn history_save(v: &[HistEntry]) {
    let _ = std::fs::create_dir_all(crate::clam::config_dir());
    let body: String = v
        .iter()
        .map(|e| format!("{}\t{}\t{}\n", e.when, if e.ok { "1" } else { "0" }, e.text.replace(['\t', '\n'], " ")))
        .collect();
    let _ = std::fs::write(history_path(), body);
}
