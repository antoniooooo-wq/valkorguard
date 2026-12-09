use crate::clam::{logs_dir, scan_root, format_when};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use uuid::Uuid;

const XOR_KEY: &[u8] = b"Valkorguard-quar-v1-do-not-run";

pub fn quarantine_dir() -> PathBuf {
    scan_root().join("cuarentena")
}

fn index_path() -> PathBuf {
    quarantine_dir().join("index.json")
}

fn ignored_path() -> PathBuf {
    logs_dir().join("ignored.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarItem {
    pub id: String,
    pub original_path: String,
    pub virus_name: String,
    pub quarantined_at: String,
    pub quar_file: String,
}

pub fn ensure_dir() {
    let dir = quarantine_dir();
    let _ = fs::create_dir_all(&dir);
    // Hide the folder a bit? Not required. Make sure Users can write.
}

pub fn load_index() -> Vec<QuarItem> {
    ensure_dir();
    let path = index_path();
    let Ok(txt) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    serde_json::from_str(&txt).unwrap_or_default()
}

fn save_index(items: &[QuarItem]) -> Result<(), String> {
    ensure_dir();
    let txt = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    fs::write(index_path(), txt).map_err(|e| format!("No se pudo guardar el índice: {e}"))
}

pub fn is_quarantined(original: &str) -> bool {
    load_index()
        .iter()
        .any(|i| i.original_path.eq_ignore_ascii_case(original))
}

fn xor_bytes(data: &mut [u8]) {
    if XOR_KEY.is_empty() {
        return;
    }
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= XOR_KEY[i % XOR_KEY.len()];
    }
}

/// Resultado de aislar un archivo: la copia en cuarentena y, si el original
/// quedó bloqueado, un aviso tranquilo (por ejemplo, se eliminará al reiniciar).
pub struct Isolate {
    pub item: QuarItem,
    pub note: Option<String>,
}

/// Mensaje de error de E/S: solo sugiere administrador cuando Windows denegó el permiso (error 5).
fn format_io(e: &io::Error, what: &str) -> String {
    if e.raw_os_error() == Some(5) {
        format!("{what}:\n{e}\nPrueba ejecutar Valkorguard como administrador.")
    } else {
        format!("{what}:\n{e}")
    }
}

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn in_use(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32) | Some(5) | Some(33))
        || e.kind() == io::ErrorKind::PermissionDenied
}

fn is_critical_process(name: &str, pid: u32) -> bool {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return true;
    }
    matches!(
        name.to_lowercase().as_str(),
        "system"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "winlogon.exe"
            | "svchost.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
            | "explorer.exe"
            | "valkorguard.exe"
            | "msmpeng.exe"
            | "securityhealthservice.exe"
            | "securityhealthsystray.exe"
            | "ntoskrnl.exe"
    )
}

fn path_held_by(path: &Path, image: &str, cmd: &str) -> bool {
    let full = path.to_string_lossy().replace('/', "\\").to_lowercase();
    if full.is_empty() {
        return false;
    }
    let img = image.replace('/', "\\").to_lowercase();
    let c = cmd.replace('/', "\\").to_lowercase();
    img == full || img.ends_with(&full) || c.contains(&full)
}

fn pids_from_restart_manager(path: &Path) -> Vec<u32> {
    #[repr(C)]
    struct RmUniqueProcess {
        pid: u32,
        start: i64,
    }
    #[repr(C)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        app_name: [u16; 256],
        service: [u16; 64],
        app_type: u32,
        status: u32,
        session: u32,
        restartable: i32,
    }
    type FnStart = unsafe extern "system" fn(*mut u32, u32, *mut u16) -> u32;
    type FnEnd = unsafe extern "system" fn(u32) -> u32;
    type FnReg = unsafe extern "system" fn(
        u32,
        u32,
        *const *const u16,
        u32,
        *const u8,
        u32,
        *const *const u16,
    ) -> u32;
    type FnList = unsafe extern "system" fn(u32, *mut u32, *mut u32, *mut RmProcessInfo, *mut u32) -> u32;

    extern "system" {
        fn LoadLibraryW(n: *const u16) -> isize;
        fn GetProcAddress(h: isize, n: *const u8) -> *const ();
        fn FreeLibrary(h: isize) -> i32;
    }

    let mut pids = Vec::new();
    unsafe {
        let dll: Vec<u16> = "RstrtMgr.dll\0".encode_utf16().collect();
        let h = LoadLibraryW(dll.as_ptr());
        if h == 0 {
            return pids;
        }
        let Some(start) = (|| {
            let a = GetProcAddress(h, b"RmStartSession\0".as_ptr());
            let b = GetProcAddress(h, b"RmEndSession\0".as_ptr());
            let c = GetProcAddress(h, b"RmRegisterResources\0".as_ptr());
            let d = GetProcAddress(h, b"RmGetList\0".as_ptr());
            if a.is_null() || b.is_null() || c.is_null() || d.is_null() {
                return None;
            }
            Some((
                std::mem::transmute::<_, FnStart>(a),
                std::mem::transmute::<_, FnEnd>(b),
                std::mem::transmute::<_, FnReg>(c),
                std::mem::transmute::<_, FnList>(d),
            ))
        })() else {
            FreeLibrary(h);
            return pids;
        };
        let (rm_start, rm_end, rm_reg, rm_list) = start;
        let mut key = [0u16; 33];
        let mut session = 0u32;
        if rm_start(&mut session, 0, key.as_mut_ptr()) == 0 {
            let w = wide(path);
            let ptrs = [w.as_ptr()];
            if rm_reg(session, 1, ptrs.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) == 0 {
                let mut needed = 0u32;
                let mut count = 0u32;
                let mut reason = 0u32;
                let st = rm_list(session, &mut needed, &mut count, std::ptr::null_mut(), &mut reason);
                if needed > 0 && (st == 0 || st == 234) {
                    let mut info: Vec<RmProcessInfo> = (0..needed).map(|_| std::mem::zeroed()).collect();
                    count = needed;
                    if rm_list(session, &mut needed, &mut count, info.as_mut_ptr(), &mut reason) == 0 {
                        for it in info.iter().take(count as usize) {
                            pids.push(it.process.pid);
                        }
                    }
                }
            }
            rm_end(session);
        }
        FreeLibrary(h);
    }
    pids
}

fn pids_from_command_line(path: &Path) -> Vec<u32> {
    let mut pids = Vec::new();
    for (pid, _, _name) in crate::behavior::snapshot() {
        if is_critical_process(&_name, pid) {
            continue;
        }
        let (image, cmd) = crate::behavior::image_and_cmd(pid);
        if path_held_by(path, &image, &cmd) {
            pids.push(pid);
        }
    }
    pids
}

fn close_lockers(path: &Path) -> Vec<u32> {
    let mut pids = pids_from_restart_manager(path);
    for p in pids_from_command_line(path) {
        if !pids.contains(&p) {
            pids.push(p);
        }
    }
    let mut killed = Vec::new();
    for pid in pids {
        if is_critical_process("", pid) {
            continue;
        }
        // Confirm name before killing RM-reported pids.
        let name = crate::behavior::snapshot()
            .into_iter()
            .find(|(p, _, _)| *p == pid)
            .map(|(_, _, n)| n)
            .unwrap_or_default();
        if is_critical_process(&name, pid) {
            continue;
        }
        if crate::behavior::kill(pid) {
            killed.push(pid);
        }
    }
    if !killed.is_empty() {
        std::thread::sleep(Duration::from_millis(120));
    }
    killed
}

fn blocked_name(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archivo".into());
    let mut dest = path.with_file_name(format!("{name}.vgblocked"));
    if dest.exists() {
        let tag = &Uuid::new_v4().to_string()[..8];
        dest = path.with_file_name(format!("{name}.vgblocked.{tag}"));
    }
    dest
}

fn deny_execute(path: &Path) {
    let mut c = Command::new("icacls");
    c.arg(path).args(["/deny", "*S-1-1-0:(X)"]);
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(crate::clam::CREATE_NO_WINDOW);
    }
    let _ = c.output();
}

fn schedule_delete(path: &Path) {
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;
    let w = wide(path);
    unsafe {
        let _ = MoveFileExW(w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok((key, _)) = hkcu.create_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        KEY_SET_VALUE,
    ) {
        let tag = &Uuid::new_v4().to_string()[..8];
        let cmd = format!("cmd /c del /f /q \"{}\"", path.display());
        let _ = key.set_value(format!("VGDel{tag}"), &cmd);
    }
}

/// Quita un archivo que puede estar en uso: cierra quien lo bloquea, reintenta, y si
/// no se puede borrar lo deja inactivo y programa el borrado para el próximo reinicio.
pub(crate) fn remove_locked(path: &Path) -> Result<Option<String>, String> {
    if !path.exists() {
        return Ok(None);
    }
    close_lockers(path);
    for i in 0..8 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if in_use(&e) => {
                if i == 2 || i == 5 {
                    close_lockers(path);
                }
                std::thread::sleep(Duration::from_millis(80 * (i as u64 + 1)));
            }
            Err(e) => return Err(format_io(&e, "No se pudo eliminar el archivo")),
        }
    }
    match fs::remove_file(path) {
        Ok(()) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {}
    }

    let blocked = blocked_name(path);
    let current = if fs::rename(path, &blocked).is_ok() {
        blocked
    } else {
        path.to_path_buf()
    };
    deny_execute(&current);
    let _ = fs::write(&current, b"");
    schedule_delete(&current);
    if current != path {
        schedule_delete(path);
    }
    Ok(Some("Se eliminará al reiniciar.".into()))
}

pub fn quarantine_file(path: &Path, virus: &str) -> Result<Isolate, String> {
    ensure_dir();
    if !path.is_file() {
        return Err(format!("No se encontró el archivo:\n{}", path.display()));
    }
    let mut data = fs::read(path).map_err(|e| format_io(&e, "No se pudo leer el archivo"))?;
    xor_bytes(&mut data);

    let id = Uuid::new_v4().to_string();
    let quar_name = format!("{id}.quar");
    let dest = quarantine_dir().join(&quar_name);
    fs::write(&dest, &data).map_err(|e| format_io(&e, "No se pudo crear la cuarentena"))?;

    let note = match remove_locked(path) {
        Ok(None) => None,
        Ok(Some(_)) => Some("La copia ya está en cuarentena. El original se eliminará al reiniciar.".into()),
        Err(e) => Some(format!("{e} El original se intentará eliminar al reiniciar.")),
    };

    let item = QuarItem {
        id,
        original_path: path.display().to_string(),
        virus_name: virus.to_string(),
        quarantined_at: Local::now().to_rfc3339(),
        quar_file: quar_name,
    };
    let mut items = load_index();
    items.insert(0, item.clone());
    if let Err(e) = save_index(&items) {
        return Err(e);
    }
    Ok(Isolate { item, note })
}

pub fn restore(item: &QuarItem) -> Result<PathBuf, String> {
    let src = quarantine_dir().join(&item.quar_file);
    if !src.is_file() {
        return Err("No está el archivo en cuarentena (¿se eliminó?).".into());
    }
    let mut data = fs::read(&src).map_err(|e| format!("No se pudo leer la cuarentena: {e}"))?;
    xor_bytes(&mut data);

    let mut dest = PathBuf::from(&item.original_path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("No se pudo crear la carpeta original: {e}"))?;
    }
    if dest.exists() {
        let stem = dest
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archivo");
        let ext = dest
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        dest = dest.with_file_name(format!("{stem} (restaurado){ext}"));
    }
    fs::write(&dest, &data).map_err(|e| format_io(&e, "No se pudo restaurar el archivo"))?;
    let _ = fs::remove_file(&src);
    let items: Vec<_> = load_index()
        .into_iter()
        .filter(|i| i.id != item.id)
        .collect();
    save_index(&items)?;
    Ok(dest)
}

pub fn delete_quarantined(item: &QuarItem) -> Result<(), String> {
    let src = quarantine_dir().join(&item.quar_file);
    if src.exists() {
        fs::remove_file(&src).map_err(|e| format_io(&e, "No se pudo eliminar"))?;
    }
    let items: Vec<_> = load_index()
        .into_iter()
        .filter(|i| i.id != item.id)
        .collect();
    save_index(&items)?;
    Ok(())
}

pub fn delete_original(path: &Path) -> Result<Option<String>, String> {
    if !path.exists() {
        return Err(format!("El archivo ya no está:\n{}", path.display()));
    }
    remove_locked(path)
}

pub fn load_ignored() -> Vec<String> {
    let Ok(txt) = fs::read_to_string(ignored_path()) else {
        return Vec::new();
    };
    serde_json::from_str(&txt).unwrap_or_default()
}

pub fn add_ignored(path: &str) {
    let mut items = load_ignored();
    if !items.iter().any(|p| p.eq_ignore_ascii_case(path)) {
        items.push(path.to_string());
        if let Ok(txt) = serde_json::to_string_pretty(&items) {
            let _ = fs::create_dir_all(logs_dir());
            let _ = fs::write(ignored_path(), txt);
        }
    }
}

pub fn remove_ignored(path: &str) {
    let items: Vec<_> = load_ignored()
        .into_iter()
        .filter(|p| !p.eq_ignore_ascii_case(path))
        .collect();
    if let Ok(txt) = serde_json::to_string_pretty(&items) {
        let _ = fs::write(ignored_path(), txt);
    }
}

pub fn format_item_date(item: &QuarItem) -> String {
    chrono::DateTime::parse_from_rfc3339(&item.quarantined_at)
        .ok()
        .map(|d| format_when(d.with_timezone(&Local)))
        .unwrap_or_else(|| item.quarantined_at.clone())
}

/// Archivos del sistema que nunca se aíslan solos: todo lo que está bajo C:\Windows y los
/// binarios de Program Files. Se marcan para que el usuario decida.
pub fn is_system_path(path: &str) -> bool {
    let p = path.replace('/', "\\").to_lowercase();
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
    if p.starts_with(&(win + "\\")) {
        return true;
    }
    let mut pf = vec![r"c:\program files\".to_string(), r"c:\program files (x86)\".to_string()];
    for v in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Ok(x) = std::env::var(v) {
            pf.push(x.to_lowercase() + "\\");
        }
    }
    if pf.iter().any(|d| p.starts_with(d.as_str())) {
        let ext = std::path::Path::new(&p)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_string();
        return matches!(ext.as_str(), "exe" | "dll" | "sys" | "drv" | "ocx" | "cpl" | "mui" | "scr" | "msi");
    }
    false
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_unlocked_file() {
        let path = std::env::temp_dir().join("vg-lock-free.txt");
        fs::write(&path, b"hola").unwrap();
        assert!(remove_locked(&path).unwrap().is_none());
        assert!(!path.exists());
    }

    #[test]
    fn unlocks_and_removes_running_vbs() {
        let path = std::env::temp_dir().join("vg-lock-test.vbs");
        let _ = fs::remove_file(&path);
        fs::write(&path, "WScript.Sleep 120000\r\n").unwrap();
        let mut cmd = Command::new("wscript.exe");
        cmd.arg("//B").arg("//Nologo").arg(&path);
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(crate::clam::CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().expect("wscript");
        std::thread::sleep(Duration::from_millis(500));
        let still = fs::remove_file(&path);
        assert!(still.is_err(), "the file should be locked by wscript");
        assert_eq!(still.unwrap_err().raw_os_error(), Some(32));
        let note = remove_locked(&path).expect("remove_locked");
        let _ = child.kill();
        let _ = child.wait();
        if path.exists() {
            let _ = fs::remove_file(&path);
            panic!("original still present, note={note:?}");
        }
        assert!(note.is_none(), "should delete immediately after closing wscript, note={note:?}");
    }

    #[test]
    fn admin_hint_only_on_access_denied() {
        let e5 = io::Error::from_raw_os_error(5);
        let e32 = io::Error::from_raw_os_error(32);
        let s5 = format_io(&e5, "No se pudo eliminar");
        let s32 = format_io(&e32, "No se pudo eliminar");
        assert!(s5.contains("administrador"), "{s5}");
        assert!(!s32.contains("administrador"), "{s32}");
    }
}
