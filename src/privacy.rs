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

/// Bloqueado si HKCU o HKLM dicen Deny.
pub fn is_blocked(cap: Cap) -> bool {
    [0, 1].iter().any(|r| value_of(*r, cap).map(|v| v.eq_ignore_ascii_case("Deny")).unwrap_or(false))
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn elevated_ps(script: &str) -> Result<(), String> {
    let f = std::env::temp_dir().join(format!("vg-priv-{}.ps1", std::process::id()));
    std::fs::write(&f, script).map_err(|e| e.to_string())?;
    let cmd = format!(
        "try {{ Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{}\"' -EA Stop; 'OK' }} catch {{ 'DENIED' }}",
        f.display()
    );
    let mut c = std::process::Command::new("powershell.exe");
    c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &cmd]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let out = c.output().map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&f);
    if String::from_utf8_lossy(&out.stdout).contains("OK") {
        Ok(())
    } else {
        Err("No se aceptó el permiso de administrador.".into())
    }
}

/// Bloquea o desbloquea cámara/micrófono para todas las apps. HKCU directo; HKLM con UAC.
pub fn set_blocked(cap: Cap, block: bool) -> Result<(), String> {
    let mut saved = load_saved();
    let k = cap.key();
    // HKCU
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(format!(r"{BASE}\{k}")).map_err(|e| e.to_string())?;
    let id_u = format!("HKCU|{k}");
    if block {
        if !saved.prev.contains_key(&id_u) {
            let cur: String = key.get_value("Value").unwrap_or_else(|_| "Allow".into());
            saved.prev.insert(id_u.clone(), cur);
        }
        key.set_value("Value", &"Deny").map_err(|e| e.to_string())?;
    } else {
        let prev = saved.prev.remove(&id_u).unwrap_or_else(|| "Allow".into());
        let prev = if prev.eq_ignore_ascii_case("Deny") { "Allow".to_string() } else { prev };
        key.set_value("Value", &prev).map_err(|e| e.to_string())?;
    }
    // HKLM (elevado)
    let id_m = format!("HKLM|{k}");
    let path = format!(r"HKLM:\{BASE}\{k}");
    let script = if block {
        let cur = value_of(1, cap).unwrap_or_else(|| "Allow".into());
        if !saved.prev.contains_key(&id_m) {
            saved.prev.insert(id_m.clone(), cur);
        }
        format!("New-Item -Path {} -Force | Out-Null\nSet-ItemProperty -Path {} -Name Value -Value 'Deny' -Type String\n", ps_quote(&path), ps_quote(&path))
    } else {
        let prev = saved.prev.remove(&id_m).unwrap_or_else(|| "Allow".into());
        let prev = if prev.eq_ignore_ascii_case("Deny") { "Allow".to_string() } else { prev };
        format!("New-Item -Path {p} -Force | Out-Null\nSet-ItemProperty -Path {p} -Name Value -Value {v} -Type String\n", p = ps_quote(&path), v = ps_quote(&prev))
    };
    let r = elevated_ps(&script);
    let _ = std::fs::create_dir_all(crate::clam::config_dir());
    let _ = std::fs::write(saved_file(), serde_json::to_string_pretty(&saved).unwrap_or_default());
    r
}

// ---------------------------------------------------------------- uso actual e historial

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UseEvent {
    pub cap: String,
    pub app: String,
    pub start: u64, // segundos unix
    pub end: Option<u64>,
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

pub fn history() -> Vec<UseEvent> {
    std::fs::read_to_string(history_file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_history(h: &[UseEvent]) {
    let _ = std::fs::create_dir_all(crate::clam::config_dir());
    let _ = std::fs::write(history_file(), serde_json::to_string(&h).unwrap_or_default());
}

/// Revisa el uso; devuelve avisos nuevos (app empezó a usar cámara/micrófono).
pub fn poll() -> Vec<String> {
    let mut notes = Vec::new();
    let mut hist = history();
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
    let mut changed = false;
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
                    let blocked = is_blocked(cap);
                    notes.push(if blocked {
                        format!("{app} intentó usar: {}", label.to_lowercase())
                    } else {
                        format!("{app} está usando: {}", label.to_lowercase())
                    });
                    hist.push(UseEvent { cap: label, app, start, end: if stop > 0 { Some(stop) } else { None } });
                    changed = true;
                }
            }
        }
    }
    if changed {
        hist.sort_by(|a, b| b.start.cmp(&a.start));
        hist.truncate(200);
        save_history(&hist);
    }
    notes
}

pub fn fmt_time(t: u64) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(t as i64, 0).single().map(|d| d.format("%d-%m %H:%M").to_string()).unwrap_or_default()
}
