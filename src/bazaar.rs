//! Consulta de hashes de malware conocido (MalwareBazaar, abuse.ch).
//!
//! La API y las exportaciones de abuse.ch exigen una clave gratuita (Auth-Key). Con la clave puesta en
//! Ajustes se descarga una vez al día la lista de los últimos 2 días y se acumula en un caché local
//! (30 días). Las consultas son siempre locales: nunca esperan a la red ni bloquean la interfaz.
use crate::clam::{self, Threat};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const KEEP_DAYS: u64 = 30;
const MAX_HASH_FILE: u64 = 150 * 1024 * 1024;
const REFRESH_EVERY: Duration = Duration::from_secs(20 * 3600);

type Db = HashMap<[u8; 32], Arc<str>>;

fn cache() -> &'static Mutex<Option<(Instant, Arc<Db>)>> {
    static C: OnceLock<Mutex<Option<(Instant, Arc<Db>)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

fn db_path() -> PathBuf {
    clam::config_dir().join("known-hashes.txt")
}

fn stamp_path() -> PathBuf {
    clam::config_dir().join("known-hashes.stamp")
}

pub fn key() -> String {
    let k = crate::settings::load().bazaar_key;
    let k = k.trim().to_string();
    if !k.is_empty() {
        return k;
    }
    std::env::var("VG_BAZAAR_KEY").unwrap_or_default().trim().to_string()
}

/// ¿Hay algo contra lo que comparar? (clave puesta o lista ya descargada)
pub fn enabled() -> bool {
    db_path().is_file()
}

fn today() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() / 86400).unwrap_or(0)
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn load() -> Option<Arc<Db>> {
    let mut g = cache().lock().ok()?;
    if let Some((t, db)) = g.as_mut() {
        *t = Instant::now();
        return Some(Arc::clone(db));
    }
    let text = fs::read_to_string(db_path()).ok()?;
    let mut db: Db = HashMap::new();
    for line in text.lines() {
        let mut it = line.split('\t');
        let (Some(h), Some(f)) = (it.next(), it.next()) else { continue };
        if let Some(k) = hex32(h) {
            db.insert(k, Arc::from(f));
        }
    }
    let db = Arc::new(db);
    *g = Some((Instant::now(), Arc::clone(&db)));
    Some(db)
}

/// Libera la lista de memoria si lleva un rato sin usarse.
pub fn release_if_idle(idle: Duration) {
    if let Ok(mut g) = cache().lock() {
        if g.as_ref().map(|(t, _)| t.elapsed() > idle).unwrap_or(false) {
            *g = None;
        }
    }
}

pub fn sha256_of(path: &Path) -> Option<[u8; 32]> {
    let mut f = fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().into())
}

pub fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Familia si el hash está en la lista (consulta local, instantánea).
pub fn lookup(hash: &[u8; 32]) -> Option<String> {
    let db = load()?;
    db.get(hash).map(|f| f.to_string())
}

/// Extensiones que valen la pena comprobar (programas, scripts, documentos y comprimidos).
fn hashable(path: &Path) -> bool {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    matches!(
        ext.as_str(),
        "exe" | "dll" | "sys" | "scr" | "msi" | "com" | "bat" | "cmd" | "ps1" | "vbs" | "vbe" | "js" | "jse"
            | "wsf" | "hta" | "lnk" | "jar" | "doc" | "docx" | "docm" | "xls" | "xlsx" | "xlsm" | "ppt" | "pptx"
            | "rtf" | "pdf" | "zip" | "rar" | "7z" | "iso" | "img" | "cab" | "gz" | "tar" | "apk" | "dmg" | "elf"
            | "bin" | "py" | "xll" | "one" | "chm" | "msix" | "appx"
    ) || ext.is_empty()
}

pub fn check_file(path: &Path) -> Option<Threat> {
    if !enabled() {
        return None;
    }
    let len = path.metadata().ok()?.len();
    if len == 0 || len > MAX_HASH_FILE || !hashable(path) {
        return None;
    }
    let h = sha256_of(path)?;
    let fam = lookup(&h)?;
    let name = if fam.is_empty() || fam.eq_ignore_ascii_case("n/a") { "desconocida".to_string() } else { fam };
    Some(Threat {
        path: path.to_string_lossy().to_string(),
        virus: format!("MalwareBazaar.{}", name.replace(' ', "_")),
    })
}

// ---------------------------------------------------------------- descarga diaria

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if q && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => q = !q,
            ',' if !q => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|s| s.trim().to_string()).collect()
}

/// (sha256, familia) de un CSV de exportación. Lee el encabezado para ubicar las columnas.
pub fn parse_export(text: &str) -> Vec<([u8; 32], String)> {
    let mut sha_i = 1usize;
    let mut sig_i = 8usize;
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(h) = line.strip_prefix('#') {
            let cols = parse_csv_line(h.trim());
            if let Some(i) = cols.iter().position(|c| c == "sha256_hash") {
                sha_i = i;
                if let Some(j) = cols.iter().position(|c| c == "signature") {
                    sig_i = j;
                }
            }
            continue;
        }
        let cols = parse_csv_line(line);
        let Some(h) = cols.get(sha_i) else { continue };
        let Some(k) = hex32(&h.to_lowercase()) else {
            // Lista de texto plano: un hash por línea.
            if let Some(k) = hex32(&line.to_lowercase()) {
                out.push((k, String::new()));
            }
            continue;
        };
        let fam = cols.get(sig_i).cloned().unwrap_or_default();
        let fam = if fam == "n/a" || fam == "null" { String::new() } else { fam };
        out.push((k, fam));
    }
    out
}

fn curl() -> Command {
    let mut c = Command::new("curl.exe");
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        c.creation_flags(clam::CREATE_NO_WINDOW);
    }
    c
}

fn download_text(url: &str, tmp: &Path) -> Result<String, String> {
    let _ = fs::remove_file(tmp);
    let out = curl()
        .args(["-fsSL", "--connect-timeout", "3", "--max-time", "90", "-A", "Valkorguard", "-o"])
        .arg(tmp)
        .arg(url)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let _ = fs::remove_file(tmp);
        return Err(format!("sin descarga ({})", out.status.code().unwrap_or(-1)));
    }
    let bytes = fs::read(tmp).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(tmp);
    if bytes.starts_with(b"PK") {
        // Zip: lo abre tar.exe de Windows.
        let zip = tmp.with_extension("zip");
        let dir = tmp.with_extension("d");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        fs::write(&zip, &bytes).map_err(|e| e.to_string())?;
        let mut c = Command::new("tar.exe");
        c.arg("-xf").arg(&zip).arg("-C").arg(&dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            c.creation_flags(clam::CREATE_NO_WINDOW);
        }
        let ok = c.status().map(|s| s.success()).unwrap_or(false);
        let mut text = String::new();
        if ok {
            if let Ok(rd) = fs::read_dir(&dir) {
                for e in rd.flatten() {
                    if let Ok(t) = fs::read_to_string(e.path()) {
                        text.push_str(&t);
                        text.push('\n');
                    }
                }
            }
        }
        let _ = fs::remove_file(&zip);
        let _ = fs::remove_dir_all(&dir);
        return if text.is_empty() { Err("zip vacío".into()) } else { Ok(text) };
    }
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Mezcla las entradas nuevas en el caché local (con fecha) y poda lo de más de 30 días.
pub fn merge_into_cache(entries: &[([u8; 32], String)]) -> usize {
    let day = today();
    let mut map: HashMap<String, (u64, String)> = HashMap::new();
    if let Ok(t) = fs::read_to_string(db_path()) {
        for l in t.lines() {
            let mut it = l.split('\t');
            if let (Some(h), Some(f), Some(d)) = (it.next(), it.next(), it.next()) {
                let d: u64 = d.parse().unwrap_or(day);
                if day.saturating_sub(d) <= KEEP_DAYS && h.len() == 64 {
                    map.insert(h.to_string(), (d, f.to_string()));
                }
            }
        }
    }
    for (h, f) in entries {
        map.entry(hex(h)).or_insert((day, f.clone()));
    }
    let mut body = String::with_capacity(map.len() * 90);
    for (h, (d, f)) in &map {
        body.push_str(&format!("{h}\t{f}\t{d}\n"));
    }
    let tmp = db_path().with_extension("tmp");
    if fs::write(&tmp, body).is_ok() && fs::rename(&tmp, db_path()).is_ok() {
        if let Ok(mut g) = cache().lock() {
            *g = None;
        }
    }
    map.len()
}

fn stamp_age() -> Option<Duration> {
    let t = fs::read_to_string(stamp_path()).ok()?;
    let secs: u64 = t.trim().parse().ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(now.saturating_sub(secs)))
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// Descarga la lista del día en segundo plano (sin clave no hace nada). Como mucho una vez cada 20 h.
pub fn refresh_async(force: bool) {
    let k = key();
    if k.is_empty() {
        return;
    }
    if !force && stamp_age().map(|a| a < REFRESH_EVERY).unwrap_or(false) {
        return;
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = std::thread::Builder::new().name("mb-refresh".into()).spawn(move || {
        let url = format!("https://mb-api.abuse.ch/v2/files/exports/{k}/recent.csv");
        let tmp = clam::config_dir().join("known-hashes-dl.tmp");
        match download_text(&url, &tmp) {
            Ok(text) => {
                let entries = parse_export(&text);
                if entries.is_empty() {
                    crate::applog("malware conocido: la lista descargada no trae datos (¿clave inválida?)");
                } else {
                    let total = merge_into_cache(&entries);
                    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                    let _ = fs::write(stamp_path(), now.to_string());
                    crate::applog(&format!("malware conocido: lista al día ({} nuevos, {} en caché)", entries.len(), total));
                }
            }
            Err(e) => crate::applog(&format!("malware conocido: no se pudo actualizar la lista ({e})")),
        }
        BUSY.store(false, Ordering::SeqCst);
    });
}
