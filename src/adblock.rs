//! Bloqueo de anuncios, rastreadores y dominios maliciosos mediante el archivo hosts de Windows.
//! Solo toca el bloque entre los marcadores de Valkorguard; el resto del archivo no se modifica.
//! Nunca se activa solo. Tras aplicarlo, un watchdog comprueba la conexión y, si falla, restaura.
use crate::clam::{config_dir, CREATE_NO_WINDOW};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const START_MARK: &str = "# ----- Valkorguard start -----";
pub const END_MARK: &str = "# ----- Valkorguard end -----";
pub const RESTORED_MSG: &str = "Se restauró la conexión";
pub const AUTO_OFF_PREFIX: &str = "Bloqueo desactivado automáticamente: ";

pub struct Extra {
    pub id: &'static str,
    pub label: &'static str,
    pub url: &'static str,
}

/// Tope de dominios que Valkorguard pone en el archivo hosts (solo categorías pequeñas; el resto va por DNS).
pub const HOSTS_CAP: usize = 5_000;
/// Modo compatibilidad: lista base corta (unos 3.500 dominios de anuncios) cuando el DNS no se puede cambiar.
static COMPAT: AtomicBool = AtomicBool::new(false);
const CORE_URL: &str = "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext";
const CORE_CAP: usize = 3_600;
/// Redes sociales: lista corta y curada (cientos de dominios), no la lista enorme.
const SOCIAL: &str = include_str!("social_domains.txt");

/// ¿Esta categoría se aplica por DNS (no por hosts)?
pub fn extra_is_dns(id: &str) -> bool {
    id.eq_ignore_ascii_case("porn")
}

pub const EXTRAS: &[Extra] = &[
    Extra {
        id: "fakenews",
        label: "Noticias falsas",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-only/hosts",
    },
    Extra {
        id: "gambling",
        label: "Apuestas",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts",
    },
    Extra {
        id: "social",
        label: "Redes sociales",
        url: "",
    },
    Extra {
        id: "porn",
        label: "Contenido adulto",
        url: "",
    },
];

/// Dominios que nunca se bloquean (conexión de Windows, inicio de sesión, actualizaciones, portales cautivos).
const NEVER_EXACT: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "microsoft.com",
    "www.microsoft.com",
    "live.com",
    "www.live.com",
    "office.com",
    "www.office.com",
    "windows.com",
    "www.windows.com",
    "bing.com",
    "www.bing.com",
    "aka.ms",
    "neverssl.com",
    "www.neverssl.com",
];

const NEVER_SUFFIX: &[&str] = &[
    "msftconnecttest.com",
    "msftncsi.com",
    "windowsupdate.com",
    "windowsupdate.microsoft.com",
    "update.microsoft.com",
    "download.microsoft.com",
    "ntservicepack.microsoft.com",
    "login.live.com",
    "account.live.com",
    "signup.live.com",
    "login.microsoftonline.com",
    "login.microsoft.com",
    "login.windows.net",
    "microsoftonline.com",
    "office365.com",
    "office.net",
    "outlook.com",
    "outlook.office.com",
    "outlook.office365.com",
    "windows.net",
    "s-microsoft.com",
    "azure.com",
    "azure.net",
    "activation.sls.microsoft.com",
    "activation-v2.sls.microsoft.com",
    "edge.microsoft.com",
    "go.microsoft.com",
    "time.windows.com",
    "displaycatalog.mp.microsoft.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "captive.apple.com",
    "detectportal.firefox.com",
    "clients3.google.com",
    "clients1.google.com",
    "routerlogin.net",
    "routerlogin.com",
    "tplinkwifi.net",
    "tplinklogin.net",
    "tplinkrepeater.net",
    "miwifi.com",
    "huaweimobilewifi.com",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub updated: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// Modo compatibilidad: sin cambiar el DNS (la red no deja usar otro), con una lista reducida en hosts.
    #[serde(default)]
    pub compat: bool,
}

pub fn hosts_path() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\drivers\etc\hosts")
}

pub fn backup_path() -> PathBuf {
    config_dir().join("hosts-original.bak")
}

fn state_path() -> PathBuf {
    config_dir().join("adblock-state.json")
}

fn staged_path() -> PathBuf {
    config_dir().join("hosts-new.txt")
}

fn lists_dir() -> PathBuf {
    crate::clam::scan_root().join("lists")
}

pub fn load_state() -> State {
    fs::read_to_string(state_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_state(st: &State) {
    let _ = fs::create_dir_all(config_dir());
    if let Ok(t) = serde_json::to_string_pretty(st) {
        let _ = fs::write(state_path(), t);
    }
}

fn turn_off_setting() {
    let _ = crate::settings::patch(|s| s.adblock_on = false);
}

static PROGRESS: Mutex<String> = Mutex::new(String::new());

pub fn progress() -> String {
    PROGRESS.lock().ok().map(|g| g.clone()).unwrap_or_default()
}

fn set_progress(msg: &str) {
    if let Ok(mut g) = PROGRESS.lock() {
        *g = msg.to_string();
    }
}

pub fn is_auto_off(msg: &str) -> bool {
    msg.contains(AUTO_OFF_PREFIX) || msg.contains(RESTORED_MSG)
}

fn auto_off_msg(reason: &str) -> String {
    if defender_flagged() {
        format!("{AUTO_OFF_PREFIX}{reason} {}", defender_explain())
    } else {
        format!("{AUTO_OFF_PREFIX}{reason}")
    }
}

/// (bloqueo activo, dominios en el bloque de hosts). Activo = filtro de DNS aplicado o bloque en hosts.
pub fn live_status() -> (bool, u64) {
    let dns = crate::dnsfilter::is_active();
    let text = read_hosts();
    match extract_block(&text) {
        Some(b) => (true, b.lines().filter(|l| l.starts_with("0.0.0.0 ")).count() as u64),
        None => (dns, 0),
    }
}

pub fn needs_weekly_refresh() -> bool {
    let st = load_state();
    let Some(ref s) = st.updated else {
        return st.count == 0;
    };
    let Ok(d) = chrono::DateTime::parse_from_rfc3339(s) else {
        return true;
    };
    (Local::now() - d.with_timezone(&Local)).num_days() >= 7
}

fn extract_block(text: &str) -> Option<String> {
    let a = text.find(START_MARK)?;
    let b = text[a..].find(END_MARK)?;
    Some(text[a..a + b + END_MARK.len()].to_string())
}

/// Conserva las líneas del usuario y quita solo el bloque de Valkorguard.
pub fn strip_block(text: &str) -> String {
    let Some(a) = text.find(START_MARK) else {
        return text.to_string();
    };
    let before = text[..a].trim_end();
    let after = text[a..]
        .find(END_MARK)
        .map(|b| text[a + b + END_MARK.len()..].trim_start())
        .unwrap_or("");
    let mut s = String::new();
    s.push_str(before);
    if !after.is_empty() {
        if !s.is_empty() {
            s.push_str("\r\n\r\n");
        }
        s.push_str(after);
    }
    if !s.ends_with('\n') {
        s.push_str("\r\n");
    }
    s
}

/// Lee el hosts aunque no sea UTF-8 válido (ANSI/CP1252) y sin fallar a cadena vacía.
fn read_hosts() -> String {
    read_hosts_file(&hosts_path())
}

fn read_hosts_file(path: &Path) -> String {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(_) => return String::new(),
    };
    decode_hosts_bytes(&raw)
}

fn decode_hosts_bytes(raw: &[u8]) -> String {
    let raw = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &raw[3..]
    } else if raw.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16le(&raw[2..]);
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16be(&raw[2..]);
    } else {
        raw
    };
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    raw.iter().copied().map(cp1252_char).collect()
}

fn decode_utf16le(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16be(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn cp1252_char(b: u8) -> char {
    match b {
        0x80 => '€',
        0x82 => '‚',
        0x83 => 'ƒ',
        0x84 => '„',
        0x85 => '…',
        0x86 => '†',
        0x87 => '‡',
        0x88 => 'ˆ',
        0x89 => '‰',
        0x8A => 'Š',
        0x8B => '‹',
        0x8C => 'Œ',
        0x8E => 'Ž',
        0x91 => '‘',
        0x92 => '’',
        0x93 => '“',
        0x94 => '”',
        0x95 => '•',
        0x96 => '–',
        0x97 => '—',
        0x98 => '˜',
        0x99 => '™',
        0x9A => 'š',
        0x9B => '›',
        0x9C => 'œ',
        0x9E => 'ž',
        0x9F => 'Ÿ',
        b if b < 0x80 || b >= 0xA0 => b as char,
        _ => '\u{FFFD}',
    }
}

fn to_crlf(s: &str) -> String {
    let t = s.replace("\r\n", "\n").replace('\r', "\n");
    let mut o = t.replace('\n', "\r\n");
    if !o.ends_with("\r\n") {
        o.push_str("\r\n");
    }
    o
}

fn is_reserved(h: &str) -> bool {
    matches!(
        h,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "0.0.0.0"
            | "127.0.0.1"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
            | "::1"
    )
}

fn valid_domain(h: &str) -> bool {
    if h.len() < 3 || h.len() > 253 || !h.contains('.') {
        return false;
    }
    h.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !h.starts_with('.')
        && !h.ends_with('.')
        && !h.starts_with('-')
}

fn never_block(h: &str) -> bool {
    if is_reserved(h) || NEVER_EXACT.iter().any(|d| *d == h) {
        return true;
    }
    NEVER_SUFFIX
        .iter()
        .any(|s| h == *s || h.ends_with(&format!(".{s}")))
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_lowercase();
    for p in ["http://", "https://", "www."] {
        if let Some(x) = s.strip_prefix(p) {
            s = x.to_string();
        }
    }
    if let Some(i) = s.find(['/', '?', '#', ':']) {
        s.truncate(i);
    }
    s = s.trim_end_matches('.').to_string();
    if valid_domain(&s) && !is_reserved(&s) {
        Some(s)
    } else {
        None
    }
}

fn allowed(h: &str, allow: &HashSet<String>) -> bool {
    if never_block(h) || allow.contains(h) {
        return true;
    }
    allow.iter().any(|a| h == a || h.ends_with(&format!(".{a}")))
}

fn parse_list(text: &str, out: &mut HashSet<String>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        // oisd / ABP: ||dominio^
        if let Some(rest) = line.strip_prefix("||") {
            let d = rest.split('^').next().unwrap_or("").trim().trim_end_matches('.');
            if !d.is_empty() && !d.contains('/') && valid_domain(d) && !never_block(d) {
                out.insert(d.to_lowercase());
            }
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        if ip != "0.0.0.0" && ip != "127.0.0.1" {
            continue;
        }
        for host in parts {
            if host.starts_with('#') {
                break;
            }
            let h = host.trim_end_matches('.').to_lowercase();
            if !is_reserved(&h) && valid_domain(&h) && !never_block(&h) {
                out.insert(h);
            }
        }
    }
}

fn hidden_curl() -> Command {
    let mut c = Command::new("curl.exe");
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

fn download(url: &str, dest: &Path) -> Result<(), String> {
    if let Some(p) = dest.parent() {
        let _ = fs::create_dir_all(p);
    }
    let tmp = dest.with_extension("tmp");
    let out = hidden_curl()
        .args([
            "-fsSL",
            "--max-time",
            "15",
            "--connect-timeout",
            "5",
            "--retry",
            "1",
            "-A",
            "Valkorguard/1.2.10",
            "-o",
        ])
        .arg(&tmp)
        .arg(url)
        .output()
        .map_err(|e| format!("No se pudo descargar la lista: {e}"))?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("No se pudo descargar {url}: {}", err.trim()));
    }
    let meta = fs::metadata(&tmp).map_err(|e| e.to_string())?;
    if meta.len() < 200 {
        let _ = fs::remove_file(&tmp);
        return Err(format!("La lista descargada está vacía ({url})."));
    }
    fs::rename(&tmp, dest).map_err(|e| e.to_string())
}

fn cache_fresh(path: &Path) -> bool {
    path.metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs() < 7 * 24 * 3600)
        .unwrap_or(false)
}

fn download_or_cache(url: &str, cache: &Path) -> Result<String, String> {
    if cache_fresh(cache) {
        if let Ok(t) = fs::read_to_string(cache) {
            if t.len() >= 200 {
                return Ok(t);
            }
        }
    }
    match download(url, cache) {
        Ok(()) => fs::read_to_string(cache).map_err(|e| e.to_string()),
        Err(e) => {
            if cache.is_file() {
                crate::applog(&format!("bloqueo: uso la lista en caché porque falló la descarga: {e}"));
                fs::read_to_string(cache).map_err(|_| e)
            } else {
                Err(e)
            }
        }
    }
}

fn fetch_lists_parallel(jobs: Vec<(String, PathBuf, String)>) -> Vec<(String, PathBuf, Result<String, String>)> {
    let mut handles = Vec::new();
    for (name, path, url) in jobs {
        handles.push(thread::spawn(move || {
            let r = download_or_cache(&url, &path);
            (name, path, r)
        }));
    }
    handles
        .into_iter()
        .map(|h| h.join().unwrap_or_else(|_| (String::new(), PathBuf::new(), Err("No se pudo leer una lista.".into()))))
        .collect()
}

fn ensure_localhost(user: &str) -> String {
    let lower = user.to_lowercase();
    let has_v4 = lower.lines().any(|l| {
        let p: Vec<_> = l.split_whitespace().collect();
        p.len() >= 2 && p[0] == "127.0.0.1" && p[1..].iter().any(|h| *h == "localhost")
    });
    let has_v6 = lower.lines().any(|l| {
        let p: Vec<_> = l.split_whitespace().collect();
        p.len() >= 2 && (p[0] == "::1" || p[0].eq_ignore_ascii_case("::1")) && p[1..].iter().any(|h| *h == "localhost")
    });
    if has_v4 && has_v6 {
        return user.to_string();
    }
    let mut head = String::new();
    if !has_v4 {
        head.push_str("127.0.0.1 localhost\r\n");
    }
    if !has_v6 {
        head.push_str("::1 localhost\r\n");
    }
    if user.trim().is_empty() {
        head
    } else {
        head.push_str("\r\n");
        head.push_str(user);
        head
    }
}

/// Arma el hosts: limpia el bloque anterior de Valkorguard y, si hay categorías pequeñas
/// (Noticias falsas, Apuestas, Redes sociales), agrega su bloque (tope HOSTS_CAP). Sin categorías, no hay bloque.
pub fn build_hosts(allow: &[String], extras: &[String]) -> Result<(String, u64), String> {
    let dir = lists_dir();
    let _ = fs::create_dir_all(&dir);
    let want = |id: &str| extras.iter().any(|x| x.eq_ignore_ascii_case(id));
    let allow: HashSet<String> = allow.iter().filter_map(|s| normalize_domain(s)).collect();
    let mut chosen: HashSet<String> = HashSet::new();
    if want("social") {
        for line in SOCIAL.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if let Some(d) = normalize_domain(l) {
                if !allowed(&d, &allow) {
                    chosen.insert(d);
                }
            }
        }
    }
    if COMPAT.load(AtomicOrdering::SeqCst) {
        set_progress("Descargando la lista base…");
        if let Ok(text) = download_or_cache(CORE_URL, &dir.join("core.txt")) {
            let mut s = HashSet::new();
            parse_list(&text, &mut s);
            let mut v: Vec<String> = s.into_iter().filter(|h| !allowed(h, &allow)).collect();
            v.sort();
            for h in v.into_iter().take(CORE_CAP) {
                chosen.insert(h);
            }
        }
    }
    let mut jobs: Vec<(String, PathBuf, String)> = Vec::new();
    for ex in EXTRAS {
        if want(ex.id) && !ex.url.is_empty() {
            jobs.push((ex.id.to_string(), dir.join(format!("{}.txt", ex.id)), ex.url.to_string()));
        }
    }
    if !jobs.is_empty() {
        set_progress("Descargando las listas…");
        for (id, _path, res) in fetch_lists_parallel(jobs) {
            if let Ok(text) = res {
                let mut s = HashSet::new();
                parse_list(&text, &mut s);
                let mut v: Vec<String> = s.into_iter().filter(|h| !allowed(h, &allow)).collect();
                v.sort();
                let limit = if id == "gambling" { 2500 } else { 2200 };
                for h in v.into_iter().take(limit) {
                    if chosen.len() >= HOSTS_CAP {
                        break;
                    }
                    chosen.insert(h);
                }
            }
        }
    }
    let mut domains: Vec<String> = chosen.into_iter().collect();
    domains.sort_unstable();
    let count = domains.len() as u64;

    let current = read_hosts();
    let mut user = ensure_localhost(&strip_block(&current));
    if !user.is_empty() && !user.ends_with('\n') {
        user.push_str("\r\n");
    }
    let mut out = user;
    if count > 0 {
        let mut block = String::with_capacity((count as usize) * 24 + 400);
        block.push_str(START_MARK);
        block.push_str("\r\n# Categorías extra de Valkorguard (lista corta).\r\n");
        block.push_str(&format!("# Dominios: {count}. No edites este bloque a mano.\r\n"));
        for d in &domains {
            block.push_str("0.0.0.0 ");
            block.push_str(d);
            block.push_str("\r\n");
        }
        block.push_str(END_MARK);
        block.push_str("\r\n");
        if !out.ends_with("\r\n") && !out.ends_with('\n') {
            out.push_str("\r\n");
        }
        if !out.ends_with("\r\n\r\n") {
            out.push_str("\r\n");
        }
        out.push_str(&block);
    }
    out = to_crlf(&out);
    let _ = fs::create_dir_all(config_dir());
    write_no_bom(&staged_path(), &out).map_err(|e| format!("No se pudo preparar el archivo hosts: {e}"))?;
    Ok((out, count))
}

fn write_no_bom(path: &Path, text: &str) -> std::io::Result<()> {
    let bytes = to_crlf(text);
    let mut f = fs::File::create(path)?;
    f.write_all(bytes.as_bytes())?;
    f.sync_all()
}

fn ensure_backup(current: &str) {
    let bak = backup_path();
    if bak.is_file() {
        return;
    }
    let user = ensure_localhost(&strip_block(current));
    let _ = fs::create_dir_all(config_dir());
    let _ = write_no_bom(&bak, &user);
}

/// Escribe el hosts de forma atómica (temp + reemplazo) en UTF-8 sin BOM y con CRLF.
/// Si Windows lo tiene ocupado (Dnscache, Defender) reintenta 5 veces y, como último recurso,
/// lo sobrescribe en el lugar compartiendo lectura y escritura.
fn write_hosts_atomic(contents: &str) -> Result<(), String> {
    let dst = hosts_path();
    let dir = dst.parent().ok_or_else(|| "Ruta de hosts no válida.".to_string())?;
    let tmp = dir.join("hosts.vgnew");
    let body = to_crlf(contents);
    let _ = Command::new("attrib").args(["-R"]).arg(&dst).output();
    let _ = Command::new("attrib").args(["-R"]).arg(&tmp).output();
    write_no_bom(&tmp, &body).map_err(|e| format!("No se pudo preparar el archivo temporal: {e}"))?;
    let mut last = String::new();
    for i in 0..5 {
        match replace_file(&tmp, &dst) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                return Ok(());
            }
            Err(e) => {
                last = e;
                if i < 4 {
                    thread::sleep(Duration::from_millis(300));
                }
            }
        }
    }
    match overwrite_in_place(&dst, body.as_bytes()) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            crate::applog("bloqueo: hosts ocupado; se escribió en el lugar");
            return Ok(());
        }
        Err(e) => last = format!("{last}; {e}"),
    }
    let _ = fs::remove_file(&tmp);
    // Si no hay permisos o sigue ocupado, el contenido queda listo para el script elevado.
    let _ = write_no_bom(&staged_path(), &body);
    crate::applog(&format!("bloqueo: no se pudo escribir el hosts directamente: {last}"));
    Err(last)
}

fn overwrite_in_place(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(3); // FILE_SHARE_READ | FILE_SHARE_WRITE
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn replace_file(from: &Path, to: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        extern "system" {
            fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
        }
        let src: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        return Err(std::io::Error::last_os_error().to_string());
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to).or_else(|_| {
            fs::copy(from, to).map(|_| ())?;
            fs::remove_file(from)
        }).map_err(|e| e.to_string())
    }
}

fn flush_dns() {
    let mut c = Command::new("ipconfig");
    c.arg("/flushdns").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        c.creation_flags(CREATE_NO_WINDOW);
    }
    if let Ok(mut child) = c.spawn() {
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if start.elapsed() > Duration::from_secs(5) => {
                    let _ = child.kill();
                    crate::applog("bloqueo: ipconfig /flushdns superó los 5 s y se interrumpió");
                    break;
                }
                Ok(None) => thread::sleep(Duration::from_millis(40)),
                Err(_) => break,
            }
        }
    }
}

/// Texto de PowerShell que copia hosts-new.txt sobre el hosts con reintentos y, si sigue ocupado,
/// lo sobrescribe en el lugar. Falla solo con el mensaje corto `hosts_ocupado`.
fn hosts_copy_ps() -> String {
    let src = staged_path().display().to_string().replace('\'', "''");
    let dst = hosts_path();
    let dst_s = dst.display().to_string().replace('\'', "''");
    let bak_s = backup_path().display().to_string().replace('\'', "''");
    let tmp_s = dst
        .parent()
        .map(|p| p.join("hosts.vgnew"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts.vgnew"))
        .display()
        .to_string()
        .replace('\'', "''");
    format!(
        "if (-not (Test-Path -LiteralPath '{bak_s}')) {{ Copy-Item -LiteralPath '{dst_s}' -Destination '{bak_s}' -Force }}; \
         attrib -R '{dst_s}' 2>$null | Out-Null; \
         Copy-Item -LiteralPath '{src}' -Destination '{tmp_s}' -Force; \
         $vgok = $false; \
         for ($i = 0; $i -lt 5 -and -not $vgok; $i++) {{ try {{ [System.IO.File]::Replace('{tmp_s}', '{dst_s}', $null); $vgok = $true }} catch {{ Start-Sleep -Milliseconds 300 }} }}; \
         for ($i = 0; $i -lt 5 -and -not $vgok; $i++) {{ try {{ $b = [System.IO.File]::ReadAllBytes('{tmp_s}'); $fs = New-Object System.IO.FileStream('{dst_s}', 'Create', 'Write', 'ReadWrite'); $fs.Write($b, 0, $b.Length); $fs.Close(); $vgok = $true }} catch {{ Start-Sleep -Milliseconds 300 }} }}; \
         Remove-Item -LiteralPath '{tmp_s}' -Force -ErrorAction SilentlyContinue; \
         if (-not $vgok) {{ throw 'hosts_ocupado' }}; \
         ipconfig /flushdns | Out-Null; "
    )
}

fn weekly_task_exists() -> bool {
    let mut c = Command::new("schtasks");
    c.args(["/Query", "/TN", "Valkorguard-Adblock"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c.status().map(|s| s.success()).unwrap_or(false)
}

/// PowerShell para quitar la tarea semanal de versiones anteriores (ya no hace falta).
const DELETE_TASK_PS: &str = "schtasks /Delete /TN Valkorguard-Adblock /F 2>$null | Out-Null; ";

fn resolve_ok(host: &str) -> bool {
    (host, 80)
        .to_socket_addrs()
        .map(|mut it| it.next().is_some())
        .unwrap_or(false)
}

fn http_ok(url: &str, expect: Option<&str>, secs: u64) -> bool {
    let mut c = hidden_curl();
    c.args([
        "-fsSL",
        "--max-time",
        &secs.to_string(),
        "--connect-timeout",
        "4",
        "-A",
        "Valkorguard/1.2.10",
        url,
    ]);
    match c.output() {
        Ok(o) if o.status.success() => {
            if let Some(exp) = expect {
                String::from_utf8_lossy(&o.stdout).contains(exp)
            } else {
                true
            }
        }
        _ => false,
    }
}

/// Una pasada: resuelve el nombre de prueba de Windows y, si falla, intenta descargar el texto de prueba.
fn connectivity_once() -> (bool, bool) {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let ok = resolve_ok("www.msftconnecttest.com") || resolve_ok("dns.msftncsi.com");
        let _ = tx.send(ok);
    });
    let dns_ok = rx.recv_timeout(Duration::from_secs(3)).unwrap_or(false);
    let http = http_ok("http://www.msftconnecttest.com/connecttest.txt", Some("Microsoft Connect Test"), 3);
    (dns_ok, http)
}

/// Comprobación tras cambiar el DNS: espera ~2 s a que se aplique y reintenta hasta 3 veces en ~10 s.
/// Basta con que funcione la resolución o la descarga de prueba.
pub fn connectivity_quick() -> bool {
    thread::sleep(Duration::from_millis(2000));
    for attempt in 1..=3 {
        flush_dns();
        let (d, h) = connectivity_once();
        crate::applog(&format!("bloqueo: comprobación {attempt} ncsi_dns={d} ncsi_http={h}"));
        if d || h {
            return true;
        }
        if attempt < 3 {
            thread::sleep(Duration::from_millis(1500));
        }
    }
    false
}

/// ¿Esta red deja usar el DNS de AdGuard? Por el puerto 53 (UDP) o cifrado por el 443.
fn dns_path_ok() -> bool {
    use std::net::{SocketAddr, TcpStream, UdpSocket};
    let srv: SocketAddr = "94.140.14.14:53".parse().unwrap();
    let udp = (|| -> bool {
        let Ok(s) = UdpSocket::bind("0.0.0.0:0") else { return false };
        let _ = s.set_read_timeout(Some(Duration::from_millis(1500)));
        // Consulta A de example.com
        let q: [u8; 29] = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3,
            b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        if s.send_to(&q, srv).is_err() {
            return false;
        }
        let mut buf = [0u8; 512];
        matches!(s.recv_from(&mut buf), Ok((n, _)) if n > 12 && buf[0] == 0x12 && buf[1] == 0x34)
    })();
    let doh = TcpStream::connect_timeout(&"94.140.14.14:443".parse().unwrap(), Duration::from_millis(1500)).is_ok();
    crate::applog(&format!("bloqueo: red: dns53={udp} dns443={doh}"));
    udp || doh
}

/// Defender a veces marca el cambio como SettingsModifier:Win32/HostsFileHijack y lo deshace.
pub fn defender_flagged() -> bool {
    let mut c = Command::new("powershell.exe");
    c.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        "try { $t = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.ThreatName -match 'HostsFile' }); if ($t.Count -gt 0) { 'HIJACK' } else { 'NO' } } catch { 'NO' }",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    #[cfg(windows)]
    {
        c.creation_flags(CREATE_NO_WINDOW);
    }
    match c.output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).contains("HIJACK"),
        Err(_) => false,
    }
}

pub fn defender_explain() -> String {
    "Windows Defender detectó el cambio del archivo hosts (HostsFileHijack) y lo deshizo. Valkorguard no vuelve a aplicarlo para no pelear con Defender. El bloqueo queda desactivado.".into()
}

fn mode_for(extras: &[String]) -> crate::dnsfilter::Mode {
    if extras.iter().any(|x| extra_is_dns(x)) {
        crate::dnsfilter::Mode::Family
    } else {
        crate::dnsfilter::Mode::Ads
    }
}

/// Aplica hosts (solo las categorías pequeñas) y DNS en un solo permiso de administrador como máximo.
fn apply_dns_path(allow: &[String], extras: &[String], label: &str) -> Result<String, String> {
    COMPAT.store(false, AtomicOrdering::SeqCst);
    set_progress("Preparando las listas…");
    let mode = mode_for(extras);
    let (built, count) = build_hosts(allow, extras)?;
    let current = read_hosts();
    let had_block = extract_block(&current).is_some();
    let mut extra = String::new();
    let mut hosts_changed = false;
    if count > 0 || had_block {
        ensure_backup(&current);
        set_progress("Aplicando el archivo hosts…");
        hosts_changed = true;
        if write_hosts_atomic(&built).is_err() {
            extra.push_str(&hosts_copy_ps());
        }
    }
    if weekly_task_exists() {
        extra.push_str(DELETE_TASK_PS);
    }
    set_progress("Configurando el DNS…");
    if let Err(e) = crate::dnsfilter::apply(mode, &extra) {
        if hosts_changed {
            let _ = disable_hosts_only();
        }
        return Err(e);
    }
    flush_dns();
    set_progress("Comprobando la conexión…");
    if !connectivity_quick() {
        crate::applog("bloqueo: sin Internet tras activar; se restaura el DNS y el hosts");
        let _ = disable();
        let msg = auto_off_msg("no se pudo comprobar Internet, se restauró tu DNS anterior.");
        return Err(msg);
    }
    set_progress("");
    let _ = crate::settings::patch(|s| s.adblock_on = true);
    let mut st = load_state();
    st.count = count;
    st.updated = Some(Local::now().to_rfc3339());
    st.last_error = None;
    st.compat = false;
    save_state(&st);
    crate::applog(&format!("bloqueo: activo (DNS {:?}, {count} dominios en hosts)", mode));
    Ok(label.replace("{n}", &count.to_string()))
}

/// Modo compatibilidad: sin tocar el DNS, con la lista base reducida (y las categorías pequeñas) en hosts.
fn apply_compat(allow: &[String], extras: &[String]) -> Result<String, String> {
    COMPAT.store(true, AtomicOrdering::SeqCst);
    set_progress("Preparando la lista reducida…");
    let r = (|| -> Result<String, String> {
        let (built, count) = build_hosts(allow, extras)?;
        let current = read_hosts();
        ensure_backup(&current);
        set_progress("Aplicando el archivo hosts…");
        if write_hosts_atomic(&built).is_err() {
            let mut ps = hosts_copy_ps();
            if weekly_task_exists() {
                ps.push_str(DELETE_TASK_PS);
            }
            crate::behavior::elevated(&ps)?;
        }
        flush_dns();
        set_progress("Comprobando la conexión…");
        if !connectivity_quick() {
            let _ = disable();
            return Err(auto_off_msg("no se pudo comprobar Internet, se quitó el bloqueo."));
        }
        let _ = crate::settings::patch(|s| s.adblock_on = true);
        let mut st = load_state();
        st.count = count;
        st.updated = Some(Local::now().to_rfc3339());
        st.last_error = None;
        st.compat = true;
        save_state(&st);
        crate::applog(&format!("bloqueo: modo compatibilidad activo ({count} dominios en hosts)"));
        let mut msg = format!("Modo compatibilidad: tu red no permite cambiar el DNS, así que se usa una lista reducida ({count} dominios).");
        if extras.iter().any(|x| extra_is_dns(x)) {
            msg.push_str(" El filtro de contenido adulto necesita DNS y no está disponible aquí.");
        }
        Ok(msg)
    })();
    COMPAT.store(false, AtomicOrdering::SeqCst);
    r
}

fn apply_all(allow: &[String], extras: &[String], label: &str) -> Result<String, String> {
    if dns_path_ok() {
        match apply_dns_path(allow, extras, label) {
            Ok(m) => return Ok(m),
            Err(e) if is_auto_off(&e) => {
                crate::applog("bloqueo: el DNS no funcionó en esta red; paso al modo compatibilidad");
            }
            Err(e) => return Err(e),
        }
    } else {
        crate::applog("bloqueo: la red no deja usar el DNS de AdGuard; modo compatibilidad");
    }
    apply_compat(allow, extras)
}

/// Activa el bloqueo: filtro de DNS y, si hay categorías pequeñas, su bloque en hosts.
pub fn enable(allow: &[String], extras: &[String]) -> Result<String, String> {
    let r = apply_all(allow, extras, "Bloqueo de anuncios activado.");
    set_progress("");
    r
}

/// Vuelve a aplicar con las categorías actuales (y renueva las listas pequeñas).
pub fn refresh(allow: &[String], extras: &[String]) -> Result<String, String> {
    let r = apply_all(allow, extras, "Bloqueo actualizado.");
    set_progress("");
    r
}

/// Weekly/SYSTEM: solo renueva el bloque pequeño de hosts (sin DNS).
pub fn update_as_system() -> Result<u64, String> {
    let st = crate::settings::load();
    if !st.adblock_on {
        return Ok(0);
    }
    let (built, count) = build_hosts(&st.adblock_allow, &st.adblock_extras)?;
    if count == 0 && extract_block(&read_hosts()).is_none() {
        return Ok(0);
    }
    write_hosts_atomic(&built).map_err(|e| format!("No se pudo escribir el archivo hosts: {e}"))?;
    Ok(count)
}

/// Quita el bloque de Valkorguard del hosts sin tocar el DNS. Devuelve el PowerShell elevado pendiente si hizo falta.
fn strip_hosts_now(use_backup: bool) -> Result<Option<String>, String> {
    let current = read_hosts();
    let has_block = extract_block(&current).is_some();
    if !has_block && !use_backup {
        return Ok(None);
    }
    let data = if use_backup && backup_path().is_file() {
        let d = read_hosts_file(&backup_path());
        if d.trim().is_empty() { ensure_localhost(&strip_block(&current)) } else { d }
    } else {
        ensure_localhost(&strip_block(&current))
    };
    let data = to_crlf(&data);
    let _ = write_no_bom(&staged_path(), &data);
    if write_hosts_atomic(&data).is_ok() {
        Ok(None)
    } else {
        Ok(Some(hosts_copy_ps()))
    }
}

fn disable_hosts_only() -> Result<(), String> {
    if let Some(ps) = strip_hosts_now(false)? {
        crate::behavior::elevated(&ps)?;
    }
    Ok(())
}

fn finish_off(restore_hosts_backup: bool, log: &str) -> Result<(), String> {
    let mut extra = String::new();
    if let Some(ps) = strip_hosts_now(restore_hosts_backup)? {
        extra.push_str(&ps);
    }
    if weekly_task_exists() {
        extra.push_str(DELETE_TASK_PS);
    }
    crate::dnsfilter::disable(&extra)?;
    flush_dns();
    turn_off_setting();
    let mut st = load_state();
    st.last_error = None;
    st.compat = false;
    if restore_hosts_backup {
        st.count = 0;
    }
    save_state(&st);
    crate::applog(log);
    Ok(())
}

/// Desactiva: devuelve el DNS exacto de cada adaptador y quita solo el bloque de Valkorguard del hosts.
pub fn disable() -> Result<(), String> {
    let r = finish_off(false, "bloqueo: desactivado (DNS restaurado, bloque de hosts quitado)");
    set_progress("");
    r
}

/// Restaura el DNS anterior y la copia del hosts que había antes del primer bloqueo.
pub fn restore_original() -> Result<(), String> {
    let r = finish_off(true, "bloqueo: se restauró el DNS y el archivo hosts originales");
    set_progress("");
    r
}

/// Al arrancar: limpia el bloque grande de versiones anteriores y comprueba la conexión si el bloqueo figura activo.
pub fn startup_guard() -> Result<String, String> {
    // Limpieza del bloque grande de hosts de versiones anteriores (solo si se puede sin permisos).
    if let (true, n) = live_status() {
        if n > HOSTS_CAP as u64 + 1000 {
            let current = read_hosts();
            let clean = to_crlf(&ensure_localhost(&strip_block(&current)));
            if write_hosts_atomic(&clean).is_ok() {
                flush_dns();
                crate::applog(&format!("bloqueo: se quitó el bloque grande de hosts de una versión anterior ({n} entradas)"));
            }
        }
    }
    let st = crate::settings::load();
    let (on, _) = live_status();
    if on && !st.adblock_on {
        let _ = crate::settings::patch(|s| s.adblock_on = true);
        crate::applog("bloqueo: el bloqueo estaba aplicado y el ajuste no; se sincronizó el interruptor");
    } else if !st.adblock_on {
        return Ok(String::new());
    } else if !on {
        turn_off_setting();
        crate::applog("bloqueo: estaba marcado como activo pero ya no hay DNS ni hosts de Valkorguard; no se reaplicó");
        return Ok(format!("{AUTO_OFF_PREFIX}estaba marcado como activo, pero ya no estaba aplicado. Lo dejé desactivado."));
    }
    if !connectivity_quick() {
        let _ = disable();
        return Ok(auto_off_msg("no se pudo comprobar Internet, se restauró tu DNS anterior."));
    }
    Ok(String::new())
}

pub fn friendly_apply_error(e: &str) -> String {
    if is_auto_off(e) {
        return e.to_string();
    }
    let l = e.to_lowercase();
    if l.contains("hostsfile") || l.contains("hijack") {
        defender_explain()
    } else if l.contains("hosts_ocupado") || l.contains("otro proceso") || l.contains("being used by another") || l.contains("sharing violation") || l.contains("os error 32") {
        "Windows tiene el archivo hosts ocupado en este momento. Espera unos segundos y vuelve a intentarlo.".into()
    } else if l.contains("denied") || l.contains("denegado") || l.contains("os error 5") || l.contains("0x80070005") {
        if defender_flagged() {
            defender_explain()
        } else {
            "Windows no dejó cambiar el archivo hosts. Si Windows Defender avisó (HostsFileHijack), Valkorguard no insiste. Puedes dejar el bloqueo desactivado.".into()
        }
    } else if l.contains("cancel") || l.contains("canceló") {
        "Se canceló el permiso de administrador.".into()
    } else if l.contains("excepci") || l.contains("exception") || l.contains("at line") || l.contains("en línea") || l.contains("categoryinfo") {
        "No se pudo aplicar el cambio. Inténtalo de nuevo; si sigue igual, usa «Restaurar».".into()
    } else {
        e.to_string()
    }
}
