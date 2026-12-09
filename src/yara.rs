//! Segundo motor de detección: reglas YARA (yara-x, en el mismo proceso, sin programas aparte).
//!
//! Las reglas salen de colecciones comunitarias (Yara-Rules, GPL-2; ReversingLabs, MIT), se descargan,
//! se filtran con una lista de reglas ruidosas y se precompilan en un solo archivo bajo
//! C:\ProgramData\Valkorguard\yara. Se cargan solo cuando hacen falta y se liberan al terminar.
use crate::clam;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use yara_x::{Compiler, Rules, Scanner, SourceCode};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Tamaño máximo de archivo a revisar con reglas.
pub const MAX_SCAN_BYTES: u64 = 25 * 1024 * 1024;
const REFRESH_EVERY: Duration = Duration::from_secs(7 * 24 * 3600);

/// Reglas que dan falsos positivos en archivos limpios de Windows y de Program Files (resultado de las pruebas).
const DENY: &str = include_str!("yara_deny.txt");

type Loaded = (Instant, Arc<Rules>);

fn cache() -> &'static Mutex<Option<Loaded>> {
    static C: OnceLock<Mutex<Option<Loaded>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

pub fn dir() -> PathBuf {
    clam::data_root().join("yara")
}

pub fn compiled_path() -> PathBuf {
    dir().join("rules.yarc")
}

fn meta_path() -> PathBuf {
    dir().join("rules.meta")
}

/// ¿Ya hay reglas compiladas?
pub fn available() -> bool {
    compiled_path().is_file()
}

fn load() -> Option<Arc<Rules>> {
    let mut g = cache().lock().ok()?;
    if let Some((t, r)) = g.as_mut() {
        *t = Instant::now();
        return Some(Arc::clone(r));
    }
    let raw = match fs::read(compiled_path()) {
        Ok(b) => b,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                note_err(&compiled_path(), &e);
            }
            return None;
        }
    };
    let bytes = unscramble(raw);
    match Rules::deserialize(&bytes) {
        Ok(r) => {
            let r = Arc::new(r);
            *g = Some((Instant::now(), Arc::clone(&r)));
            Some(r)
        }
        Err(e) => {
            crate::applog(&format!("reglas: archivo compilado inservible, se reconstruirá ({e})"));
            let _ = fs::remove_file(compiled_path());
            let _ = fs::remove_file(meta_path());
            None
        }
    }
}

const SCRAMBLE_MAGIC: &[u8; 4] = b"VGY1";

fn keystream(seed: u64) -> impl FnMut() -> u8 {
    let mut x = seed;
    let mut buf = 0u64;
    let mut left = 0;
    move || {
        if left == 0 {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            buf = x.wrapping_mul(0x2545F4914F6CDD1D);
            left = 8;
        }
        let b = (buf & 0xff) as u8;
        buf >>= 8;
        left -= 1;
        b
    }
}

/// Las reglas compiladas contienen cadenas típicas de programas maliciosos; sin esto, otros antivirus
/// marcan el archivo como amenaza. Se guardan mezcladas (no es cifrado, solo evita falsas alarmas).
fn scramble(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 4);
    out.extend_from_slice(SCRAMBLE_MAGIC);
    let mut ks = keystream(0x9E37_79B9_7F4A_7C15);
    out.extend(data.iter().map(|b| b ^ ks()));
    out
}

fn unscramble(raw: Vec<u8>) -> Vec<u8> {
    if raw.len() < 4 || &raw[..4] != SCRAMBLE_MAGIC {
        return raw;
    }
    let mut ks = keystream(0x9E37_79B9_7F4A_7C15);
    raw[4..].iter().map(|b| b ^ ks()).collect()
}

/// Descarga las reglas de memoria si llevan un rato sin usarse.
pub fn release_if_idle(idle: Duration) {
    if let Ok(mut g) = cache().lock() {
        if g.as_ref().map(|(t, _)| t.elapsed() > idle).unwrap_or(false) {
            *g = None;
        }
    }
}

pub fn release_now() {
    if let Ok(mut g) = cache().lock() {
        *g = None;
    }
}

/// Tipos de archivo que valen la pena para las reglas (programas, scripts, documentos).
pub fn scannable_ext(path: &Path) -> bool {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    matches!(
        ext.as_str(),
        "exe" | "dll" | "sys" | "scr" | "com" | "cpl" | "ocx" | "drv" | "msi" | "ps1" | "psm1" | "vbs" | "vbe"
            | "js" | "jse" | "wsf" | "wsh" | "hta" | "bat" | "cmd" | "lnk" | "jar" | "php" | "asp" | "aspx"
            | "jsp" | "jspx" | "doc" | "docx" | "docm" | "dot" | "dotm" | "xls" | "xlsx" | "xlsm" | "xlam"
            | "ppt" | "pptx" | "pptm" | "rtf" | "one" | "chm" | "xll" | "iso" | "img"
    )
}

pub fn scannable(path: &Path, len: u64) -> bool {
    len > 0 && len <= MAX_SCAN_BYTES && scannable_ext(path)
}

#[cfg(windows)]
pub fn lower_priority() {
    extern "system" {
        fn GetCurrentThread() -> isize;
        fn SetThreadPriority(h: isize, p: i32) -> i32;
    }
    unsafe {
        SetThreadPriority(GetCurrentThread(), -1);
    }
}
#[cfg(not(windows))]
pub fn lower_priority() {}

fn worker_count() -> usize {
    // En modo juego, un solo hilo (un núcleo).
    if crate::game::is_active() {
        return 1;
    }
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
    (n / 2).clamp(1, 3)
}

/// Revisa un archivo; devuelve el nombre de la primera regla que coincide.
pub fn scan_one(path: &Path) -> Option<String> {
    let len = path.metadata().ok()?.len();
    if !scannable(path, len) {
        return None;
    }
    let rules = load()?;
    let mut s = Scanner::new(&rules);
    s.set_timeout(Duration::from_secs(10));
    match scan_ids(&mut s, path) {
        Ok(v) => v.into_iter().next(),
        Err(e) => {
            note_err(path, &e);
            None
        }
    }
}

pub fn as_threat(path: &Path, rule: &str) -> clam::Threat {
    clam::Threat {
        path: path.to_string_lossy().to_string(),
        virus: format!("YARA.{rule}"),
    }
}

/// Revisa muchos archivos en paralelo (pocos hilos, prioridad baja). `on_file` se llama por archivo y
/// `on_hit` por cada coincidencia (ruta, regla). Se detiene al activarse `cancel`.
pub fn scan_files(
    files: &[PathBuf],
    cancel: &AtomicBool,
    on_file: &(dyn Fn(&Path) + Sync),
    on_hit: &(dyn Fn(&Path, &str) + Sync),
) {
    if files.is_empty() {
        return;
    }
    let Some(rules) = load() else { return };
    let idx = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..worker_count() {
            sc.spawn(|| {
                lower_priority();
                let mut s = Scanner::new(&rules);
                s.set_timeout(Duration::from_secs(10));
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = idx.fetch_add(1, Ordering::Relaxed);
                    let Some(p) = files.get(i) else { break };
                    on_file(p);
                    match scan_ids(&mut s, p) {
                        Ok(v) => {
                            if let Some(id) = v.first() {
                                on_hit(p, id);
                            }
                        }
                        Err(e) => note_err(p, &e),
                    }
                }
            });
        }
    });
}

/// Recorre carpetas y devuelve los archivos que vale la pena revisar con reglas.
pub fn collect_scannable(targets: &[PathBuf], cancel: &AtomicBool, limit: usize) -> Vec<PathBuf> {
    let skip_roots: Vec<String> = vec![
        clam::data_root().to_string_lossy().to_lowercase(),
        r"c:\windows\winsxs".into(),
        r"c:\windows\installer".into(),
    ];
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = targets.to_vec();
    while let Some(p) = stack.pop() {
        if cancel.load(Ordering::Relaxed) || out.len() >= limit {
            break;
        }
        let lower = p.to_string_lossy().to_lowercase();
        if skip_roots.iter().any(|s| lower.starts_with(s)) || crate::exclusions::is_excluded(&p) {
            continue;
        }
        let Ok(md) = fs::symlink_metadata(&p) else { continue };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_file() {
            if scannable(&p, md.len()) {
                out.push(p);
            }
        } else if md.is_dir() {
            if let Ok(rd) = fs::read_dir(&p) {
                for e in rd.flatten() {
                    stack.push(e.path());
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- compilación y actualización

fn deny_set() -> HashSet<String> {
    // Además de la lista incluida, se lee `deny.txt` junto a las reglas (ajuste local opcional).
    let extra = fs::read_to_string(dir().join("deny.txt")).unwrap_or_default();
    DENY.lines()
        .chain(extra.lines())
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.rsplit(':').next().unwrap_or(l).to_string())
        .collect()
}

fn rule_header(line: &str) -> Option<String> {
    let mut l = line.trim_start();
    loop {
        if let Some(r) = l.strip_prefix("private ") {
            l = r.trim_start();
        } else if let Some(r) = l.strip_prefix("global ") {
            l = r.trim_start();
        } else {
            break;
        }
    }
    let rest = l.strip_prefix("rule ")?;
    Some(rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect())
}

/// Quita del texto las reglas de la lista negra.
pub fn strip_denied(src: &str, deny: &HashSet<String>) -> String {
    if deny.is_empty() {
        return src.to_string();
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < lines.len() {
        if let Some(id) = rule_header(lines[i]) {
            if deny.contains(&id) {
                let (mut depth, mut started) = (0i32, false);
                while i < lines.len() {
                    for ch in lines[i].chars() {
                        if ch == '{' {
                            depth += 1;
                            started = true;
                        } else if ch == '}' {
                            depth -= 1;
                        }
                    }
                    i += 1;
                    if started && depth <= 0 {
                        break;
                    }
                }
                continue;
            }
        }
        out.push_str(lines[i]);
        out.push('\n');
        i += 1;
    }
    out
}

/// Compila una lista de archivos .yar en un solo conjunto. Cada archivo se valida solo; los que no
/// compilan (módulos no soportados, dependencias externas) se omiten. Devuelve (bytes, reglas, archivos).
pub fn compile_files(files: &[PathBuf]) -> Result<(Vec<u8>, usize, usize), String> {
    let deny = deny_set();
    let mut comp = Compiler::new();
    let mut ok = 0usize;
    for (i, path) in files.iter().enumerate() {
        let Ok(raw) = fs::read(path) else { continue };
        let src = strip_denied(&String::from_utf8_lossy(&raw), &deny);
        let origin = path.to_string_lossy().to_string();
        if Compiler::new().add_source(SourceCode::from(src.as_str()).with_origin(&origin)).is_err() {
            continue;
        }
        comp.new_namespace(&format!("f{i}"));
        if comp.add_source(SourceCode::from(src.as_str()).with_origin(&origin)).is_ok() {
            ok += 1;
        }
    }
    let rules = comp.build();
    let n = rules.iter().count();
    if n == 0 {
        return Err("no se compiló ninguna regla".into());
    }
    let bytes = rules.serialize().map_err(|e| e.to_string())?;
    Ok((bytes, n, ok))
}

fn meta_age() -> Option<Duration> {
    fs::metadata(meta_path()).ok()?.modified().ok().and_then(|t| SystemTime::now().duration_since(t).ok())
}

/// Texto corto del estado de las reglas para Acerca de.
pub fn status_text() -> String {
    match fs::read_to_string(meta_path()) {
        Ok(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => "sin descargar todavía".to_string(),
    }
}

struct Source {
    url: &'static str,
    /// Subcarpetas permitidas (vacío = todas) y filtro de nombre de archivo.
    dirs: &'static [&'static str],
    name_ok: fn(&str) -> bool,
}

fn any_name(_: &str) -> bool {
    true
}

fn windows_name(n: &str) -> bool {
    ["Win32.", "Win64.", "Document.", "Script.", "Archive."].iter().any(|p| n.starts_with(p))
}

const SOURCES: &[Source] = &[
    Source {
        url: "https://codeload.github.com/Yara-Rules/rules/tar.gz/refs/heads/master",
        dirs: &["malware", "maldocs", "webshells"],
        name_ok: any_name,
    },
    Source {
        url: "https://codeload.github.com/reversinglabs/reversinglabs-yara-rules/tar.gz/refs/heads/develop",
        dirs: &["backdoor", "downloader", "exploit", "infostealer", "ransomware", "rootkit", "trojan", "virus"],
        name_ok: windows_name,
    },
];

fn curl() -> Command {
    let mut c = Command::new("curl.exe");
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        c.creation_flags(clam::CREATE_NO_WINDOW);
    }
    c
}

fn gather(root: &Path, src: &Source, out: &mut Vec<PathBuf>) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let lower = name.to_lowercase();
            if !(lower.ends_with(".yar") || lower.ends_with(".yara")) || lower.contains("index") || !(src.name_ok)(&name) {
                continue;
            }
            if !src.dirs.is_empty() {
                let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().to_lowercase();
                if !src.dirs.iter().any(|d| rel.contains(&format!("{d}\\")) || rel.contains(&format!("{d}/"))) {
                    continue;
                }
            }
            if lower.contains("deprecated") {
                continue;
            }
            out.push(p);
        }
    }
}

/// Lee el archivo (tope de 25 MB) y lo revisa en memoria: evita mapear archivos en uso.
fn scan_ids(s: &mut Scanner, p: &Path) -> Result<Vec<String>, String> {
    let data = fs::read(p).map_err(|e| e.to_string())?;
    match s.scan(&data) {
        Ok(r) => Ok(r.matching_rules().map(|m| m.identifier().to_string()).collect()),
        Err(e) => Err(e.to_string()),
    }
}

static ERR_LOGGED: AtomicUsize = AtomicUsize::new(0);

/// Anota los primeros errores de análisis (para diagnóstico), sin llenar el registro.
fn note_err(p: &Path, e: &dyn std::fmt::Display) {
    if ERR_LOGGED.fetch_add(1, Ordering::Relaxed) < 5 {
        crate::applog(&format!("reglas: no se pudo revisar {} ({e})", p.display()));
    }
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// Descarga, filtra y compila las reglas. Bloquea (úsalo en un hilo). Devuelve un resumen.
pub fn rebuild_blocking(only_local: Option<&Path>) -> Result<String, String> {
    let work = dir().join("work");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    if let Some(local) = only_local {
        // Carpeta local con reglas (pruebas): se toma tal cual.
        gather(local, &Source { url: "", dirs: &[], name_ok: any_name }, &mut files);
    } else {
        let mut got = 0;
        for (i, s) in SOURCES.iter().enumerate() {
            let tgz = work.join(format!("s{i}.tar.gz"));
            let out = curl()
                .args(["-fsSL", "--connect-timeout", "5", "--max-time", "180", "-A", "Valkorguard", "-o"])
                .arg(&tgz)
                .arg(s.url)
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                continue;
            }
            let ex = work.join(format!("x{i}"));
            let _ = fs::create_dir_all(&ex);
            let mut c = Command::new("tar.exe");
            c.arg("-xzf").arg(&tgz).arg("-C").arg(&ex).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            #[cfg(windows)]
            {
                c.creation_flags(clam::CREATE_NO_WINDOW);
            }
            if c.status().map(|s| s.success()).unwrap_or(false) {
                gather(&ex, s, &mut files);
                got += 1;
            }
        }
        if got == 0 {
            let _ = fs::remove_dir_all(&work);
            return Err("sin conexión con las colecciones de reglas".into());
        }
    }
    // Reglas propias del usuario (opcional): C:\ProgramData\Valkorguard\yara\custom\*.yar
    gather(&dir().join("custom"), &Source { url: "", dirs: &[], name_ok: any_name }, &mut files);
    files.sort();
    let (bytes, rules, nfiles) = compile_files(&files).map_err(|e| {
        let _ = fs::remove_dir_all(&work);
        e
    })?;
    let tmp = dir().join("rules.tmp");
    fs::write(&tmp, scramble(&bytes)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, compiled_path()).map_err(|e| e.to_string())?;
    let when = chrono::Local::now().format("%d/%m/%Y").to_string();
    let summary = format!("{rules} reglas · actualizadas el {when}");
    let _ = fs::write(meta_path(), &summary);
    release_now();
    let _ = fs::remove_dir_all(&work);
    Ok(format!("{summary} ({nfiles} archivos)"))
}

/// Actualiza las reglas en segundo plano si faltan o tienen más de una semana.
pub fn refresh_async(force: bool) {
    if !force && available() && meta_age().map(|a| a < REFRESH_EVERY).unwrap_or(false) {
        return;
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = std::thread::Builder::new().name("yara-refresh".into()).spawn(move || {
        lower_priority();
        let t0 = Instant::now();
        match rebuild_blocking(None) {
            Ok(s) => crate::applog(&format!("reglas: {s} en {:.0} s", t0.elapsed().as_secs_f32())),
            Err(e) => crate::applog(&format!("reglas: no se pudieron actualizar ({e})")),
        }
        BUSY.store(false, Ordering::SeqCst);
    });
}


/// Herramienta de pruebas (`--yara-fp`): escanea carpetas y escribe todas las reglas que saltan.
pub fn fp_report(out: &Path, roots: &[PathBuf]) {
    let t0 = Instant::now();
    let no_cancel = AtomicBool::new(false);
    let files = collect_scannable(roots, &no_cancel, usize::MAX);
    let n = files.len();
    let hits: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let loaded = load();
    crate::applog(&format!("reglas: cargadas={} archivos={}", loaded.is_some(), n));
    if let Some(rules) = loaded {
        let idx = AtomicUsize::new(0);
        std::thread::scope(|sc| {
            for _ in 0..3 {
                sc.spawn(|| {
                    lower_priority();
                    let mut s = Scanner::new(&rules);
                    s.set_timeout(Duration::from_secs(10));
                    loop {
                        let i = idx.fetch_add(1, Ordering::Relaxed);
                        let Some(p) = files.get(i) else { break };
                        match scan_ids(&mut s, p) {
                            Ok(v) => {
                                for id in v {
                                    if let Ok(mut h) = hits.lock() {
                                        h.push(format!("{}\t{}", id, p.display()));
                                    }
                                }
                            }
                            Err(e) => note_err(p, &e),
                        }
                    }
                });
            }
        });
    }
    let mut h = hits.into_inner().unwrap_or_default();
    h.sort();
    let mut txt = format!("# archivos={} segundos={:.1} aciertos={}\n", n, t0.elapsed().as_secs_f32(), h.len());
    txt.push_str(&h.join("\n"));
    let _ = fs::write(out, txt);
}
