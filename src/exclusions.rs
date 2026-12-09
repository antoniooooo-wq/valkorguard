//! Exclusiones: carpetas, archivos o extensiones que Valkorguard no analiza.
//! Formato de cada entrada: ruta de carpeta, ruta de archivo, o extensión (".ext" / "*.ext").
use std::path::Path;
use std::sync::RwLock;

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Folder(String),
    File(String),
    Ext(String),
}

static LIST: RwLock<Vec<Kind>> = RwLock::new(Vec::new());

fn norm(p: &str) -> String {
    let s = p.trim().trim_matches('"').replace('/', "\\").to_lowercase();
    s.trim_end_matches('\\').to_string()
}

pub fn parse(entry: &str) -> Option<Kind> {
    let e = entry.trim().trim_matches('"');
    if e.is_empty() {
        return None;
    }
    let ext = e.strip_prefix("*.").or_else(|| e.strip_prefix('.'));
    if let Some(x) = ext {
        if !x.is_empty() && !x.contains(['\\', '/', ':']) {
            return Some(Kind::Ext(x.to_lowercase()));
        }
    }
    let p = Path::new(e);
    if p.is_file() {
        Some(Kind::File(norm(e)))
    } else {
        // Carpetas que aún no existen también cuentan como carpeta.
        Some(Kind::Folder(norm(e)))
    }
}

/// Texto amable para la lista de Ajustes.
pub fn describe(entry: &str) -> (&'static str, String) {
    match parse(entry) {
        Some(Kind::Ext(x)) => ("Extensión", format!("Archivos .{x}")),
        Some(Kind::File(_)) => ("Archivo", entry.trim().to_string()),
        _ => ("Carpeta", entry.trim().to_string()),
    }
}

pub fn set(entries: &[String]) {
    let v: Vec<Kind> = entries.iter().filter_map(|e| parse(e)).collect();
    if let Ok(mut g) = LIST.write() {
        *g = v;
    }
}

pub fn is_excluded_str(path: &str) -> bool {
    let Ok(g) = LIST.read() else { return false };
    if g.is_empty() {
        return false;
    }
    let p = norm(path);
    g.iter().any(|k| match k {
        Kind::Folder(f) => p == *f || (p.starts_with(f.as_str()) && p[f.len()..].starts_with('\\')),
        Kind::File(f) => p == *f,
        Kind::Ext(x) => p
            .rsplit('\\')
            .next()
            .and_then(|n| n.rsplit_once('.'))
            .map(|(_, e)| e == x)
            .unwrap_or(false),
    })
}

pub fn is_excluded(path: &Path) -> bool {
    is_excluded_str(&path.to_string_lossy())
}

/// Regex POSIX sin distinción de mayúsculas para clamscan.
fn ci_regex(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphabetic() {
            out.push('[');
            out.push(c.to_ascii_uppercase());
            out.push(c.to_ascii_lowercase());
            out.push(']');
        } else if ".^$*+?()[]{}|\\".contains(c) {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

/// Argumentos --exclude/--exclude-dir para clamscan (así ni siquiera lee esos archivos).
pub fn clamscan_args() -> Vec<String> {
    let Ok(g) = LIST.read() else { return Vec::new() };
    let mut a = Vec::new();
    for k in g.iter() {
        match k {
            Kind::Folder(f) => a.push(format!("--exclude-dir=^{}$", ci_regex(f))),
            Kind::File(f) => a.push(format!("--exclude=^{}$", ci_regex(f))),
            Kind::Ext(x) => a.push(format!("--exclude=\\.{}$", ci_regex(x))),
        }
    }
    a
}

/// Directivas ExcludePath para clamd.conf (regex, una por línea).
pub fn clamd_exclude_lines() -> String {
    let Ok(g) = LIST.read() else { return String::new() };
    let mut out = String::new();
    for k in g.iter() {
        let re = match k {
            Kind::Folder(f) => format!("^{}", ci_regex(f)),
            Kind::File(f) => format!("^{}$", ci_regex(f)),
            Kind::Ext(x) => format!("\\.{}$", ci_regex(x)),
        };
        out.push_str(&format!("ExcludePath {re}\n"));
    }
    out
}
