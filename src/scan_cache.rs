//! Caché de archivos limpios (mtime + tamaño) ligada a la versión de las firmas.
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

fn cache_path() -> PathBuf {
    crate::clam::config_dir().join("scan-cache.txt")
}

fn db_id() -> String {
    let mut id = String::new();
    for name in ["daily.cld", "daily.cvd", "main.cvd", "main.cld", "bytecode.cvd"] {
        let p = crate::clam::db_dir().join(name);
        if let Ok(m) = p.metadata() {
            let secs = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            id.push_str(&format!("{name}:{secs}:{};", m.len()));
        }
    }
    id
}

struct Cache {
    db: String,
    map: HashMap<String, (u64, u64)>,
    dirty: bool,
}

static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

fn load() -> Cache {
    let db = db_id();
    let Ok(f) = File::open(cache_path()) else {
        return Cache { db, map: HashMap::new(), dirty: false };
    };
    let mut lines = BufReader::new(f).lines();
    let header = lines.next().and_then(|r| r.ok()).unwrap_or_default();
    if header.strip_prefix("DBID ") != Some(db.as_str()) {
        return Cache { db, map: HashMap::new(), dirty: false };
    }
    let mut map = HashMap::new();
    for line in lines.flatten() {
        let mut it = line.splitn(3, '\t');
        let Some(mt) = it.next().and_then(|s| s.parse().ok()) else { continue };
        let Some(sz) = it.next().and_then(|s| s.parse().ok()) else { continue };
        let Some(p) = it.next() else { continue };
        map.insert(p.to_string(), (mt, sz));
    }
    Cache { db, map, dirty: false }
}

fn guard() -> std::sync::MutexGuard<'static, Option<Cache>> {
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let current = db_id();
    match g.as_ref() {
        Some(c) if c.db == current => {}
        _ => *g = Some(load()),
    }
    g
}

pub fn invalidate() {
    let _ = fs::remove_file(cache_path());
    if let Ok(mut g) = CACHE.lock() {
        *g = None;
    }
}

pub fn mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn is_clean(path: &Path, len: u64, mtime: u64) -> bool {
    let key = path.to_string_lossy().to_string();
    let g = guard();
    let Some(c) = g.as_ref() else { return false };
    c.map.get(&key).is_some_and(|(m, s)| *m == mtime && *s == len)
}

pub fn remember_many(entries: &[(PathBuf, u64, u64)]) {
    if entries.is_empty() {
        return;
    }
    {
        let mut g = guard();
        let Some(c) = g.as_mut() else { return };
        for (p, len, mt) in entries {
            c.map.insert(p.to_string_lossy().into_owned(), (*mt, *len));
        }
        c.dirty = true;
    }
    persist();
}

fn persist() {
    let g = guard();
    let Some(c) = g.as_ref() else { return };
    if !c.dirty {
        return;
    }
    let _ = fs::create_dir_all(crate::clam::config_dir());
    let tmp = cache_path().with_extension("tmp");
    let Ok(mut f) = File::create(&tmp) else { return };
    if writeln!(f, "DBID {}", c.db).is_err() {
        return;
    }
    for (p, (mt, sz)) in &c.map {
        if writeln!(f, "{mt}\t{sz}\t{p}").is_err() {
            return;
        }
    }
    drop(f);
    let _ = fs::rename(&tmp, cache_path());
}

/// Marca como limpios los archivos de una lista, salvo los infectados.
pub fn commit_list(list: &Path, infected: &[String]) {
    let Ok(txt) = fs::read_to_string(list) else { return };
    let infected: Vec<String> = infected.iter().map(|s| s.replace('/', "\\").to_lowercase()).collect();
    let mut entries = Vec::new();
    for line in txt.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let key = line.replace('/', "\\").to_lowercase();
        if infected.iter().any(|i| i == &key || i.starts_with(&key) || key.starts_with(i)) {
            continue;
        }
        let p = PathBuf::from(line);
        if let Ok(m) = p.metadata() {
            if m.is_file() {
                entries.push((p, m.len(), mtime_secs(&m)));
            }
        }
    }
    remember_many(&entries);
}
