//! Generador de contraseñas seguras (Privacidad › Contraseñas filtradas).
//! Usa el CSPRNG del sistema (getrandom). Nada de lo generado se guarda ni se anota en registros.

use std::sync::OnceLock;

/// Lista larga de palabras de la EFF (7776 palabras, CC BY 3.0 US).
const EFF: &str = include_str!("../assets/eff_words.txt");

fn words() -> &'static [&'static str] {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| EFF.lines().map(str::trim).filter(|l| !l.is_empty()).collect())
}

/// Entero uniforme en 0..n por muestreo con rechazo (sin sesgo de módulo).
fn uniform(n: u64) -> Result<u64, String> {
    debug_assert!(n > 0);
    let limit = (u64::MAX / n) * n;
    loop {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|_| "No se pudo obtener aleatoriedad del sistema.".to_string())?;
        let v = u64::from_le_bytes(b);
        if v < limit {
            return Ok(v % n);
        }
    }
}

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Caracteres que se confunden entre sí.
const SIMILAR: &str = "il1Lo0O|`'\".,;:";

#[derive(Clone, Copy)]
pub struct PwOpts {
    pub len: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_similar: bool,
}

impl Default for PwOpts {
    fn default() -> Self {
        Self { len: 20, upper: true, lower: true, digits: true, symbols: true, avoid_similar: false }
    }
}

fn classes(o: &PwOpts) -> Vec<Vec<char>> {
    let mut out = Vec::new();
    for (on, set) in [(o.lower, LOWER), (o.upper, UPPER), (o.digits, DIGITS), (o.symbols, SYMBOLS)] {
        if on {
            let v: Vec<char> = set.chars().filter(|c| !(o.avoid_similar && SIMILAR.contains(*c))).collect();
            if !v.is_empty() {
                out.push(v);
            }
        }
    }
    out
}

/// Contraseña aleatoria que contiene al menos un carácter de cada tipo activado
/// (muestreo con rechazo: la distribución es uniforme sobre las contraseñas válidas).
pub fn password(o: &PwOpts) -> Result<String, String> {
    let cls = classes(o);
    if cls.is_empty() {
        return Err("Activa al menos un tipo de carácter.".into());
    }
    let pool: Vec<char> = cls.iter().flatten().copied().collect();
    let len = o.len.clamp(8, 64);
    loop {
        let mut s = Vec::with_capacity(len);
        for _ in 0..len {
            s.push(pool[uniform(pool.len() as u64)? as usize]);
        }
        if cls.iter().all(|c| s.iter().any(|ch| c.contains(ch))) {
            return Ok(s.into_iter().collect());
        }
    }
}

/// Bits de entropía: log2 del número de contraseñas válidas (inclusión-exclusión).
pub fn password_bits(o: &PwOpts) -> f64 {
    let cls = classes(o);
    if cls.is_empty() {
        return 0.0;
    }
    let pool: u64 = cls.iter().map(|c| c.len() as u64).sum();
    let len = o.len.clamp(8, 64) as i32;
    let k = cls.len();
    let mut valid = 0f64;
    for mask in 0..(1u32 << k) {
        let mut removed = 0u64;
        for (i, c) in cls.iter().enumerate() {
            if mask & (1 << i) != 0 {
                removed += c.len() as u64;
            }
        }
        let term = ((pool - removed) as f64).powi(len);
        if mask.count_ones() % 2 == 0 {
            valid += term;
        } else {
            valid -= term;
        }
    }
    if valid <= 1.0 { 0.0 } else { valid.log2() }
}

#[derive(Clone, Copy)]
pub struct PhraseOpts {
    pub words: usize,
    pub sep: char,
    pub capitalize: bool,
    pub add_digit: bool,
}

impl Default for PhraseOpts {
    fn default() -> Self {
        Self { words: 6, sep: '-', capitalize: false, add_digit: false }
    }
}

pub fn passphrase(o: &PhraseOpts) -> Result<String, String> {
    let w = words();
    let n = o.words.clamp(3, 12);
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        let mut s = w[uniform(w.len() as u64)? as usize].to_string();
        if o.capitalize {
            let mut c = s.chars();
            if let Some(f) = c.next() {
                s = f.to_uppercase().collect::<String>() + c.as_str();
            }
        }
        parts.push(s);
    }
    let mut out = parts.join(&o.sep.to_string());
    if o.add_digit {
        out.push(o.sep);
        out.push(char::from(b'0' + uniform(10)? as u8));
    }
    Ok(out)
}

pub fn passphrase_bits(o: &PhraseOpts) -> f64 {
    let n = o.words.clamp(3, 12) as f64;
    n * (words().len() as f64).log2() + if o.add_digit { 10f64.log2() } else { 0.0 }
}

pub fn strength_label(bits: f64) -> (&'static str, u8) {
    if bits < 40.0 {
        ("Débil", 0)
    } else if bits < 60.0 {
        ("Aceptable", 1)
    } else if bits < 80.0 {
        ("Fuerte", 2)
    } else {
        ("Muy fuerte", 3)
    }
}

// ---------- Portapapeles (Windows) ----------
#[cfg(windows)]
mod clip {
    use std::ffi::c_void;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(h: *mut c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn GetClipboardData(fmt: u32) -> *mut c_void;
        fn SetClipboardData(fmt: u32, h: *mut c_void) -> *mut c_void;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        fn GlobalLock(h: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h: *mut c_void) -> i32;
        fn GlobalFree(h: *mut c_void) -> *mut c_void;
    }
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    fn open() -> bool {
        for _ in 0..10 {
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    pub fn get() -> Option<String> {
        if !open() {
            return None;
        }
        let out = unsafe {
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                None
            } else {
                let p = GlobalLock(h) as *const u16;
                if p.is_null() {
                    None
                } else {
                    let mut n = 0usize;
                    while *p.add(n) != 0 && n < 4096 {
                        n += 1;
                    }
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
                    GlobalUnlock(h);
                    Some(s)
                }
            }
        };
        unsafe { CloseClipboard() };
        out
    }

    pub fn set(text: &str) -> bool {
        if !open() {
            return false;
        }
        let ok = unsafe {
            EmptyClipboard();
            let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
            let h = GlobalAlloc(GMEM_MOVEABLE, utf16.len() * 2);
            if h.is_null() {
                false
            } else {
                let p = GlobalLock(h) as *mut u16;
                if p.is_null() {
                    GlobalFree(h);
                    false
                } else {
                    std::ptr::copy_nonoverlapping(utf16.as_ptr(), p, utf16.len());
                    GlobalUnlock(h);
                    if SetClipboardData(CF_UNICODETEXT, h).is_null() {
                        GlobalFree(h);
                        false
                    } else {
                        true
                    }
                }
            }
        };
        unsafe { CloseClipboard() };
        ok
    }
}

pub fn clipboard_get() -> Option<String> {
    #[cfg(windows)]
    {
        clip::get()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn clipboard_set(text: &str) -> bool {
    #[cfg(windows)]
    {
        clip::set(text)
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        false
    }
}

/// Borra el portapapeles solo si todavía contiene `secret`.
pub fn clipboard_clear_if(secret: &str) -> bool {
    if clipboard_get().as_deref() == Some(secret) {
        clipboard_set("")
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bits_and_classes() {
        let o = PwOpts { len: 20, upper: false, lower: true, digits: false, symbols: false, avoid_similar: false };
        assert!((password_bits(&o) - 20.0 * 26f64.log2()).abs() < 1e-6);
        let p = password(&PwOpts::default()).unwrap();
        assert_eq!(p.chars().count(), 20);
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| SYMBOLS.contains(c)));
        let o = PwOpts { avoid_similar: true, len: 64, ..PwOpts::default() };
        let p = password(&o).unwrap();
        assert!(!p.chars().any(|c| SIMILAR.contains(c)));
        assert_eq!(words().len(), 7776);
        let ph = passphrase(&PhraseOpts::default()).unwrap();
        assert_eq!(ph.split('-').count(), 6);
    }
}

/// Frase de recuperación: `n` palabras de la lista de la EFF, separadas por espacios.
pub fn recovery_phrase(n: usize) -> Result<String, String> {
    let w = words();
    let mut out: Vec<&str> = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(w[uniform(w.len() as u64)? as usize]);
    }
    Ok(out.join(" "))
}
