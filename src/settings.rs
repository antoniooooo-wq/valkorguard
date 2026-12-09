//! Settings stored in C:\ProgramData\Valkorguard\config\valkorguard.json.
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryMode {
    /// clamd always running.
    Normal,
    /// Start clamd on the first file event; stop after N idle minutes. Default.
    Ahorro,
    /// No clamd. On-demand clamscan.exe only for new files in Downloads.
    Liviano,
}

impl Default for MemoryMode {
    fn default() -> Self {
        Self::Ahorro
    }
}

impl MemoryMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Ahorro => "Ahorro",
            Self::Liviano => "Liviano",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Normal => "Vigila todas tus carpetas protegidas y deja el motor cargado 10 minutos tras cada revisión. Usa más memoria.",
            Self::Ahorro => "Vigila tus carpetas protegidas y libera la memoria pocos minutos después de revisar. Recomendado.",
            Self::Liviano => "Solo vigila Descargas. El uso de memoria más bajo.",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// Optional override for the ClamAV install directory.
    #[serde(default)]
    pub clamav_dir: Option<String>,
    #[serde(default)]
    pub memory_mode: MemoryMode,
    /// Minutes before Ahorro stops clamd. Default 3.
    #[serde(default = "default_idle")]
    pub idle_stop_minutes: u32,
    /// Last changelog version the user has dismissed.
    #[serde(default)]
    pub last_seen_version: String,
    /// Start Valkorguard with Windows (HKCU Run).
    #[serde(default = "default_true")]
    pub autostart: bool,
    /// Automatic signature update interval in hours (0 = off).
    #[serde(default = "default_update_hours")]
    pub auto_update_hours: u32,
    /// Carpetas vigiladas por el usuario. Vacío = carpetas por defecto.
    #[serde(default)]
    pub watch_folders: Vec<String>,
    /// 0 = protección activa; -1 = desactivada indefinidamente;
    /// -2 = desactivada hasta reiniciar; >0 = desactivada hasta ese instante (epoch s).
    #[serde(default)]
    pub protection_off_until: i64,
    /// Al detectar una amenaza: true = enviar a cuarentena automáticamente; false = solo avisar.
    #[serde(default = "default_true")]
    pub auto_quarantine: bool,
    /// Análisis programado (tarea de Windows).
    #[serde(default)]
    pub schedule: Schedule,
    /// Exclusiones: carpetas, archivos o extensiones (".ext") que no se analizan.
    #[serde(default)]
    pub exclusions: Vec<String>,
    /// Vigilar cambios masivos y señales de ransomware en las carpetas protegidas.
    #[serde(default = "default_true")]
    pub ransom_watch: bool,
    /// Apps permitidas en el Acceso controlado (copia local; Windows solo la muestra a administradores).
    #[serde(default)]
    pub cfa_allowed_apps: Vec<String>,
    /// Monitor de comportamiento activo.
    #[serde(default = "default_true")]
    pub behavior_watch: bool,
    /// Elementos permitidos por el usuario (no volver a avisar).
    #[serde(default)]
    pub behavior_allow: Vec<String>,
    /// Analizar automáticamente un USB al conectarlo.
    #[serde(default = "default_true")]
    pub usb_scan: bool,
    /// Preguntar antes de analizar el USB (si usb_scan está activo).
    #[serde(default)]
    pub usb_ask: bool,
    /// Mostrar "Escanear con Valkorguard" en el menú del clic derecho.
    #[serde(default = "default_true")]
    pub context_menu: bool,
    /// Aviso discreto cuando una descarga (programa o comprimido) resulta limpia.
    #[serde(default = "default_true")]
    pub download_toast: bool,
    /// Bloqueo de anuncios/rastreadores vía archivo hosts.
    #[serde(default)]
    pub adblock_on: bool,
    /// Categorías extra de StevenBlack (fakenews, gambling, social, porn).
    #[serde(default)]
    pub adblock_extras: Vec<String>,
    /// Dominios permitidos (no se bloquean).
    #[serde(default)]
    pub adblock_allow: Vec<String>,
    /// Activar modo juego automáticamente en pantalla completa.
    #[serde(default = "default_true")]
    pub game_mode_auto: bool,
    /// Protección en tiempo real encendida (interruptor de Inicio).
    #[serde(default = "default_true")]
    pub realtime_on: bool,
    /// Modo juego: silenciar avisos.
    #[serde(default = "default_true")]
    pub game_silence: bool,
    /// Modo juego: posponer análisis.
    #[serde(default = "default_true")]
    pub game_postpone: bool,
    /// Modo juego: bajar la prioridad de Valkorguard.
    #[serde(default = "default_true")]
    pub game_lower_prio: bool,
    /// Modo juego: plan de energía de alto rendimiento (se restaura al terminar).
    #[serde(default)]
    pub game_power: bool,
    /// Modo juego: detener el motor de análisis para liberar memoria.
    #[serde(default = "default_true")]
    pub game_free_ram: bool,
    /// Incluir videos, audio y fotos en el análisis rápido y en el de USB (el profundo siempre los incluye).
    #[serde(default)]
    pub include_media: bool,
    /// Revisión adicional con reglas y lista de malware conocido (segundo motor).
    #[serde(default = "default_true")]
    pub extra_engine: bool,
    /// Clave gratuita de abuse.ch para la lista de malware conocido (opcional).
    #[serde(default)]
    pub bazaar_key: String,
    /// Clave de pago de Have I Been Pwned (opcional; segunda opción para comprobar correos).
    #[serde(default)]
    pub hibp_key: String,
    /// Revisar la red cada 30 minutos (apagado por defecto).
    #[serde(default)]
    pub net_auto: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Freq {
    Daily,
    Days,
    Weekly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Schedule {
    pub enabled: bool,
    pub freq: Freq,
    /// Lunes..Domingo para "Días de la semana".
    pub days: [bool; 7],
    /// 0 = lunes … 6 = domingo para "Semanal".
    pub weekday: u8,
    pub hour: u8,
    pub minute: u8,
    pub deep: bool,
    /// Si el PC estaba apagado a esa hora, analizar al encender.
    pub catch_up: bool,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            enabled: true,
            freq: Freq::Daily,
            days: [true, true, true, true, true, false, false],
            weekday: 0,
            hour: 9,
            minute: 0,
            deep: false,
            catch_up: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_update_hours() -> u32 {
    24
}

fn default_idle() -> u32 {
    3
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            clamav_dir: None,
            memory_mode: MemoryMode::Ahorro,
            idle_stop_minutes: 3,
            last_seen_version: String::new(),
            autostart: true,
            auto_update_hours: 24,
            watch_folders: Vec::new(),
            protection_off_until: 0,
            auto_quarantine: true,
            schedule: Schedule::default(),
            exclusions: Vec::new(),
            ransom_watch: true,
            cfa_allowed_apps: Vec::new(),
            behavior_watch: true,
            behavior_allow: Vec::new(),
            usb_scan: true,
            usb_ask: false,
            context_menu: true,
            download_toast: true,
            adblock_on: false,
            adblock_extras: Vec::new(),
            adblock_allow: Vec::new(),
            game_mode_auto: true,
            realtime_on: true,
            game_silence: true,
            game_postpone: true,
            game_lower_prio: true,
            game_power: false,
            game_free_ram: true,
            include_media: false,
            extra_engine: true,
            bazaar_key: String::new(),
            hibp_key: String::new(),
            net_auto: false,
        }
    }
}

pub fn settings_path() -> PathBuf {
    crate::clam::config_dir().join("valkorguard.json")
}

static SAVE_LOCK: Mutex<()> = Mutex::new(());

/// Ajustes ya leídos: se vuelve a leer el archivo solo si cambió (fecha o tamaño). La interfaz pide los
/// ajustes muchas veces por segundo y antes cada pedido leía y analizaba el JSON.
type SettingsCache = Option<(std::time::SystemTime, u64, Settings)>;
static CACHE: Mutex<SettingsCache> = Mutex::new(None);

fn load_inner() -> Settings {
    let path = settings_path();
    let meta = fs::metadata(&path).ok();
    let stamp = meta.as_ref().and_then(|m| m.modified().ok()).map(|t| (t, meta.as_ref().map(|m| m.len()).unwrap_or(0)));
    if let Some((mt, len)) = stamp {
        if let Ok(c) = CACHE.lock() {
            if let Some((cmt, clen, s)) = c.as_ref() {
                if *cmt == mt && *clen == len {
                    return s.clone();
                }
            }
        }
    }
    if let Ok(txt) = fs::read_to_string(&path) {
        if let Ok(s) = serde_json::from_str::<Settings>(&txt) {
            let mut s = s;
            if s.idle_stop_minutes == 0 || s.idle_stop_minutes == 10 {
                s.idle_stop_minutes = 3;
            }
            crate::exclusions::set(&s.exclusions);
            if let Some((mt, len)) = stamp {
                if let Ok(mut c) = CACHE.lock() {
                    *c = Some((mt, len, s.clone()));
                }
            }
            return s;
        }
    }
    Settings::default()
}

fn save_inner(settings: &Settings) -> Result<(), String> {
    let _ = fs::create_dir_all(crate::clam::config_dir());
    crate::exclusions::set(&settings.exclusions);
    let txt = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    fs::write(settings_path(), txt).map_err(|e| format!("No se pudo guardar ajustes: {e}"))
}

pub fn load() -> Settings {
    let _g = SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let s = load_inner();
    if !settings_path().is_file() {
        let _ = save_inner(&s);
    }
    s
}

pub fn save(settings: &Settings) -> Result<(), String> {
    let _g = SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    save_inner(settings)
}

/// Carga, modifica y guarda bajo el mismo bloqueo (evita que otra pantalla pise un cambio reciente).
pub fn patch<F: FnOnce(&mut Settings)>(f: F) -> Result<(), String> {
    let _g = SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = load_inner();
    f(&mut s);
    save_inner(&s)
}

pub fn downloads_dir() -> Option<PathBuf> {
    user_profile().map(|p| p.join("Downloads")).filter(|p| p.is_dir())
}

pub fn desktop_dir() -> Option<PathBuf> {
    user_profile().map(|p| p.join("Desktop")).filter(|p| p.is_dir())
}

pub fn documents_dir() -> Option<PathBuf> {
    user_profile()
        .map(|p| p.join("Documents"))
        .filter(|p| p.is_dir())
        .or_else(|| user_profile().map(|p| p.join("Documentos")).filter(|p| p.is_dir()))
}

pub fn temp_dir() -> PathBuf {
    long_path(&std::env::temp_dir())
}

/// Expande nombres cortos 8.3 (p. ej. PSICOL~1) al nombre completo.
pub fn long_path(p: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        extern "system" {
            fn GetLongPathNameW(short: *const u16, long: *mut u16, len: u32) -> u32;
        }
        let w: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 1024];
        let n = unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 && (n as usize) < buf.len() {
            buf.truncate(n as usize);
            return PathBuf::from(std::ffi::OsString::from_wide(&buf));
        }
    }
    p.to_path_buf()
}

/// Carpetas vigiladas efectivas: las del usuario o las por defecto del modo.
pub fn effective_watch_folders(s: &Settings) -> Vec<PathBuf> {
    if s.memory_mode == MemoryMode::Liviano {
        return watch_paths(MemoryMode::Liviano);
    }
    if s.watch_folders.is_empty() {
        watch_paths(s.memory_mode)
    } else {
        s.watch_folders.iter().map(PathBuf::from).collect()
    }
}

pub fn protection_enabled(s: &Settings) -> bool {
    match s.protection_off_until {
        0 => true,
        -1 | -2 => false,
        t => chrono::Local::now().timestamp() >= t,
    }
}

fn user_profile() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(PathBuf::from)
}

/// Folders to watch according to the memory mode.
pub fn watch_paths(mode: MemoryMode) -> Vec<PathBuf> {
    let mut out = Vec::new();
    match mode {
        MemoryMode::Liviano => {
            if let Some(d) = downloads_dir() {
                out.push(d);
            }
        }
        MemoryMode::Normal | MemoryMode::Ahorro => {
            for p in [downloads_dir(), desktop_dir(), documents_dir()] {
                if let Some(p) = p {
                    out.push(p);
                }
            }
            let tmp = temp_dir();
            if tmp.is_dir() {
                out.push(tmp);
            }
        }
    }
    out
}

pub fn is_ignored_watch_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let lower = s.to_lowercase();
    if lower.contains(r"\clamav-scan\cuarentena") || lower.contains(r"\clamav-scan\logs") {
        return true;
    }
    if lower.ends_with(".crdownload")
        || lower.ends_with(".tmp")
        || lower.ends_with(".part")
        || lower.ends_with(".download")
        || lower.ends_with(".quar")
    {
        return true;
    }
    false
}
