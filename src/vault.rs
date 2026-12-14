//! Privacidad › Bodega de claves: base de datos KeePass KDBX4 (crate `keepass`, MIT), Argon2 + AES-256/ChaCha20.
//! El archivo queda en el perfil del usuario. La contraseña maestra se guarda en memoria solo mientras
//! la bodega está abierta y se borra (zeroize) al bloquear. Nunca se anota en registros.

use keepass::db::fields;
use keepass::{Database, DatabaseKey};
use std::path::PathBuf;
use zeroize::Zeroizing;
use argon2::{Config, ThreadMode, Variant, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

pub fn vault_path() -> PathBuf {
    // Solo para pruebas: VALKORGUARD_VAULT_DIR cambia la carpeta de la bodega.
    if let Some(d) = std::env::var_os("VALKORGUARD_VAULT_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d).join("Bodega.kdbx");
        }
    }
    let base = std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("Valkorguard").join("Bodega.kdbx")
}

pub fn exists() -> bool {
    vault_path().exists()
}

pub struct Vault {
    db: Database,
    key: DatabaseKey,
    master: Zeroizing<String>,
}

// ---------------------------------------------------------------- frase de recuperación
// El archivo .kdbx sigue siendo un KeePass estándar (se abre con la contraseña maestra en KeePassXC).
// Junto a él se guarda «Bodega.recovery»: la contraseña maestra cifrada con una clave derivada de la
// frase de recuperación (Argon2id, 64 MiB) y ChaCha20-Poly1305. La frase nunca se guarda.

const RMAGIC: &[u8; 4] = b"VGR1";
const R_MEM_KIB: u32 = 65536;
const R_TIME: u32 = 3;
const R_LANES: u32 = 1;
const PHRASE_WORDS: usize = 7;

pub fn recovery_path() -> PathBuf {
    vault_path().with_file_name("Bodega.recovery")
}

pub fn has_recovery() -> bool {
    recovery_path().exists()
}

/// Minúsculas y un solo espacio entre palabras (también acepta guiones y comas).
pub fn normalize_phrase(p: &str) -> Zeroizing<String> {
    let lower = p.to_lowercase();
    let words: Vec<&str> = lower.split(|c: char| c.is_whitespace() || c == '-' || c == ',').filter(|w| !w.is_empty()).collect();
    Zeroizing::new(words.join(" "))
}

pub fn new_phrase() -> Result<Zeroizing<String>, String> {
    crate::pwgen::recovery_phrase(PHRASE_WORDS).map(Zeroizing::new)
}

fn derive(phrase: &str, salt: &[u8], mem: u32, time: u32, lanes: u32) -> Result<Zeroizing<Vec<u8>>, String> {
    let cfg = Config {
        variant: Variant::Argon2id,
        version: Version::Version13,
        mem_cost: mem,
        time_cost: time,
        lanes,
        thread_mode: ThreadMode::Sequential,
        secret: &[],
        ad: &[],
        hash_length: 32,
    };
    argon2::hash_raw(phrase.as_bytes(), salt, &cfg).map(Zeroizing::new).map_err(|_| "No se pudo derivar la clave de recuperación.".to_string())
}

fn write_recovery(master: &str, phrase: &str) -> Result<(), String> {
    let phrase = normalize_phrase(phrase);
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|_| "No se pudo obtener aleatoriedad del sistema.".to_string())?;
    getrandom::fill(&mut nonce).map_err(|_| "No se pudo obtener aleatoriedad del sistema.".to_string())?;
    let mut header = Vec::with_capacity(48);
    header.extend_from_slice(RMAGIC);
    header.extend_from_slice(&R_MEM_KIB.to_le_bytes());
    header.extend_from_slice(&R_TIME.to_le_bytes());
    header.extend_from_slice(&R_LANES.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let k = derive(&phrase, &salt, R_MEM_KIB, R_TIME, R_LANES)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: master.as_bytes(), aad: &header })
        .map_err(|_| "No se pudo cifrar la recuperación.".to_string())?;
    let mut out = header;
    out.extend_from_slice(&ct);
    let path = recovery_path();
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("recovery.tmp");
    std::fs::write(&tmp, &out).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn read_recovery(phrase: &str) -> Result<Zeroizing<String>, String> {
    let data = std::fs::read(recovery_path()).map_err(|_| "Esta bodega no tiene frase de recuperación.".to_string())?;
    if data.len() < 48 + 16 || &data[..4] != RMAGIC {
        return Err("El archivo de recuperación está dañado.".into());
    }
    let u = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let (mem, time, lanes) = (u(4), u(8), u(12));
    if mem > 1 << 20 || time > 20 || lanes == 0 || lanes > 8 {
        return Err("El archivo de recuperación no es válido.".into());
    }
    let salt = &data[16..32];
    let nonce = &data[32..44];
    let header = &data[..44];
    let ct = &data[44..];
    let phrase = normalize_phrase(phrase);
    let k = derive(&phrase, salt, mem, time, lanes)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: header })
        .map_err(|_| "Frase de recuperación incorrecta.".to_string())?;
    let pt = Zeroizing::new(pt);
    String::from_utf8(pt.to_vec()).map(Zeroizing::new).map_err(|_| "El archivo de recuperación está dañado.".to_string())
}

#[derive(Clone, Debug)]
pub struct EntryView {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
}

fn key_for(master: &str) -> DatabaseKey {
    DatabaseKey::new().with_password(master)
}

impl Vault {
    pub fn create(master: &str) -> Result<Vault, String> {
        if master.chars().count() < 8 {
            return Err("La contraseña maestra debe tener al menos 8 caracteres.".into());
        }
        let path = vault_path();
        if path.exists() {
            return Err("Ya existe una bodega.".into());
        }
        let mut db = Database::new();
        db.meta.database_name = Some("Bodega de claves de Valkorguard".into());
        let v = Vault { db, key: key_for(master), master: Zeroizing::new(master.to_string()) };
        v.save()?;
        Ok(v)
    }

    pub fn open(master: &str) -> Result<Vault, String> {
        let path = vault_path();
        let mut f = std::fs::File::open(&path).map_err(|_| "No se encontró la bodega.".to_string())?;
        match Database::open(&mut f, key_for(master)) {
            Ok(db) => Ok(Vault { db, key: key_for(master), master: Zeroizing::new(master.to_string()) }),
            Err(e) => {
                let msg = e.to_string().to_lowercase();
                if msg.contains("key") || msg.contains("hmac") || msg.contains("decrypt") {
                    Err("Contraseña maestra incorrecta.".into())
                } else {
                    Err("No se pudo abrir la bodega: el archivo está dañado o no es compatible.".into())
                }
            }
        }
    }

    pub fn save(&self) -> Result<(), String> {
        let path = vault_path();
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("kdbx.tmp");
        {
            let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
            self.db.save(&mut f, self.key.clone()).map_err(|e| format!("No se pudo guardar la bodega: {e}"))?;
            let _ = f.sync_all();
        }
        // Copia de seguridad anterior y reemplazo atómico.
        if path.exists() {
            let bak = path.with_extension("kdbx.bak");
            let _ = std::fs::copy(&path, &bak);
        }
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
    }

    /// Guarda (o reemplaza) la frase de recuperación de esta bodega.
    pub fn set_recovery(&self, phrase: &str) -> Result<(), String> {
        if normalize_phrase(phrase).split(' ').count() < 6 {
            return Err("La frase de recuperación debe tener al menos 6 palabras.".into());
        }
        write_recovery(&self.master, phrase)
    }

    /// Abre la bodega con la frase de recuperación.
    pub fn open_with_phrase(phrase: &str) -> Result<Vault, String> {
        let master = read_recovery(phrase)?;
        Vault::open(&master)
    }

    /// Con la frase de recuperación: abre, fija una contraseña maestra nueva y mantiene válida la misma frase.
    pub fn reset_master(phrase: &str, new_master: &str) -> Result<Vault, String> {
        if new_master.chars().count() < 8 {
            return Err("La contraseña maestra debe tener al menos 8 caracteres.".into());
        }
        let mut v = Vault::open_with_phrase(phrase)?;
        v.master = Zeroizing::new(new_master.to_string());
        v.key = key_for(new_master);
        v.save()?;
        v.set_recovery(phrase)?;
        Ok(v)
    }

    /// Cambia la contraseña maestra. Si hay recuperación, se genera una frase nueva (la anterior deja de valer)
    /// y se devuelve para mostrarla una vez.
    pub fn change_master(&mut self, new_master: &str) -> Result<Option<Zeroizing<String>>, String> {
        if new_master.chars().count() < 8 {
            return Err("La contraseña maestra debe tener al menos 8 caracteres.".into());
        }
        let had = has_recovery();
        self.master = Zeroizing::new(new_master.to_string());
        self.key = key_for(new_master);
        self.save()?;
        if had {
            let ph = new_phrase()?;
            write_recovery(&self.master, &ph)?;
            return Ok(Some(ph));
        }
        Ok(None)
    }

    pub fn entries(&self) -> Vec<EntryView> {
        let mut v: Vec<EntryView> = self
            .db
            .iter_all_entries()
            .map(|e| EntryView {
                id: e.id().uuid().to_string(),
                title: e.get(fields::TITLE).unwrap_or("").to_string(),
                username: e.get(fields::USERNAME).unwrap_or("").to_string(),
                url: e.get(fields::URL).unwrap_or("").to_string(),
            })
            .collect();
        v.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
        v
    }

    fn find(&self, id: &str) -> Option<keepass::db::EntryId> {
        self.db.iter_all_entries().find(|e| e.id().uuid().to_string() == id).map(|e| e.id())
    }

    /// Devuelve (título, usuario, contraseña, url, notas). La contraseña va en Zeroizing.
    pub fn get(&self, id: &str) -> Option<(String, String, Zeroizing<String>, String, String)> {
        let eid = self.find(id)?;
        let e = self.db.entry(eid)?;
        Some((
            e.get(fields::TITLE).unwrap_or("").to_string(),
            e.get(fields::USERNAME).unwrap_or("").to_string(),
            Zeroizing::new(e.get(fields::PASSWORD).unwrap_or("").to_string()),
            e.get(fields::URL).unwrap_or("").to_string(),
            e.get(fields::NOTES).unwrap_or("").to_string(),
        ))
    }

    pub fn password(&self, id: &str) -> Option<Zeroizing<String>> {
        self.get(id).map(|g| g.2)
    }

    pub fn upsert(&mut self, id: Option<&str>, title: &str, user: &str, password: &str, url: &str, notes: &str) -> Result<String, String> {
        let eid = match id {
            Some(id) => self.find(id).ok_or_else(|| "No se encontró la entrada.".to_string())?,
            None => self.db.root_mut().add_entry().id(),
        };
        {
            let mut e = self.db.entry_mut(eid).ok_or_else(|| "No se encontró la entrada.".to_string())?;
            e.set_unprotected(fields::TITLE, title);
            e.set_unprotected(fields::USERNAME, user);
            e.set_protected(fields::PASSWORD, password);
            e.set_unprotected(fields::URL, url);
            e.set_unprotected(fields::NOTES, notes);
        }
        self.save()?;
        Ok(eid.uuid().to_string())
    }

    pub fn delete(&mut self, id: &str) -> Result<(), String> {
        let eid = self.find(id).ok_or_else(|| "No se encontró la entrada.".to_string())?;
        if let Some(e) = self.db.entry_mut(eid) {
            e.remove();
        }
        self.save()
    }

    /// Copia de seguridad del archivo cifrado en la ruta elegida.
    pub fn export(&self, dest: &PathBuf) -> Result<(), String> {
        self.save()?;
        std::fs::copy(vault_path(), dest).map(|_| ()).map_err(|e| format!("No se pudo copiar la bodega: {e}"))
    }
}

/// Mueve la bodega (y su archivo de recuperación) a copias «.bak-<fecha>» en la misma carpeta, sin borrarlas.
/// Devuelve la carpeta y el nombre de la copia principal para avisar al usuario.
pub fn archive() -> Result<(PathBuf, String), String> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let kdbx = vault_path();
    let dir = kdbx.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let mut main_name = String::new();
    for (src, label) in [
        (kdbx.clone(), "Bodega.kdbx"),
        (recovery_path(), "Bodega.recovery"),
        (kdbx.with_extension("kdbx.bak"), "Bodega.kdbx.copia"),
    ] {
        if src.exists() {
            let name = format!("{label}.bak-{stamp}");
            std::fs::rename(&src, dir.join(&name)).map_err(|e| format!("No se pudo mover {label}: {e}"))?;
            if label == "Bodega.kdbx" {
                main_name = name;
            }
        }
    }
    Ok((dir, main_name))
}
