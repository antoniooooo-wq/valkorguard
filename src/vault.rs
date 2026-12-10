//! Privacidad › Bodega de claves: base de datos KeePass KDBX4 (crate `keepass`, MIT), Argon2 + AES-256/ChaCha20.
//! El archivo queda en el perfil del usuario. La contraseña maestra se guarda en memoria solo mientras
//! la bodega está abierta y se borra (zeroize) al bloquear. Nunca se anota en registros.

use keepass::db::fields;
use keepass::{Database, DatabaseKey};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub fn vault_path() -> PathBuf {
    let base = std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("Valkorguard").join("Bodega.kdbx")
}

pub fn exists() -> bool {
    vault_path().exists()
}

pub struct Vault {
    db: Database,
    key: DatabaseKey,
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
        let v = Vault { db, key: key_for(master) };
        v.save()?;
        Ok(v)
    }

    pub fn open(master: &str) -> Result<Vault, String> {
        let path = vault_path();
        let mut f = std::fs::File::open(&path).map_err(|_| "No se encontró la bodega.".to_string())?;
        match Database::open(&mut f, key_for(master)) {
            Ok(db) => Ok(Vault { db, key: key_for(master) }),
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

    pub fn change_master(&mut self, new_master: &str) -> Result<(), String> {
        if new_master.chars().count() < 8 {
            return Err("La contraseña maestra debe tener al menos 8 caracteres.".into());
        }
        self.key = key_for(new_master);
        self.save()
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
