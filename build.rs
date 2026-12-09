//! Incrusta el ícono multi-tamaño y la información de versión en el .exe.
//! Se compila el .rc con windres y se enlaza el objeto directo (winres + GNU lo perdía al enlazar).
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").ok().as_deref() != Some("windows") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let icon = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("assets")
        .join("icon.ico");
    let icon_s = icon.display().to_string().replace('\\', "/");
    let rc = format!(
        r#"#include <winver.h>
1 ICON "{icon_s}"
1 VERSIONINFO
FILEVERSION 1,2,4,0
PRODUCTVERSION 1,2,4,0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "Valkorguard"
      VALUE "FileDescription", "Valkorguard 1.2.7 release 1"
      VALUE "FileVersion", "1.2.7.0"
      VALUE "InternalName", "Valkorguard"
      VALUE "OriginalFilename", "Valkorguard.exe"
      VALUE "ProductName", "Valkorguard 1.2.7 release 1"
      VALUE "ProductVersion", "1.2.7.0"
      VALUE "Comments", "Valkorguard 1.2.7 release 1"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );
    let rc_path = out.join("valkorguard.rc");
    std::fs::write(&rc_path, rc).unwrap();
    let obj = out.join("valkorguard-res.o");
    let windres = std::env::var("WINDRES").unwrap_or_else(|_| "windres".into());
    let status = Command::new(&windres)
        .arg("-O")
        .arg("coff")
        .arg("-i")
        .arg(&rc_path)
        .arg("-o")
        .arg(&obj)
        .status();
    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bins={}", obj.display());
        }
        other => {
            println!("cargo:warning=no se pudo incrustar el icono o la versión: {other:?}");
        }
    }
}
