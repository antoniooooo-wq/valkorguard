# Valkorguard

Antivirus de escritorio para Windows, escrito en Rust (eframe/egui), con ClamAV como motor principal.

**Versión actual: v1.2.8 beta (en desarrollo)**

## Qué incluye

- Análisis rápido y profundo con ClamAV, y cuarentena de amenazas.
- Segundo motor con reglas YARA (`yara-x`), con reglas comunitarias que se actualizan cada semana.
- Consulta de hashes SHA-256 en MalwareBazaar para descargas y análisis desde el menú contextual.
- Protección en tiempo real, anti-ransomware, vigilancia de comportamiento y análisis de USB.
- Bloqueo de anuncios por DNS (AdGuard DNS), con respaldo y restauración del DNS anterior y modo compatibilidad con lista de hosts.
- Red Wi-Fi (a petición): dispositivos conectados, router (puertos y UPnP) y cambios de DNS.
- Contraseñas filtradas: Pwned Passwords por rangos (k-anonimato) y comprobación de correos con XposedOrNot (abierto, sin clave).
- Modo juego: menos avisos y menos recursos mientras juegas o presentas.
- Bandeja del sistema, pantalla de bienvenida y programas de inicio.

## Cómo compilar

Requisitos: Rust estable (toolchain `x86_64-pc-windows-gnu` con MinGW-w64, o MSVC).

```
cargo build --release
```

El ejecutable queda en `target/release/valkorguard.exe`. `install-update.ps1` lo copia a `C:\Program Files\Valkorguard` (pide permisos de administrador).

## Estructura

- `src/`: código de la aplicación.
- `assets/`: iconos e imágenes.
- `build.rs`: recursos de Windows (versión, icono).
- `THIRD_PARTY_LICENSES.md`: licencias de terceros.

## Notas

- La clave de MalwareBazaar (opcional) se configura en Ajustes y nunca se guarda en el repositorio.
- Proyecto en desarrollo: puede haber cambios sin aviso entre versiones.

