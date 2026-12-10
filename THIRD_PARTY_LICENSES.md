# Licencias de terceros

**Valkorguard v1.2.9 beta**

Este archivo recoge los componentes, datos y servicios de terceros que usa Valkorguard, con su licencia y la forma en que se incluyen. Es un aviso de atribución. El texto completo de cada licencia está en el repositorio de cada proyecto o en [crates.io](https://crates.io).

Valkorguard no declara en este repositorio una licencia propia. Las condiciones de cada componente de terceros siguen siendo las de su autor.

## ClamAV

ClamAV es el motor principal de análisis. Es un producto independiente, con licencia **GPLv2**, y debe instalarse por separado.

Valkorguard ejecuta `clamscan.exe`, `freshclam.exe` y, cuando corresponde, `clamd.exe` o `clamdscan.exe` como procesos aparte. También puede hablar con `clamd` por un socket TCP local. El código de ClamAV y de libclamav no forma parte de este programa.

- Sitio: [https://www.clamav.net](https://www.clamav.net)
- Si se redistribuye ClamAV, aplican su licencia GPLv2 y sus propios avisos.

ClamAV® es una marca de su titular. Su mención identifica el motor que Valkorguard utiliza.

## Bibliotecas de Rust

Las dependencias directas de la versión 1.2.9 son estas:

| Componente | Versión | Uso | Licencia |
| --- | --- | --- | --- |
| [eframe](https://github.com/emilk/egui) / egui | 0.32.3 | Interfaz gráfica | MIT OR Apache-2.0 |
| [egui-phosphor](https://github.com/amPerl/egui-phosphor) | 0.10.0 | Iconos de la interfaz | MIT OR Apache-2.0 |
| [rfd](https://github.com/PolyMeilex/rfd) | 0.15.4 | Diálogos de archivos | MIT |
| [serde](https://github.com/serde-rs/serde) | 1.0.230 | Serialización | MIT OR Apache-2.0 |
| [serde_json](https://github.com/serde-rs/json) | 1.0.157 | Configuración e índices en JSON | MIT OR Apache-2.0 |
| [chrono](https://github.com/chronotope/chrono) | 0.4.45 | Fechas y horas | MIT OR Apache-2.0 |
| [tray-icon](https://github.com/tauri-apps/tray-icon) | 0.21.3 | Icono de la bandeja | MIT OR Apache-2.0 |
| [tauri-winrt-notification](https://github.com/tauri-apps/winrt-notification) | 0.7.3 | Notificaciones de Windows | MIT OR Apache-2.0 |
| [uuid](https://github.com/uuid-rs/uuid) | 1.29.3 | Identificadores | Apache-2.0 OR MIT |
| [winreg](https://github.com/gentoo90/winreg-rs) | 0.55.0 | Registro de Windows | MIT |
| [notify](https://github.com/notify-rs/notify) | 6.1.1 | Vigilancia de archivos | CC0-1.0 |
| [yara-x](https://github.com/VirusTotal/yara-x) | 1.25.0 | Motor de reglas YARA, de VirusTotal | BSD-3-Clause |
| [sha2](https://github.com/RustCrypto/hashes) | 0.10.9 | Huellas SHA-256 | MIT OR Apache-2.0 |
| [getrandom](https://github.com/rust-random/getrandom) | 0.3.4 | Aleatoriedad del sistema | MIT OR Apache-2.0 |
| [flate2](https://github.com/rust-lang/flate2-rs) | 1.1.11 | Compresión | MIT OR Apache-2.0 |
| [keepass](https://github.com/sseemayer/keepass-rs) | 0.18.7 | Bodega de claves KDBX4 | MIT |
| [zeroize](https://github.com/RustCrypto/utils) | 1.9.2 | Borrado de secretos en memoria | Apache-2.0 OR MIT |
| [rust-argon2](https://github.com/sru-systems/rust-argon2) | 3.0.0 | Derivación de la frase de recuperación | MIT/Apache-2.0 |
| [chacha20poly1305](https://github.com/RustCrypto/AEADs) | 0.10.1 | Cifrado de la recuperación de la bodega | Apache-2.0 OR MIT |

`keepass` se usa bajo licencia MIT. Copyright (c) 2019 Stefan Seemayer.

Las dependencias transitivas conservan la licencia declarada por cada crate. El inventario está al final de este archivo.

Algunas de esas dependencias usan licencias distintas de MIT o Apache-2.0: Apache-2.0, BSD-2-Clause, BSD-3-Clause, BSL-1.0, CC0-1.0, ISC, Unicode-3.0, Unlicense, Zlib, SIL Open Font License 1.1 y Ubuntu Font Licence 1.0.

## Iconos y tipografías

- **Phosphor Icons**, incluidas mediante `egui-phosphor`, tienen licencia MIT. [https://phosphoricons.com](https://phosphoricons.com)
- **Hack**, tipografía incluida con egui: MIT. Copyright 2018 Source Foundry Authors. Incluye trabajo de DejaVu, de dominio público, y de Bitstream Vera Sans Mono, Copyright 2003 Bitstream Inc., bajo la licencia Bitstream Vera.
- **Ubuntu Light**, incluida con egui: Ubuntu Font Licence 1.0.
- **Noto Emoji**, incluida con egui: SIL Open Font License 1.1.
- **Emoji Icon Font**: MIT. Copyright (c) 2014 John Slegers.

## Detección adicional

- **YARA-X** se enlaza como crate, con licencia BSD-3-Clause. [https://github.com/VirusTotal/yara-x](https://github.com/VirusTotal/yara-x)
- **Yara-Rules/rules**: licencia GPL-2.0. Los archivos de reglas se descargan en tiempo de ejecución, se filtran y se compilan en el equipo. No van dentro del ejecutable. [https://github.com/Yara-Rules/rules](https://github.com/Yara-Rules/rules)
- **ReversingLabs YARA rules**: licencia MIT, Copyright (c) 2020 ReversingLabs. También se descargan en tiempo de ejecución. [https://github.com/reversinglabs/reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules)
- **MalwareBazaar** (abuse.ch): datos de huellas bajo CC0. La consulta usa la clave gratuita de abuse.ch que configura cada usuario, y la exportación diaria se guarda en el equipo. [https://bazaar.abuse.ch](https://bazaar.abuse.ch)

## Datos incluidos en la aplicación

- **Fabricantes de direcciones MAC** (`assets/oui.txt`): asignaciones públicas de la IEEE Registration Authority, en el formato recortado que publica el proyecto Wireshark (`manuf`, [https://www.wireshark.org](https://www.wireshark.org)). Se incluye el prefijo y el nombre del fabricante.
- **EFF Long Wordlist** (`assets/eff_words.txt`): lista de 7776 palabras para frases de contraseña y para la frase de recuperación. Licencia **CC BY 3.0 US**. © Electronic Frontier Foundation. [https://www.eff.org/dice](https://www.eff.org/dice)
- **Lista corta de redes sociales** (`src/social_domains.txt`): dominios usados por el bloqueo de anuncios cuando se activa esa categoría.

## Servicios y listas descargadas

- **Have I Been Pwned, Pwned Passwords**: consulta por rangos. Solo se envían 5 caracteres de la huella SHA-1. [https://haveibeenpwned.com/API/v3#PwnedPasswords](https://haveibeenpwned.com/API/v3#PwnedPasswords)
- **Have I Been Pwned, correos**: comprobación opcional, con una clave propia del usuario.
- **XposedOrNot**: servicio abierto de filtraciones, usado para comprobar correos. Solo se envía el correo que se escribe. [https://xposedornot.com](https://xposedornot.com)
- **DB-IP IP to Country Lite** y **DB-IP ASN Lite**: licencia **CC BY 4.0**. Se descargan desde db-ip.com y se actualizan cada mes. No forman parte del ejecutable. IP Geolocation by DB-IP. [https://db-ip.com](https://db-ip.com)
- **Feodo Tracker** (abuse.ch), **Spamhaus DROP** (The Spamhaus Project) y la lista de nodos de salida de Tor (The Tor Project): listas abiertas de IP, descargadas en tiempo de ejecución.
- **AdGuard DNS**: servidor usado por el bloqueo de anuncios, con la variante familiar para el contenido adulto. [https://adguard-dns.io](https://adguard-dns.io)
- **Lista de servidores de anuncios de Peter Lowe**: se descarga en tiempo de ejecución para el modo de compatibilidad del bloqueo. [https://pgl.yoyo.org/adservers](https://pgl.yoyo.org/adservers/)
- **StevenBlack/hosts**: las categorías de noticias falsas y apuestas se descargan en tiempo de ejecución. [https://github.com/StevenBlack/hosts](https://github.com/StevenBlack/hosts)

## Componentes de Windows

La protección anti-ransomware usa el Acceso controlado a carpetas de Windows Defender, junto con la vigilancia propia de Valkorguard. El bloqueo de direcciones IP usa el Firewall de Windows. Esas funciones pertenecen a Microsoft Windows.

## Textos de licencia

Cuando una licencia pide conservar el aviso de copyright y el texto de permiso, ese texto se puede leer en el repositorio de cada componente:

- MIT y Apache-2.0: repositorio de cada crate, o su página en crates.io.
- BSD-3-Clause: [YARA-X](https://github.com/VirusTotal/yara-x).
- CC BY 3.0 US: [https://creativecommons.org/licenses/by/3.0/us/](https://creativecommons.org/licenses/by/3.0/us/)
- CC BY 4.0: [https://creativecommons.org/licenses/by/4.0/](https://creativecommons.org/licenses/by/4.0/)
- GPL-2.0 y GPLv2: [https://www.gnu.org/licenses/old-licenses/gpl-2.0.html](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html)
- CC0-1.0: [https://creativecommons.org/publicdomain/zero/1.0/](https://creativecommons.org/publicdomain/zero/1.0/)

## Inventario de crates

Esta lista recoge los crates de `Cargo.lock` cuyo código estaba disponible al preparar este aviso, con la licencia declarada en cada crate. `Cargo.lock` también incluye crates de otras plataformas. Cada uno conserva la licencia de su autor.

| Crate | Versión | Licencia |
| --- | --- | --- |
| `epaint_default_fonts` | 0.32.3 | (MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `adler2` | 2.0.1 | 0BSD OR MIT OR Apache-2.0 |
| `ab_glyph` | 0.2.32 | Apache-2.0 |
| `ab_glyph_rasterizer` | 0.1.10 | Apache-2.0 |
| `accesskit_winit` | 0.27.0 | Apache-2.0 |
| `codespan-reporting` | 0.12.0 | Apache-2.0 |
| `gl_generator` | 0.14.0 | Apache-2.0 |
| `glutin` | 0.32.3 | Apache-2.0 |
| `glutin_egl_sys` | 0.7.1 | Apache-2.0 |
| `glutin_wgl_sys` | 0.6.1 | Apache-2.0 |
| `khronos_api` | 3.1.0 | Apache-2.0 |
| `owned_ttf_parser` | 0.25.1 | Apache-2.0 |
| `spirv` | 0.3.0+sdk-1.3.268.0 | Apache-2.0 |
| `winit` | 0.30.13 | Apache-2.0 |
| `zopfli` | 0.8.4 | Apache-2.0 |
| `fnv` | 1.0.7 | Apache-2.0 / MIT |
| `dpi` | 0.1.2 | Apache-2.0 AND MIT |
| `addr2line` | 0.26.1 | Apache-2.0 OR MIT |
| `autocfg` | 1.5.1 | Apache-2.0 OR MIT |
| `base16ct` | 1.0.0 | Apache-2.0 OR MIT |
| `base64ct` | 1.8.3 | Apache-2.0 OR MIT |
| `bit-set` | 0.8.0 | Apache-2.0 OR MIT |
| `bit-vec` | 0.8.0 | Apache-2.0 OR MIT |
| `chacha20` | 0.9.1 | Apache-2.0 OR MIT |
| `chacha20poly1305` | 0.10.1 | Apache-2.0 OR MIT |
| `cmov` | 0.5.4 | Apache-2.0 OR MIT |
| `const-oid` | 0.10.3 | Apache-2.0 OR MIT |
| `crypto-bigint` | 0.7.12 | Apache-2.0 OR MIT |
| `crypto-primes` | 0.7.2 | Apache-2.0 OR MIT |
| `ctutils` | 0.4.9 | Apache-2.0 OR MIT |
| `der` | 0.8.3 | Apache-2.0 OR MIT |
| `dsa` | 0.7.0 | Apache-2.0 OR MIT |
| `ecdsa` | 0.17.0 | Apache-2.0 OR MIT |
| `elliptic-curve` | 0.14.3 | Apache-2.0 OR MIT |
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT |
| `fastrand` | 2.5.0 | Apache-2.0 OR MIT |
| `idna_adapter` | 1.2.2 | Apache-2.0 OR MIT |
| `indexmap` | 2.14.2 | Apache-2.0 OR MIT |
| `intaglio` | 1.15.1 | Apache-2.0 OR MIT |
| `muda` | 0.17.2 | Apache-2.0 OR MIT |
| `nohash-hasher` | 0.2.0 | Apache-2.0 OR MIT |
| `object` | 0.39.1 | Apache-2.0 OR MIT |
| `p256` | 0.14.0 | Apache-2.0 OR MIT |
| `p384` | 0.14.0 | Apache-2.0 OR MIT |
| `pem-rfc7468` | 1.0.0 | Apache-2.0 OR MIT |
| `pin-project-lite` | 0.2.19 | Apache-2.0 OR MIT |
| `pkcs1` | 0.8.0 | Apache-2.0 OR MIT |
| `pkcs8` | 0.11.0 | Apache-2.0 OR MIT |
| `poly1305` | 0.8.0 | Apache-2.0 OR MIT |
| `primefield` | 0.14.0 | Apache-2.0 OR MIT |
| `primeorder` | 0.14.0 | Apache-2.0 OR MIT |
| `rfc6979` | 0.6.0 | Apache-2.0 OR MIT |
| `rustc-hash` | 2.1.4 | Apache-2.0 OR MIT |
| `sec1` | 0.8.1 | Apache-2.0 OR MIT |
| `secrecy` | 0.10.3 | Apache-2.0 OR MIT |
| `serdect` | 0.4.3 | Apache-2.0 OR MIT |
| `signature` | 3.0.0 | Apache-2.0 OR MIT |
| `simd_cesu8` | 1.2.1 | Apache-2.0 OR MIT |
| `spki` | 0.8.1 | Apache-2.0 OR MIT |
| `utf_types` | 1.0.0 | Apache-2.0 OR MIT |
| `utf8_iter` | 1.1.0 | Apache-2.0 OR MIT |
| `uuid` | 1.29.3 | Apache-2.0 OR MIT |
| `wnaf` | 0.14.1 | Apache-2.0 OR MIT |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT |
| `zeroize_derive` | 1.5.0 | Apache-2.0 OR MIT |
| `cranelift-assembler-x64` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-assembler-x64-meta` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-bforest` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-bitset` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen-meta` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen-shared` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-control` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-entity` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-frontend` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-isle` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-native` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `cranelift-srcgen` | 0.135.11 | Apache-2.0 WITH LLVM-exception |
| `pulley-interpreter` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `pulley-macros` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `regalloc2` | 0.15.4 | Apache-2.0 WITH LLVM-exception |
| `target-lexicon` | 0.13.6 | Apache-2.0 WITH LLVM-exception |
| `wasmtime` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-environ` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-component-util` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-core` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-cranelift` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-fiber` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-jit-debug` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-jit-icache-coherence` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-unwinder` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `wasmtime-internal-versioned-export-macros` | 48.0.11 | Apache-2.0 WITH LLVM-exception |
| `rustix` | 0.38.44 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasm-encoder` | 0.245.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasm-encoder` | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasmparser` | 0.245.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasmparser` | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasmprinter` | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustc-hash` | 1.1.0 | Apache-2.0/MIT |
| `zerocopy` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerocopy-derive` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `subtle` | 2.6.1 | BSD-3-Clause |
| `yara-x` | 1.25.0 | BSD-3-Clause |
| `yara-x-macros` | 1.25.0 | BSD-3-Clause |
| `yara-x-parser` | 1.25.0 | BSD-3-Clause |
| `yara-x-proto` | 1.25.0 | BSD-3-Clause |
| `moxcms` | 0.8.1 | BSD-3-Clause OR Apache-2.0 |
| `pxfm` | 0.1.30 | BSD-3-Clause OR Apache-2.0 |
| `clipboard-win` | 5.5.0 | BSL-1.0 |
| `error-code` | 3.4.0 | BSL-1.0 |
| `hexf-parse` | 0.2.1 | CC0-1.0 |
| `notify` | 6.1.1 | CC0-1.0 |
| `constant_time_eq` | 0.4.2 | CC0-1.0 OR MIT-0 OR Apache-2.0 |
| `constant_time_eq` | 0.6.2 | CC0-1.0 OR MIT-0 OR Apache-2.0 |
| `libloading` | 0.8.9 | ISC |
| `ascii_tree` | 0.1.1 | MIT |
| `bitvec` | 1.1.1 | MIT |
| `blake2b_simd` | 1.0.5 | MIT |
| `cfg_aliases` | 0.2.2 | MIT |
| `darling` | 0.24.1 | MIT |
| `darling_core` | 0.24.1 | MIT |
| `darling_macro` | 0.24.1 | MIT |
| `data-encoding` | 2.11.1 | MIT |
| `fax` | 0.2.7 | MIT |
| `funty` | 2.0.0 | MIT |
| `generic-array` | 0.14.7 | MIT |
| `globwalk` | 0.9.1 | MIT |
| `glutin-winit` | 0.5.0 | MIT |
| `keepass` | 0.18.7 | MIT |
| `libm` | 0.2.16 | MIT |
| `memoffset` | 0.9.1 | MIT |
| `nom` | 7.1.3 | MIT |
| `nom` | 8.0.0 | MIT |
| `ordered-float` | 4.6.0 | MIT |
| `protobuf` | 3.7.2 | MIT |
| `protobuf-codegen` | 3.7.2 | MIT |
| `protobuf-parse` | 3.7.2 | MIT |
| `protobuf-support` | 3.7.2 | MIT |
| `quick-xml` | 0.42.0 | MIT |
| `radium` | 0.7.0 | MIT |
| `rfd` | 0.15.4 | MIT |
| `simd-adler32` | 0.3.10 | MIT |
| `slab` | 0.4.12 | MIT |
| `strsim` | 0.11.1 | MIT |
| `strum` | 0.26.3 | MIT |
| `strum_macros` | 0.26.4 | MIT |
| `strum_macros` | 0.28.0 | MIT |
| `synstructure` | 0.13.2 | MIT |
| `synstructure` | 0.14.0 | MIT |
| `tap` | 1.0.1 | MIT |
| `tiff` | 0.11.3 | MIT |
| `tinyzip` | 0.4.0 | MIT |
| `tracing` | 0.1.44 | MIT |
| `tracing-attributes` | 0.1.31 | MIT |
| `tracing-core` | 0.1.36 | MIT |
| `which` | 4.4.2 | MIT |
| `winreg` | 0.55.0 | MIT |
| `wyz` | 0.5.1 | MIT |
| `xml-rs` | 0.8.29 | MIT |
| `zip` | 9.9.0 | MIT |
| `zmij` | 1.0.23 | MIT |
| `accesskit` | 0.19.0 | MIT OR Apache-2.0 |
| `accesskit_consumer` | 0.28.0 | MIT OR Apache-2.0 |
| `accesskit_windows` | 0.27.0 | MIT OR Apache-2.0 |
| `aead` | 0.5.2 | MIT OR Apache-2.0 |
| `aes` | 0.9.4 | MIT OR Apache-2.0 |
| `ahash` | 0.8.16 | MIT OR Apache-2.0 |
| `allocator-api2` | 0.2.22 | MIT OR Apache-2.0 |
| `annotate-snippets` | 0.12.18 | MIT OR Apache-2.0 |
| `anstyle` | 1.0.15 | MIT OR Apache-2.0 |
| `anyhow` | 1.0.105 | MIT OR Apache-2.0 |
| `arbitrary` | 1.5.0 | MIT OR Apache-2.0 |
| `arboard` | 3.7.0 | MIT OR Apache-2.0 |
| `arrayvec` | 0.7.9 | MIT OR Apache-2.0 |
| `ash` | 0.38.0+1.3.281 | MIT OR Apache-2.0 |
| `asn1-rs` | 0.7.2 | MIT OR Apache-2.0 |
| `asn1-rs-derive` | 0.6.0 | MIT OR Apache-2.0 |
| `async-trait` | 0.1.92 | MIT OR Apache-2.0 |
| `base64` | 0.22.1 | MIT OR Apache-2.0 |
| `base64` | 0.23.1 | MIT OR Apache-2.0 |
| `bitflags` | 2.13.2 | MIT OR Apache-2.0 |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 |
| `block-buffer` | 0.12.2 | MIT OR Apache-2.0 |
| `block-modes` | 0.9.1 | MIT OR Apache-2.0 |
| `block-padding` | 0.4.2 | MIT OR Apache-2.0 |
| `bstr` | 1.14.0 | MIT OR Apache-2.0 |
| `bumpalo` | 3.20.4 | MIT OR Apache-2.0 |
| `cbc` | 0.2.1 | MIT OR Apache-2.0 |
| `cc` | 1.13.0 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `chacha20` | 0.10.2 | MIT OR Apache-2.0 |
| `chrono` | 0.4.45 | MIT OR Apache-2.0 |
| `cipher` | 0.4.4 | MIT OR Apache-2.0 |
| `cipher` | 0.5.2 | MIT OR Apache-2.0 |
| `cobs` | 0.3.0 | MIT OR Apache-2.0 |
| `countme` | 3.0.1 | MIT OR Apache-2.0 |
| `cpp_demangle` | 0.5.1 | MIT OR Apache-2.0 |
| `cpubits` | 0.1.1 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.1 | MIT OR Apache-2.0 |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 |
| `crossbeam-channel` | 0.5.17 | MIT OR Apache-2.0 |
| `crossbeam-deque` | 0.8.8 | MIT OR Apache-2.0 |
| `crossbeam-epoch` | 0.9.21 | MIT OR Apache-2.0 |
| `crossbeam-utils` | 0.8.23 | MIT OR Apache-2.0 |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 |
| `daachorse` | 5.1.0 | MIT OR Apache-2.0 |
| `deranged` | 0.5.9 | MIT OR Apache-2.0 |
| `der-parser` | 10.0.0 | MIT OR Apache-2.0 |
| `digest` | 0.10.7 | MIT OR Apache-2.0 |
| `digest` | 0.11.3 | MIT OR Apache-2.0 |
| `displaydoc` | 0.2.7 | MIT OR Apache-2.0 |
| `document-features` | 0.2.12 | MIT OR Apache-2.0 |
| `ecolor` | 0.32.3 | MIT OR Apache-2.0 |
| `eframe` | 0.32.3 | MIT OR Apache-2.0 |
| `egui` | 0.32.3 | MIT OR Apache-2.0 |
| `egui_glow` | 0.32.3 | MIT OR Apache-2.0 |
| `egui-phosphor` | 0.10.0 | MIT OR Apache-2.0 |
| `egui-wgpu` | 0.32.3 | MIT OR Apache-2.0 |
| `egui-winit` | 0.32.3 | MIT OR Apache-2.0 |
| `either` | 1.19.0 | MIT OR Apache-2.0 |
| `emath` | 0.32.3 | MIT OR Apache-2.0 |
| `embedded-io` | 0.4.0 | MIT OR Apache-2.0 |
| `embedded-io` | 0.6.1 | MIT OR Apache-2.0 |
| `epaint` | 0.32.3 | MIT OR Apache-2.0 |
| `errno` | 0.3.15 | MIT OR Apache-2.0 |
| `fdeflate` | 0.3.7 | MIT OR Apache-2.0 |
| `find-msvc-tools` | 0.1.17 | MIT OR Apache-2.0 |
| `flate2` | 1.1.11 | MIT OR Apache-2.0 |
| `form_urlencoded` | 1.2.3 | MIT OR Apache-2.0 |
| `futures` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-channel` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-core` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-io` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-macro` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-sink` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-task` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-util` | 0.3.34 | MIT OR Apache-2.0 |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 |
| `getrandom` | 0.3.4 | MIT OR Apache-2.0 |
| `getrandom` | 0.4.4 | MIT OR Apache-2.0 |
| `gimli` | 0.33.0 | MIT OR Apache-2.0 |
| `gimli` | 0.34.0 | MIT OR Apache-2.0 |
| `gpu-alloc` | 0.6.2 | MIT OR Apache-2.0 |
| `gpu-allocator` | 0.27.0 | MIT OR Apache-2.0 |
| `gpu-alloc-types` | 0.3.1 | MIT OR Apache-2.0 |
| `gpu-descriptor` | 0.3.2 | MIT OR Apache-2.0 |
| `gpu-descriptor-types` | 0.2.0 | MIT OR Apache-2.0 |
| `half` | 2.7.1 | MIT OR Apache-2.0 |
| `hashbrown` | 0.14.5 | MIT OR Apache-2.0 |
| `hashbrown` | 0.15.5 | MIT OR Apache-2.0 |
| `hashbrown` | 0.16.1 | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 |
| `heck` | 0.5.0 | MIT OR Apache-2.0 |
| `hex` | 0.4.3 | MIT OR Apache-2.0 |
| `hex-literal` | 1.1.0 | MIT OR Apache-2.0 |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 |
| `home` | 0.5.12 | MIT OR Apache-2.0 |
| `hybrid-array` | 0.4.15 | MIT OR Apache-2.0 |
| `idna` | 1.1.0 | MIT OR Apache-2.0 |
| `image` | 0.25.10 | MIT OR Apache-2.0 |
| `inout` | 0.1.4 | MIT OR Apache-2.0 |
| `inout` | 0.2.6 | MIT OR Apache-2.0 |
| `inventory` | 0.3.25 | MIT OR Apache-2.0 |
| `ipnet` | 2.12.3 | MIT OR Apache-2.0 |
| `itertools` | 0.14.0 | MIT OR Apache-2.0 |
| `itertools` | 0.15.0 | MIT OR Apache-2.0 |
| `itoa` | 1.0.19 | MIT OR Apache-2.0 |
| `jobserver` | 0.1.35 | MIT OR Apache-2.0 |
| `keyboard-types` | 0.7.0 | MIT OR Apache-2.0 |
| `lazy_static` | 1.5.1 | MIT OR Apache-2.0 |
| `leb128fmt` | 0.1.0 | MIT OR Apache-2.0 |
| `libc` | 0.2.191 | MIT OR Apache-2.0 |
| `litrs` | 1.1.0 | MIT OR Apache-2.0 |
| `lock_api` | 0.4.14 | MIT OR Apache-2.0 |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `logos` | 0.16.2 | MIT OR Apache-2.0 |
| `logos-codegen` | 0.16.2 | MIT OR Apache-2.0 |
| `logos-derive` | 0.16.2 | MIT OR Apache-2.0 |
| `md2` | 0.11.0 | MIT OR Apache-2.0 |
| `md-5` | 0.11.0 | MIT OR Apache-2.0 |
| `memmap2` | 0.9.12 | MIT OR Apache-2.0 |
| `naga` | 25.0.1 | MIT OR Apache-2.0 |
| `num-bigint` | 0.4.8 | MIT OR Apache-2.0 |
| `num-conv` | 0.2.2 | MIT OR Apache-2.0 |
| `num-derive` | 0.5.1 | MIT OR Apache-2.0 |
| `num-integer` | 0.1.47 | MIT OR Apache-2.0 |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 |
| `oid-registry` | 0.8.1 | MIT OR Apache-2.0 |
| `once_cell` | 1.21.4 | MIT OR Apache-2.0 |
| `opaque-debug` | 0.3.1 | MIT OR Apache-2.0 |
| `parking_lot` | 0.12.5 | MIT OR Apache-2.0 |
| `parking_lot_core` | 0.9.12 | MIT OR Apache-2.0 |
| `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 |
| `pkg-config` | 0.3.34 | MIT OR Apache-2.0 |
| `png` | 0.18.1 | MIT OR Apache-2.0 |
| `postcard` | 1.2.0 | MIT OR Apache-2.0 |
| `powerfmt` | 0.2.1 | MIT OR Apache-2.0 |
| `presser` | 0.3.1 | MIT OR Apache-2.0 |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 |
| `profiling` | 1.0.18 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 |
| `rand_core` | 0.6.4 | MIT OR Apache-2.0 |
| `range-alloc` | 0.1.5 | MIT OR Apache-2.0 |
| `regex` | 1.13.2 | MIT OR Apache-2.0 |
| `regex-automata` | 0.4.19 | MIT OR Apache-2.0 |
| `regex-syntax` | 0.8.12 | MIT OR Apache-2.0 |
| `renderdoc-sys` | 1.1.0 | MIT OR Apache-2.0 |
| `rowan` | 0.17.0 | MIT OR Apache-2.0 |
| `roxmltree` | 0.21.2 | MIT OR Apache-2.0 |
| `rsa` | 0.10.0 | MIT OR Apache-2.0 |
| `rustc_version` | 0.4.1 | MIT OR Apache-2.0 |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 |
| `salsa20` | 0.11.0 | MIT OR Apache-2.0 |
| `scopeguard` | 1.2.0 | MIT OR Apache-2.0 |
| `semver` | 1.0.28 | MIT OR Apache-2.0 |
| `serde` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 |
| `sha1` | 0.11.0 | MIT OR Apache-2.0 |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 |
| `simdutf8` | 0.1.5 | MIT OR Apache-2.0 |
| `smallvec` | 1.16.6 | MIT OR Apache-2.0 |
| `smol_str` | 0.2.2 | MIT OR Apache-2.0 |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 |
| `static_assertions` | 1.1.0 | MIT OR Apache-2.0 |
| `syn` | 2.0.119 | MIT OR Apache-2.0 |
| `syn` | 3.0.10 | MIT OR Apache-2.0 |
| `tauri-winrt-notification` | 0.7.3 | MIT OR Apache-2.0 |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 |
| `text-size` | 1.1.1 | MIT OR Apache-2.0 |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror-impl` | 2.0.21 | MIT OR Apache-2.0 |
| `time` | 0.3.55 | MIT OR Apache-2.0 |
| `time-core` | 0.1.9 | MIT OR Apache-2.0 |
| `time-macros` | 0.2.32 | MIT OR Apache-2.0 |
| `tray-icon` | 0.21.3 | MIT OR Apache-2.0 |
| `ttf-parser` | 0.25.1 | MIT OR Apache-2.0 |
| `twofish` | 0.8.0 | MIT OR Apache-2.0 |
| `typed-path` | 0.13.0 | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `unicode-segmentation` | 1.14.0 | MIT OR Apache-2.0 |
| `unicode-width` | 0.2.3 | MIT OR Apache-2.0 |
| `universal-hash` | 0.5.1 | MIT OR Apache-2.0 |
| `url` | 2.5.9 | MIT OR Apache-2.0 |
| `webbrowser` | 1.2.8 | MIT OR Apache-2.0 |
| `web-time` | 1.1.0 | MIT OR Apache-2.0 |
| `weezl` | 0.1.12 | MIT OR Apache-2.0 |
| `wgpu` | 25.0.2 | MIT OR Apache-2.0 |
| `wgpu-core` | 25.0.2 | MIT OR Apache-2.0 |
| `wgpu-core-deps-windows-linux-android` | 25.0.0 | MIT OR Apache-2.0 |
| `wgpu-hal` | 25.0.2 | MIT OR Apache-2.0 |
| `wgpu-types` | 25.0.0 | MIT OR Apache-2.0 |
| `windows` | 0.58.0 | MIT OR Apache-2.0 |
| `windows` | 0.61.3 | MIT OR Apache-2.0 |
| `windows_x86_64_gnu` | 0.48.5 | MIT OR Apache-2.0 |
| `windows_x86_64_gnu` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_gnu` | 0.53.1 | MIT OR Apache-2.0 |
| `windows-collections` | 0.2.0 | MIT OR Apache-2.0 |
| `windows-core` | 0.58.0 | MIT OR Apache-2.0 |
| `windows-core` | 0.61.2 | MIT OR Apache-2.0 |
| `windows-future` | 0.2.1 | MIT OR Apache-2.0 |
| `windows-implement` | 0.58.0 | MIT OR Apache-2.0 |
| `windows-implement` | 0.60.2 | MIT OR Apache-2.0 |
| `windows-interface` | 0.58.0 | MIT OR Apache-2.0 |
| `windows-interface` | 0.59.3 | MIT OR Apache-2.0 |
| `windows-link` | 0.1.3 | MIT OR Apache-2.0 |
| `windows-link` | 0.2.1 | MIT OR Apache-2.0 |
| `windows-numerics` | 0.2.0 | MIT OR Apache-2.0 |
| `windows-result` | 0.2.0 | MIT OR Apache-2.0 |
| `windows-result` | 0.3.4 | MIT OR Apache-2.0 |
| `windows-strings` | 0.1.0 | MIT OR Apache-2.0 |
| `windows-strings` | 0.4.2 | MIT OR Apache-2.0 |
| `windows-sys` | 0.48.0 | MIT OR Apache-2.0 |
| `windows-sys` | 0.52.0 | MIT OR Apache-2.0 |
| `windows-sys` | 0.59.0 | MIT OR Apache-2.0 |
| `windows-sys` | 0.60.2 | MIT OR Apache-2.0 |
| `windows-sys` | 0.61.2 | MIT OR Apache-2.0 |
| `windows-targets` | 0.48.5 | MIT OR Apache-2.0 |
| `windows-targets` | 0.52.6 | MIT OR Apache-2.0 |
| `windows-targets` | 0.53.5 | MIT OR Apache-2.0 |
| `windows-threading` | 0.1.0 | MIT OR Apache-2.0 |
| `windows-version` | 0.1.7 | MIT OR Apache-2.0 |
| `x509-parser` | 0.18.1 | MIT OR Apache-2.0 |
| `yansi` | 1.0.1 | MIT OR Apache-2.0 |
| `cursor-icon` | 1.2.0 | MIT OR Apache-2.0 OR Zlib |
| `glow` | 0.16.0 | MIT OR Apache-2.0 OR Zlib |
| `raw-window-handle` | 0.6.2 | MIT OR Apache-2.0 OR Zlib |
| `zune-core` | 0.5.4 | MIT OR Apache-2.0 OR Zlib |
| `zune-jpeg` | 0.5.15 | MIT OR Apache-2.0 OR Zlib |
| `miniz_oxide` | 0.8.9 | MIT OR Zlib OR Apache-2.0 |
| `miniz_oxide` | 0.9.1 | MIT OR Zlib OR Apache-2.0 |
| `asn1-rs-impl` | 0.2.0 | MIT/Apache-2.0 |
| `ff` | 0.14.0 | MIT/Apache-2.0 |
| `filetime` | 0.2.30 | MIT/Apache-2.0 |
| `group` | 0.14.0 | MIT/Apache-2.0 |
| `id-arena` | 2.3.0 | MIT/Apache-2.0 |
| `ident_case` | 1.0.1 | MIT/Apache-2.0 |
| `khronos-egl` | 6.0.0 | MIT/Apache-2.0 |
| `minimal-lexical` | 0.2.1 | MIT/Apache-2.0 |
| `psl` | 2.1.276 | MIT/Apache-2.0 |
| `psl-types` | 2.0.11 | MIT/Apache-2.0 |
| `quick-error` | 2.0.1 | MIT/Apache-2.0 |
| `rust-argon2` | 3.0.0 | MIT/Apache-2.0 |
| `rustc-demangle` | 0.1.28 | MIT/Apache-2.0 |
| `rusticata-macros` | 4.1.0 | MIT/Apache-2.0 |
| `type-map` | 0.5.1 | MIT/Apache-2.0 |
| `version_check` | 0.9.5 | MIT/Apache-2.0 |
| `walrus` | 0.29.0 | MIT/Apache-2.0 |
| `walrus-macro` | 0.26.1 | MIT/Apache-2.0 |
| `winapi` | 0.3.9 | MIT/Apache-2.0 |
| `winapi-x86_64-pc-windows-gnu` | 0.4.0 | MIT/Apache-2.0 |
| `icu_collections` | 2.4.0 | Unicode-3.0 |
| `icu_locale_core` | 2.4.0 | Unicode-3.0 |
| `icu_normalizer` | 2.4.0 | Unicode-3.0 |
| `icu_normalizer_data` | 2.4.0 | Unicode-3.0 |
| `icu_properties` | 2.4.0 | Unicode-3.0 |
| `icu_properties_data` | 2.4.0 | Unicode-3.0 |
| `icu_provider` | 2.4.0 | Unicode-3.0 |
| `litemap` | 0.8.3 | Unicode-3.0 |
| `potential_utf` | 0.1.6 | Unicode-3.0 |
| `tinystr` | 0.8.5 | Unicode-3.0 |
| `writeable` | 0.6.4 | Unicode-3.0 |
| `yoke` | 0.8.4 | Unicode-3.0 |
| `yoke-derive` | 0.8.4 | Unicode-3.0 |
| `zerofrom` | 0.1.8 | Unicode-3.0 |
| `zerofrom-derive` | 0.1.8 | Unicode-3.0 |
| `zerotrie` | 0.2.5 | Unicode-3.0 |
| `zerovec` | 0.11.9 | Unicode-3.0 |
| `zerovec-derive` | 0.11.7 | Unicode-3.0 |
| `aho-corasick` | 1.1.5 | Unlicense OR MIT |
| `byteorder` | 1.5.1 | Unlicense OR MIT |
| `byteorder-lite` | 0.1.0 | Unlicense OR MIT |
| `globset` | 0.4.22 | Unlicense OR MIT |
| `ignore` | 0.4.35 | Unlicense OR MIT |
| `memchr` | 2.8.4 | Unlicense OR MIT |
| `termcolor` | 1.4.1 | Unlicense OR MIT |
| `winapi-util` | 0.1.11 | Unlicense OR MIT |
| `same-file` | 1.0.6 | Unlicense/MIT |
| `walkdir` | 2.5.1 | Unlicense/MIT |
| `foldhash` | 0.1.5 | Zlib |
| `foldhash` | 0.2.0 | Zlib |
| `zlib-rs` | 0.6.9 | Zlib |
| `bytemuck` | 1.25.2 | Zlib OR Apache-2.0 OR MIT |
| `bytemuck_derive` | 1.12.1 | Zlib OR Apache-2.0 OR MIT |
