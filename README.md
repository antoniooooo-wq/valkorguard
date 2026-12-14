<p align="center">
  <img src="assets/valkorguard.png" alt="Valkorguard" width="96">
</p>

<h1 align="center">Valkorguard</h1>

<p align="center">
  Antivirus de escritorio para Windows, escrito en Rust.<br>
  Escanea, aísla y elimina amenazas.
</p>

<p align="center">
  <strong>Versión actual: v1.2.10 beta</strong>
</p>

Valkorguard es una aplicación de escritorio para Windows, con interfaz en español. Usa **ClamAV** como motor principal y una segunda revisión con reglas **YARA**. Incluye protección en tiempo real, cuarentena, herramientas de privacidad y una bodega de claves cifrada en el propio equipo.

La interfaz está hecha con [eframe/egui](https://github.com/emilk/egui). El icono de la aplicación es un gatito que cambia según el estado: contento cuando todo está bien, asustado si hay una amenaza y triste si la protección está apagada.

## Descarga

La beta publicada está en [Releases](https://github.com/antoniooooo-wq/valkorguard/releases):

- [Valkorguard 1.2.9 beta](https://github.com/antoniooooo-wq/valkorguard/releases/tag/v1.2.9-beta)
- Ejecutable: [Valkorguard.exe](https://github.com/antoniooooo-wq/valkorguard/releases/download/v1.2.9-beta/Valkorguard.exe)

Windows puede mostrar un aviso de SmartScreen porque el ejecutable todavía no está firmado.

## Requisitos

- Windows 10 u 11.
- [ClamAV](https://www.clamav.net) instalado por separado. Valkorguard busca `clamscan.exe` y `freshclam.exe` en la instalación de ClamAV, en el PATH y en estas carpetas:
  - `C:\Program Files\ClamAV`
  - `C:\Program Files (x86)\ClamAV`
  - `C:\ClamAV`
- También puede usarse la variable `VALKORGUARD_CLAMAV` con la carpeta de ClamAV, o el valor `clamav_dir` en la configuración.

Valkorguard ejecuta el motor de ClamAV y su actualizador de firmas como procesos externos. ClamAV es un producto independiente, con licencia GPLv2.

## Instalación

1. Instala ClamAV y deja que descargue sus firmas.
2. Descarga `Valkorguard.exe`.
3. Cópialo a `C:\Program Files\Valkorguard`, o usa el script de instalación desde la carpeta del proyecto. El script pide permisos de administrador, copia el ejecutable, crea los accesos directos del escritorio y del menú Inicio, y vuelve a abrir la aplicación:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-update.ps1 "C:\ruta\a\Valkorguard.exe"
```

Los datos de la aplicación (configuración, firmas, registros y cuarentena) quedan en `C:\ProgramData\Valkorguard`.

## Qué incluye

### Análisis

- **Análisis rápido**: revisa las zonas de riesgo. Por defecto omite videos, audio y fotos grandes.
- **Análisis profundo**: recorre los discos y los archivos comprimidos, e incluye multimedia.
- Análisis de una carpeta, y de un archivo o carpeta desde el menú **Escanear con Valkorguard** del clic derecho. En Windows 11 ese comando está en **Mostrar más opciones**.
- Análisis programado: días, hora, tipo rápido o profundo, y recuperación del análisis si el PC estaba apagado.
- Informe con el resultado, las cifras y lo que se analizó.
- Los archivos de más de 2 GB se omiten. Si un archivo no se puede leer, queda como omitido y el análisis sigue.

### Detección

- Firmas de ClamAV, con actualización manual o automática (cada 6 horas, diaria o desactivada).
- Revisión adicional con reglas YARA (`yara-x`) sobre programas, scripts y documentos. Se aplica a los análisis, a las descargas, al menú contextual y al tiempo real. Las reglas comunitarias se descargan en el equipo y se actualizan como máximo una vez por semana.
- Consulta de huellas SHA-256 en [MalwareBazaar](https://bazaar.abuse.ch) para descargas y para el análisis desde el menú contextual. Con una clave gratuita de abuse.ch, configurada en Ajustes, la lista se actualiza cada día.

### Protección

- **Tiempo real**: vigila las carpetas elegidas y revisa archivos nuevos, modificados, copiados o renombrados, incluidas las descargas.
- **Anti-ransomware**: usa el Acceso controlado a carpetas de Windows Defender, con lista de carpetas protegidas y de aplicaciones permitidas. Además vigila cambios masivos y la aparición de notas de rescate.
- **Comportamiento**: avisa si algo nuevo se agrega al inicio de Windows, a las tareas programadas o a los servicios. También alerta de scripts nuevos en Temp y de procesos sospechosos. En cada alerta se puede permitir, bloquear o enviar a cuarentena.
- **USB**: analiza la unidad al conectarla, detecta `autorun.inf` y ejecutables o accesos directos ocultos en la raíz. Se puede analizar al instante o preguntar antes.
- **Programas de inicio**: editor con firma digital, ubicación, interruptor para activar o desactivar, y análisis de todos con un clic.
- **Modo juego**: en un juego, en pantalla completa o durante una presentación, silencia los avisos y pospone los análisis pesados. La protección en tiempo real sigue activa. También se puede encender a mano.

### Amenazas y cuarentena

- Lista de amenazas detectadas, con filtros Todas, Pendientes y Resueltas.
- Cuarentena automática al detectar una amenaza, o solo aviso, según Ajustes. Los archivos de Windows y de Program Files se marcan para revisión y no se aíslan solos.
- Desde la cuarentena se puede restaurar, restaurar y excluir, o eliminar.
- Exclusiones de carpetas, archivos o tipos de archivo, aplicadas a los análisis manuales, a los programados y al tiempo real.

### Privacidad

- **Red Wi-Fi**, solo cuando se pide: dispositivos conectados, con IP, MAC, fabricante y nombre. Recuerda los conocidos, avisa de los nuevos y permite renombrarlos. Revisa en el router los puertos 23, 80, 443, 8080 y 7547, además de UPnP, y detecta cambios inesperados en el DNS del equipo.
- **Conexiones**: programas con conexiones activas, país y organización, avisos de conexiones sospechosas y bloqueo de una IP con el Firewall de Windows.
- **Contraseñas filtradas**: comprueba si una contraseña apareció en filtraciones con Pwned Passwords de Have I Been Pwned. La consulta es por rangos: solo se envían 5 caracteres de la huella, y la contraseña no se guarda. Los correos se comprueban con [XposedOrNot](https://xposedornot.com). Si hay una clave propia de Have I Been Pwned, también se puede usar esa comprobación.
- **Cámara y micrófono**: bloqueo para todas las aplicaciones, aviso cuando una aplicación los usa e historial de uso.

### Bodega de claves

Apartado propio para guardar contraseñas cifradas en el PC, en formato KeePass (KDBX4, con Argon2, AES-256 y ChaCha20).

- Una contraseña maestra abre la bodega.
- Al crearla se puede generar una frase de recuperación de 7 palabras. Con esa frase se abre la bodega y se elige una contraseña maestra nueva. Si se pierden la contraseña maestra y la frase, las claves guardadas no se pueden recuperar.
- Cada entrada puede tener título, usuario, contraseña, sitio web y notas, con búsqueda, edición y borrado con confirmación.
- Se bloquea sola al minimizar la ventana o tras 5 minutos sin actividad. Lo copiado se borra del portapapeles a los 30 segundos.
- Desde cada entrada se puede generar una contraseña y comprobar si apareció en filtraciones.
- Se puede exportar una copia `.kdbx` para abrirla con KeePassXC.
- El archivo queda en `%USERPROFILE%\Valkorguard\Bodega.kdbx`.

### Generador de claves

Crea contraseñas y frases seguras con la aleatoriedad del sistema. La longitud va de 8 a 64 caracteres, con tipos de caracteres configurables y frases hechas con la lista de palabras de la EFF. Muestra la fuerza en bits. Lo generado no se guarda.

### Bloqueo de anuncios

Filtra anuncios, rastreadores y dominios maliciosos por DNS, con AdGuard DNS. Guarda el DNS anterior de cada adaptador y lo restaura al desactivar el bloqueo o al usar Restaurar. El filtro de contenido adulto usa la variante familiar del mismo DNS. Algunas categorías agregan una lista corta al archivo hosts. El bloqueo viene desactivado y se enciende solo cuando se pide. Si la comprobación de Internet falla, se restaura el DNS anterior.

El DNS seguro del navegador ignora este filtro.

### Uso diario

- Bandeja del sistema, con estado, análisis rápido, modo juego y pausa de la protección durante 15 minutos, 1 hora o hasta reiniciar.
- Pantalla de bienvenida al abrir desde el escritorio o el menú Inicio.
- Inicio con Windows, arrancando minimizado en la bandeja.
- Modos de memoria Normal, Ahorro y Liviano para la protección en tiempo real.
- Ventana adaptable, con un mínimo de 900 × 600.

## Privacidad de los datos

Las comprobaciones que salen del equipo son concretas y se hacen cuando se usan:

| Función | Qué se envía |
| --- | --- |
| Contraseñas filtradas | Los primeros 5 caracteres de la huella SHA-1 |
| Correos filtrados | El correo que se escribe, a XposedOrNot |
| MalwareBazaar | La huella SHA-256 del archivo consultado |
| Firmas y reglas | Descarga de firmas de ClamAV y de reglas YARA |
| Conexiones | Descarga de las bases DB-IP Lite y de listas abiertas de IP |

La clave de MalwareBazaar y la de Have I Been Pwned son opcionales, se guardan en Ajustes del equipo y no forman parte del repositorio. Las contraseñas de la bodega se quedan en el archivo local cifrado.

## Cómo compilar

Hace falta Rust estable, con la toolchain `x86_64-pc-windows-gnu` y MinGW-w64, o con MSVC. La compilación con GNU usa `windres` para incrustar el icono y la versión en el ejecutable.

```powershell
git clone https://github.com/antoniooooo-wq/valkorguard.git
cd valkorguard
cargo build --release
```

El ejecutable queda en `target\release\valkorguard.exe`.

`build-dev.cmd` es el script de compilación del entorno de desarrollo local.

## Estructura

- `src/`: código de la aplicación.
- `assets/`: iconos, imágenes y listas usadas por la interfaz.
- `build.rs`: recursos de Windows (versión e icono).
- `install-update.ps1`: copia el ejecutable a `C:\Program Files\Valkorguard`.
- `scan-diario.ps1`: análisis diario auxiliar. Solo registra amenazas.
- `THIRD_PARTY_LICENSES.md`: licencias y avisos de terceros.

## Estado del proyecto

Valkorguard está en desarrollo. Entre versiones beta puede haber cambios sin aviso.

Las licencias de componentes de terceros están en [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
