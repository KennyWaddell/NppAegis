![NppAegis — Cifrado Poscuántico para Notepad++](assets/nppaegis-banner.png)

# NppAegis

> [English](README.md) | [Español](README.es.md)

Plugin de cifrado moderno con soporte poscuántico híbrido para **Notepad++** (64-bit, Windows).

Pensado para proteger notas privadas, ideas y documentos cotidianos en reposo (en disco o nube) en equipos modestos, superando a `NppCrypt` sin requerir herramientas externas.

---

## Alcance y Modelo de Amenaza (Qué cubre y qué NO)
- **Lo que SÍ cubre:** Confidencialidad e integridad de archivos en reposo mediante cifrado autenticado (`XChaCha20-Poly1305`, 256-bit), derivación `Argon2id` + *Keyfile* opcional, y modo asimétrico híbrido `ML-KEM-1024 + X25519`. Evita ataques de *bit-flipping*, algoritmos rotos (`DES`, `RC4`, `MD5`, `ECB`) y accesos casuales sin la clave.
- **Lo que NO cubre:** `NppAegis` se ejecuta dentro del proceso de Notepad++. Mientras un documento esté **descifrado y abierto**, Scintilla mantiene el texto plano en su propio buffer en el heap estándar paginable de Windows. **No** protege frente a malware activo en el equipo, *keyloggers*, volcados de RAM (*memory dumps*) o hibernación mientras está desbloqueado, ni frente a respaldos en texto plano de Notepad++ si los dejas activos. Además, si sobrescribes un archivo que ya existía guardado en claro en disco, el *wear-leveling* del SSD, NTFS o *Shadow Copies* pueden conservar sectores antiguos sin cifrar (para notas sensibles, cifra antes de guardar en disco por primera vez).
- **Diseño portable (¿por qué NO DPAPI / TPM?):** Las notas y llaves privadas exportadas usan cifrado portable (`Argon2id + XChaCha20-Poly1305`) en lugar de atarse a Windows DPAPI o al chip TPM de un PC concreto, evitando perder tus archivos si formateas Windows, cambias de disco o migras tus copias a otro equipo.
- **Sin control sobre historial previo en la nube:** Guardar `.aegis` en la nube protege el contenido en reposo, pero si subiste un borrador en claro *antes* de cifrarlo, las revisiones antiguas siguen en el historial del proveedor hasta que las borres allí.
- **Estado de auditoría:** Aunque las primitivas provienen de implementaciones establecidas (`Monocypher`, `PQClean ML-KEM-1024`, `FIPS 202`), el código propio de **NppAegis** (el formato `AEGIS2`/`AEGIS1`, la derivación híbrida, el parser de Base64/armadura, el manejo de memoria en Windows, `aegis-cli` y la integración con Notepad++) **no** ha pasado una auditoría de seguridad externa independiente. Las pruebas automatizadas en CI y el *fuzzing* continuo (`libFuzzer` + ASan/UBSan) ayudan a detectar fallos, pero no sustituyen una auditoría profesional; cualquier revisión o reporte privado vía [SECURITY.md](SECURITY.md) es bienvenido.

---

## Características
- **Cifrado simétrico:** `Argon2id` + `XChaCha20-Poly1305` (256-bit AEAD; toda la cabecera binaria `AEGIS2` se autentica como AAD, con compatibilidad total de lectura para bloques anteriores `AEGIS1`).
  - Separación explícita de dominio simétrico: `BLAKE2b-256("NppAegis-Sym-v2" || Argon2id(...))`.
  - **Paralelismo adaptativo en Argon2id:** Detecta automáticamente RAM y núcleos lógicos (`1` carril en equipos `<= 3 GiB` de RAM o `<= 2` núcleos; `clamp(núcleos / 2, 1, 4)` en PCs modernos), guardando los carriles exactos en la cabecera `AEGIS2`.
  - **Keyfile** opcional procesado por *streaming* (`BLAKE2b-512` en bloques de 64 KiB, sin cargar archivos grandes en RAM).
  - Perfiles Argon2id: *Rápido* (`16 MiB`, 2 pasadas), *Estándar* (`64 MiB`, 3 pasadas), *Paranoico* (`128 MiB`, 4 pasadas) y *Ultra* (`256 MiB`, 4 pasadas para equipos con 8+ GiB). En equipos modestos de 2 GB de RAM se recomienda *Rápido* o *Estándar*.
  - Límites anti-DoS y validación estricta al leer cabeceras externas: máximo `256 MiB`, `16` pasadas y `8` carriles (`memKiB >= 8 * lanes`), rechazo de bits reservados desconocidos en `Flags`, y verificación cruzada de `OrigLen` cuando no hay compresión.
- **Cifrado asimétrico híbrido poscuántico:** `ML-KEM-1024` (NIST FIPS 203) + `X25519` combinados mediante `BLAKE2b-256` (`NppAegis-PQ-Hybrid-v2`). Las llaves privadas exportadas se cifran en reposo con `Argon2id` + `XChaCha20-Poly1305`.
- **Cualquier extensión soportada:** `NppAegis` busca `-----BEGIN NPPAEGIS ENCRYPTED-----` en el contenido del editor sin depender de la extensión del archivo. Puedes usar `.txt`, `.aegis`, `.md` o la que prefieras (se sugiere **`.aegis`** si quieres identificar rápido tus notas cifradas).
- **Compresión opcional (`miniz`, desactivada por defecto):** Viene desactivada de serie (`compressLongText = false`) para evitar fugas por variación de tamaño en documentos editados. Si se marca manualmente, DEFLATE solo se ejecuta cuando el texto alcanza **5 MiB** y el resultado comprimido es menor que el original (tope de documento/descompresión: `64 MiB`).
- **Flujo en Notepad++, Solo Lectura y Auto-bloqueo:**
  - Autodetección opcional al abrir archivos cifrados (`NPPN_FILEOPENED` / `NPPN_BUFFERACTIVATED`).
  - **Protección de Solo lectura en pestañas cifradas:** Las pestañas que muestran bloques `NPPAEGIS ENCRYPTED` se ponen automáticamente en **Solo lectura** (`SCI_SETREADONLY`) para evitar tecleos accidentales sobre el Base64 (vuelven a ser editables al descifrar).
  - **Drag & Drop:** Arrastra archivos `.pub`, `.key` o *keyfiles* directamente sobre *Cifrar / Descifrar* y *Llaves poscuánticas* (sin guardar rutas de `.key` en disco).
  - Re-cifrado automático en **Ctrl+S** y **Guardar todo** usando las credenciales de la pestaña en sesión (borradas al pulsar *Bloquear ahora*, auto-bloqueo, cerrar pestaña o cerrar Notepad++).
  - **Bloqueo automático de sesión:** Re-cifra automáticamente todas las pestañas desbloqueadas abiertas y borra las credenciales en RAM al **bloquear Windows (`Win+L`)**, **suspender/hibernar el equipo**, o tras **inactividad** configurable en *Preferencias* (`Desactivado`, `5`, `15` [por defecto] o `30` minutos).
  - **Higiene del portapapeles:** Vacía el portapapeles activo tras pulsar Aceptar si coincide con la contraseña pegada; las copias sensibles (*Generador* / *Llave privada*) se excluyen del historial `Win+V` y la nube, se borran solas a los **30 segundos** y muestran `"Copiado (30s)"` en el botón.
  - Autoguardado inmediato (`NPPM_SAVECURRENTFILE`) tras cifrar documentos completos ya existentes en disco.
  - Aviso de confirmación antes de cifrar o crear una llave privada si la contraseña elegida es *Débil* (Roja).
  - Avisos explícitos de error si falla el re-cifrado interactivo (ej. si el documento supera `64 MiB`).
  - Indicador en *Preferencias* con los carriles Argon2id (`1..4`) detectados para tu equipo.
- **Generador CSPRNG (`BCryptGenRandom`):**
  - Contraseñas aleatorias (`8–256` caracteres) con muestreo sin sesgo (*rejection sampling*).
  - Frases estilo *Diceware* (`6–24` palabras, `8` por defecto = 88 bits) usando listas integradas de **2,048 palabras** ASCII derivadas de BIP-39 en Español e Inglés (11 bits exactos por palabra; `12` palabras = 132 bits) o cualquier diccionario `.txt` propio (con límites seguros de `100,000` palabras y `256` bytes/línea sin caracteres de control).
  - Selector integrado directo dentro de *Cifrar* y *Llaves poscuánticas* que inyecta en memoria sin pasar por el portapapeles, más barra de fuerza en tiempo real (Rojo / Amarillo / Verde).
- **Hashes:** `BLAKE2b-256`, `BLAKE2b-512`, `SHA3-256` y `SHA3-512`.
- **Higiene de memoria y binario:** `VirtualLock` / `VirtualUnlock` (*best-effort*, verificando retorno) en claves pequeñas, `SecureZeroMemory` + `crypto_wipe`, sobrescritura previa de controles `Edit` al cerrar, purga opcional del *undo buffer* de Scintilla (`SCI_EMPTYUNDOBUFFER`), lectura de `config.xml` para avisar si el respaldo en claro de Notepad++ está activo, y enlace estático del runtime C/C++ (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, cero DLLs externas de terceros).
- **Interfaz Bilingüe:** Español e Inglés con cambio en vivo desde *Preferencias*.

---

## Especificación Técnica (`NPPAEGIS` / `AEGIS2`)

Todos los bloques cifrados usan un único formato unificado envuelto en Base64 ASCII estándar:
- Mensaje cifrado: `-----BEGIN NPPAEGIS ENCRYPTED-----` ... `-----END NPPAEGIS ENCRYPTED-----`
- Llave pública híbrida: `-----BEGIN NPPAEGIS PUBLIC KEY-----` ... `-----END NPPAEGIS PUBLIC KEY-----`
- Llave privada cifrada: `-----BEGIN NPPAEGIS PRIVATE KEY-----` ... `-----END NPPAEGIS PRIVATE KEY-----`

### Estructura binaria (`AEGIS2` / compatibilidad `AEGIS1`)
Todos los enteros multibyte están en *little-endian* (`uint32_t`).

| Campo | Tamaño | Descripción |
|---|---|---|
| `Magic` | 6 bytes | ASCII `"AEGIS2"` (los lectores también aceptan `"AEGIS1"` heredado) |
| `Mode` | 1 byte | `0x01` = Contraseña (+ Keyfile opcional), `0x02` = Híbrido PQ |
| `Flags` | 1 byte | Bit 0 (`0x01`): comprimido DEFLATE; Bit 1 (`0x02`): Keyfile requerido (bits `2..7` deben ser `0`) |
| `ModeHeader` | Variable | Ver abajo |
| `Nonce` | 24 bytes | Nonce aleatorio `XChaCha20` (`BCryptGenRandom`) |
| `OrigLen` | 4 bytes | Longitud original sin comprimir (`uint32_t`, máx. `64 MiB`) |
| `Ciphertext` | `N` bytes | Carga útil cifrada con `XChaCha20` |
| `Tag` | 16 bytes | Etiqueta MAC `Poly1305` |

- **Authenticated Additional Data (AAD):** Todos los bytes desde `Magic` hasta `OrigLen` (inclusive) se pasan como AAD a `crypto_aead_lock` / `crypto_aead_unlock`.
- **Modo `0x01` (`ModeHeader`, `33` bytes en `AEGIS2` / `32` bytes en `AEGIS1`):** `argon_mem_kib (4B)` | `argon_iters (4B)` | `argon_lanes (1B, solo AEGIS2)` | `salt (24B)`.
  Derivación (`AEGIS2`): `K_enc = BLAKE2b-256("NppAegis-Sym-v2" || Argon2id(pass = password_utf8, salt = salt, key = BLAKE2b-512(keyfile) si existe, lanes = argon_lanes))`.
- **Modo `0x02` (`ModeHeader`, `1600` bytes):** `ephemeral_x25519_pk (32B)` | `mlkem1024_ct (1568B)`.
  Derivación:
  `K_enc = BLAKE2b-256("NppAegis-PQ-Hybrid-v2" || ss_mlkem1024 || ss_x25519 || eph_x25519_pk || recip_x25519_pk || recip_mlkem1024_pk || mlkem1024_ct)`.

---

## Guía rápida de uso
- **Notas personales (Modo Contraseña):** Abre tu nota → **Complementos → NppAegis → Cifrar...** → escribe una contraseña (+ keyfile opcional) → Aceptar. Al abrir el archivo después, introduces la misma clave para desbloquearlo; al pulsar **Ctrl+S** o **Guardar todo**, se re-cifra automáticamente antes de escribir en el disco.
- **Enviar mensajes secretos sin compartir contraseña (Modo Híbrido Poscuántico):**
  1. El destinatario abre **Llaves poscuánticas...**, elige una contraseña para proteger su llave privada, genera el par de llaves y comparte únicamente su **Llave pública (`.pub`)** (se puede enviar por cualquier medio).
  2. Quien envía elige **Cifrar... → Híbrido Poscuántico**, pega la llave **`.pub`** del destinatario y pulsa Aceptar para generar el bloque `NPPAEGIS ENCRYPTED`.
  3. El destinatario abre ese bloque, pega su propia **Llave privada (`.key`)** + su contraseña y lo descifra.

---

## Menú en Notepad++
**Complementos → NppAegis**:
1. `Cifrar...`
2. `Descifrar...`
3. `Bloquear ahora`
4. `Generador aleatorio...`
5. `Llaves poscuánticas...`
6. `Hash (BLAKE2b / SHA-3)...`
7. `Preferencias...`
8. `Acerca de NppAegis...`

> **Consejo sobre atajos de teclado:** `NppAegis` no fija atajos por defecto para evitar conflictos con otros plugins o distribuciones de teclado. Puedes asignar tus propios atajos en **Configuración → Atajos de teclado → Plugin commands** (por ejemplo, asignar `Ctrl+Alt+L` a **Bloquear ahora**).

## Instalación (x64)
- **Instalación rápida:** Ejecuta [`install.bat`](install.bat) (pide permisos de Administrador automáticamente, copia `NppAegis.dll` a `C:\Program Files\Notepad++\plugins\NppAegis\NppAegis.dll` y muestra su hash SHA-256; ejecuta `install.bat /uninstall` para desinstalar).
- **Instalación manual:** Copia `build/NppAegis.dll` a `C:\Program Files\Notepad++\plugins\NppAegis\NppAegis.dll` y reinicia Notepad++.

> **Importante:** Para evitar copias temporales en texto plano en `%AppData%\Notepad++\backup\`, desactiva *Configuración → Preferencias → Respaldo → Activar instantánea de sesión y respaldo periódico*. Al cifrar por primera vez, `NppAegis` revisa `config.xml` y te avisa si sigue activo.

> **Nota sobre sistemas operativos:** Aunque la DLL apunta a la ABI Win32 x64 desde Windows 7 (`_WIN32_WINNT=0x0601`), se recomienda usar un sistema con soporte de seguridad vigente (Windows 10 / 11).

## CLI Independiente (`aegis-cli`, Windows y Linux)
¿Necesitas cifrar cualquier archivo (imágenes, comprimidos, respaldos, llaves) en Windows o Linux sin depender de Notepad++? Compila `aegis` (`build/aegis.exe` en Windows, `build/aegis` en Linux) desde este mismo repositorio (`cli/main.cpp`) sin dependencias externas:

```bash
make cli
make test-cli
```

Comandos principales:
- `aegis enc secreto.txt` — Cifra a formato binario `secreto.txt.aegis` (pregunta tras el cifrado si quieres borrar de forma segura el original salvo que indiques `--keep` o `--shred`; añade `--armor` para texto Base64 compatible con Notepad++, `-k keyfile`, `-p fast|standard|paranoid|ultra`, o `--pub destino.pub` para híbrido poscuántico).
- `aegis dec secreto.txt.aegis` — Auto-detecta binario o ASCII armor (`AEGIS2` / `AEGIS1`) y descifra (`--priv mi.key` en modo híbrido).
- `aegis keygen -o alice` — Genera `alice.pub` y `alice.key` cifrada con contraseña (permisos `0600` en Linux).
- `aegis gen --diceware --es --words 6` — Genera contraseñas aleatorias (`--pwd`) o frases Diceware.
- `aegis hash archivo.iso --algo sha3-256` — Hash en streaming con 64 KiB de RAM constantes (`blake2b-256`, `blake2b-512`, `sha3-256`, `sha3-512`).
- `aegis inspect secreto.txt.aegis` — Muestra versión, modo, compresión, keyfile y parámetros Argon2id sin pedir contraseña.
- **CLI Bilingüe:** Detecta automáticamente Español/Inglés desde el sistema (`LANG`/`LC_ALL` o idioma de Windows), o se puede forzar con `--lang <es|en>` o `AEGIS_LANG=es|en`.

> **Nota sobre `--shred`:** `--shred` sobrescribe el original con bytes del CSPRNG y vacía los buffers antes de borrar, pero en SSD/NVMe o sistemas Copy-on-Write (Btrfs/ZFS) el *wear-leveling* del controlador puede conservar bloques físicos antiguos.

---

## Compilación, CI y Fuzzing continuo
Requisitos:
- [w64devkit](https://github.com/skeeto/w64devkit) (x64, MinGW-w64 GCC + GNU Make) en `C:\w64devkit`.
- Notepad++ 64-bit (v8.3+).

```cmd
set PATH=C:\w64devkit\bin;%PATH%
make
make cli
make test
make test-cli
```

- **Pruebas locales (`make test`):** Ejecuta pruebas unitarias, vectores KAT (`SHA3-256`, `BLAKE2b-256`, separación `NppAegis-Sym-v2`, enlace `ML-KEM-1024 + X25519`), compatibilidad `AEGIS1`, rechazo estricto de cabecera/flags y un *fuzzing* de regresión determinista de 10,000 mutaciones.
- **GitHub Actions CI ([`ci.yml`](.github/workflows/ci.yml)):** Recompila `NppAegis.dll` y `aegis.exe` en `windows-latest` (`make test` + `make test-cli`), compila y prueba la CLI nativa en Linux (`make cli` + `make test-cli` en `ubuntu-latest`), verifica flags de endurecimiento e importaciones DLL y publica `NppAegis-win-x64.zip`, `aegis-cli-linux-x64.tar.gz` y checksums SHA-256.
- **Fuzzing continuo ([`fuzz.yml`](.github/workflows/fuzz.yml)):** Compila [`tests/fuzz_parser.cpp`](tests/fuzz_parser.cpp) con Clang `libFuzzer` + AddressSanitizer/UBSan en Linux y lanza millones de mutaciones sobre Base64, cabeceras y llaves en cada cambio criptográfico, PR y de forma semanal.

## Contribuciones, Seguridad y Changelog
¡Las contribuciones, reportes de fallos, propuestas, traducciones y Pull Requests son bienvenidos!
- Lee [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir un *issue* o enviar un *Pull Request*.
- ¿Encontraste un fallo de seguridad? Repórtalo de forma responsable siguiendo [SECURITY.md](SECURITY.md).
- Historial de cambios: [CHANGELOG.md](CHANGELOG.md).

## Librerías de terceros incluidas (`third_party/`)
Todas las librerías criptográficas y de compresión están incluidas directamente dentro de `third_party/` (cero descargas de gestores externos al compilar):
- **Monocypher** (`BSD-2-Clause` / `CC0-1.0`)
- **PQClean ML-KEM-1024 & FIPS 202** (`CC0-1.0`)
- **miniz 3.1.2** (`MIT` / Unlicense)
- **BIP-39 Wordlists (EN/ES)** (`MIT`)
- **Notepad++ Plugin Template headers** (`GPL-3.0`)

## Licencia
Distribuido bajo la licencia **GNU General Public License v3.0 (GPLv3)**. Consulta [LICENSE](LICENSE) para más detalles.

## Créditos
Creado por **Kenny Waddell** — [github.com/KennyWaddell](https://github.com/KennyWaddell)
