# Security Policy

> [English](#reporting-a-vulnerability) | [Español](#reportar-una-vulnerabilidad)

## Supported Versions

Only the latest release on the main branch of **NppAegis** receives security updates and fixes.

## Reporting a Vulnerability

If you discover a cryptographic flaw, memory-safety bug, parser issue, or bypass in **NppAegis**:

1. **Please do NOT open a public GitHub issue** with exploit details or reproduction payloads before a fix is available.
2. Report privately using **GitHub Security Advisories** (*Security → Advisories → Report a vulnerability*) on the repository, or contact the maintainer via [github.com/KennyWaddell](https://github.com/KennyWaddell).
3. Include as much detail as possible:
   - Affected file/component (`AegisCrypto.cpp`, `PluginMain.cpp`, `AegisUi.cpp`, etc.)
   - Notepad++ and Windows x64 version
   - Steps to reproduce or minimal test vector (never include real personal passwords, keyfiles, or private documents)

## Threat Model Reminders

- `NppAegis` protects files **at rest** (`XChaCha20-Poly1305`, `Argon2id`, `ML-KEM-1024 + X25519`).
- While a tab is unlocked in Notepad++, Scintilla holds plaintext on the Windows heap. Use auto-lock / **Lock now** and disable Notepad++ periodic plaintext backups.
- Pull requests touching cryptographic code must pass `make test` (including KATs and the 10,000-iteration parser fuzz suite).

---

## Reportar una Vulnerabilidad

Si encuentras un fallo criptográfico, bug de memoria o error de análisis (*parser*) en **NppAegis**:

1. **Por favor, NO abras un issue público** con detalles de explotación antes de coordinar una corrección.
2. Repórtalo de forma privada mediante **GitHub Security Advisories** (*Security → Advisories → Report a vulnerability*) en el repositorio o contactando al autor en [github.com/KennyWaddell](https://github.com/KennyWaddell).
3. Incluye versión de Windows x64, versión de Notepad++, archivo afectado y pasos mínimos de reproducción (sin adjuntar contraseñas ni documentos reales).
