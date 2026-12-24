# Changelog

All notable changes to **NppAegis** are documented in this file.

## [1.3.0] - 2026-12-23
### Standalone Cross-Platform CLI (`aegis-cli`)
- **Independent Binary (`aegis.exe` / `aegis`):** Built from `cli/main.cpp` using the same audited `AEGIS2` / `ML-KEM-1024 + X25519` + `Argon2id` + `XChaCha20-Poly1305` core without requiring Notepad++.
- **Commands:** `encrypt` (`enc`), `decrypt` (`dec`), `keygen`, `gen`, `hash` (64 KiB O(1)-RAM streaming), and `inspect` (`info`), with bilingual EN/ES auto-detection + `--lang <es|en>` / `AEGIS_LANG`.
- **Format Interoperability:** Defaults to compact binary `.aegis` envelopes (`AEGIS2`), with `--armor` for `NPPAEGIS` Base64 text and automatic detection on `decrypt` and `inspect` (also supports legacy `AEGIS1`).
- **Security & Ergonomics:** Hidden TTY password reading (`CONIN$` / `/dev/tty`), `--shred` / `--keep` with verified flush before delete prompt (plus SSD/CoW wear-leveling disclaimer), `-f`/`--force` overwrite guard, `chmod 0600` on exported `.key` files on POSIX, and exit code `2` on authentication failure.
- **Cross-Platform Build & CI:** Added `make cli` and `make test-cli` in `Makefile` and a Linux `ubuntu-latest` build/test job in `.github/workflows/ci.yml`.

## [1.2.0] - 2026-12-23
### UX, Hardening & Polish
- **Drag & Drop Support:** Drop `.pub`, `.key`, or *keyfile* files directly onto *Encrypt / Decrypt* and *Post-Quantum Keys* dialogs (without persisting `.key` paths to disk).
- **Read-Only Protection on Locked Tabs:** Automatically sets Scintilla tabs displaying locked `NPPAEGIS ENCRYPTED` blocks to Read-Only (`SCI_SETREADONLY`) to prevent accidental keystrokes from corrupting Base64 armor.
- **Clipboard Hygiene:** Clears active Windows clipboard if it matches the pasted password on OK, excludes sensitive copies (`Generator` / `Private key`) from Windows Clipboard History (`Win+V`) & cloud sync, auto-wipes after **30 seconds**, and shows brief `"Copied (30s)"` button feedback.
- **Hardware Visibility in Preferences:** Displays detected adaptive Argon2id lane count (`1..4` lanes) directly inside *Preferences*.
- **Testing & Packaging:** Added 4-byte UTF-8 emoji/accent encryption tests, corrupt `.ini` fallback tests, and automatic `NppAegis-win-x64.zip` packaging in `ci.yml`.

## [1.1.0] - 2026-12-12
### Security & Cryptography
- **AEGIS2 Envelope Format:** Added adaptive `Argon2id` lane count stored in `ModeHeader` (`1` lane on `<= 3 GiB` RAM or `<= 2` CPUs; `clamp(cores / 2, 1, 4)` lanes on multi-core systems) and explicit symmetric domain separation `BLAKE2b-256("NppAegis-Sym-v2" || Argon2id(...))`.
- **Backward Compatibility:** Maintained transparent decryption of legacy `AEGIS1` blocks.
- **Ultra Profile:** Added optional `Argon2id` *Ultra* profile (`256 MiB`, 4 passes) for systems with `8+ GiB` RAM.
- **Safer Compression Default:** Disabled optional compression by default (`compressLongText = false`) to prevent inadvertent side-channel size leakage unless explicitly enabled for `>= 5 MiB` notes.
- **Strict Parser & Wordlist Validation:** Reject unknown reserved flag bits (`(flags & ~0x03) != 0`), verify `!compressed => ciphertext_len == OrigLen`, validate `lanes (1..8)` and `memKiB >= 8 * lanes`, and cap custom Diceware wordlists (`<= 100,000` words, `<= 256` bytes/line, no control bytes).
- **Session Auto-Lock:** Automatically re-encrypts open unlocked tabs and wipes cached RAM credentials on Windows Lock (`Win+L`), system suspend/hibernate, or configurable inactivity (`Off / 5 / 15 / 30 min`, default `15 min`).
- **Weak Password Confirmation:** Prompts for confirmation before encrypting or creating a private key with a *Weak* (Red) password.

### Testing, CI & Community
- Added NIST/RFC Known Answer Tests (`SHA3-256`, `BLAKE2b-256`, `NppAegis-Sym-v2`, `ML-KEM-1024 + X25519`), `AEGIS1` compatibility test, strict header rejection checks, and a 10,000-iteration deterministic parser fuzz check in `tests/test_crypto.cpp`.
- Added native Clang `libFuzzer` + ASan/UBSan harness (`tests/fuzz_parser.cpp`) and GitHub Actions workflows (`.github/workflows/ci.yml` and `.github/workflows/fuzz.yml`).
- Added `install.bat`, `CONTRIBUTING.md`, `SECURITY.md`, and GitHub Issue/PR templates.

## [1.0.0] - 2026-12-10
- Initial 64-bit Notepad++ plugin release with `Argon2id + XChaCha20-Poly1305` (and optional streaming `BLAKE2b-512` keyfile), hybrid post-quantum encryption (`ML-KEM-1024 + X25519`), bilingual EN/ES UI, CSPRNG password/Diceware generator, and `BLAKE2b` / `SHA-3` hashing.
