# Changelog

All notable changes to **NppAegis** are documented in this file.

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
