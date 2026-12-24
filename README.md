![NppAegis — Post-Quantum Encryption for Notepad++](assets/nppaegis-banner.png)

# NppAegis

> [English](README.md) | [Español](README.es.md)

Modern, lightweight encryption plugin with hybrid post-quantum support for **Notepad++** (64-bit, Windows).

Designed to protect private notes, ideas, and everyday documents at rest (on disk or cloud storage) on modest hardware, replacing legacy `NppCrypt` workflows without external CLI dependencies.

---

## Scope and Threat Model (What it covers and what it does NOT)
- **What it DOES cover:** Confidentiality and integrity of files at rest using authenticated encryption (`XChaCha20-Poly1305`, 256-bit), `Argon2id` + optional *Keyfile*, and hybrid post-quantum encryption (`ML-KEM-1024 + X25519`). Prevents bit-flipping attacks, legacy broken ciphers (`DES`, `RC4`, `MD5`, `ECB`), and unauthorized offline access without the key.
- **What it does NOT cover:** `NppAegis` runs in-process inside Notepad++. While a document is **unlocked and open**, Scintilla keeps the plaintext in its own buffer on the standard Windows pageable heap. It does **not** protect against active malware on the host, keyloggers, RAM dumps, or hibernation files while unlocked, nor against Notepad++ plaintext backups if you leave them enabled. Also, if you overwrite a file that was previously saved in plaintext on disk, SSD wear-leveling, NTFS, or Windows Shadow Copies may retain old plaintext sectors (for sensitive notes, encrypt before saving to disk for the first time).
- **Portable Key & Envelope Design (Why not DPAPI / TPM?):** Notes and exported private keys use portable passphrase/keyfile encryption (`Argon2id + XChaCha20-Poly1305`) instead of binding decryption to Windows DPAPI or a single machine's TPM, so reinstalling Windows, switching disks, or moving backups to another PC never strands your encrypted notes.
- **No Cloud Version-History Protection:** Syncing encrypted files to cloud storage protects future file contents at rest, but old unencrypted revisions uploaded *before* initial encryption remain in your cloud provider's history until you purge them there.
- **Audit Status:** While the underlying primitives come from established implementations (`Monocypher`, `PQClean ML-KEM-1024`, `FIPS 202`), **NppAegis** itself (the `AEGIS2`/`AEGIS1` envelope, hybrid key derivation glue, Base64/armor parser, Windows memory handling, `aegis-cli`, and Notepad++ integration) has **not** undergone an independent third-party security audit. Automated CI tests and continuous `libFuzzer` + ASan/UBSan runs help catch bugs, but they do not replace a professional audit; security reviews and private reports via [SECURITY.md](SECURITY.md) are welcome.

---

## Features
- **Symmetric Encryption:** `Argon2id` + `XChaCha20-Poly1305` (256-bit AEAD; the entire `AEGIS2` binary header is authenticated as AAD, with full backward-compatible reading of legacy `AEGIS1` blocks).
  - Explicit symmetric key domain separation: `BLAKE2b-256("NppAegis-Sym-v2" || Argon2id(...))`.
  - **Adaptive Argon2id parallelism:** Automatically detects system RAM and logical CPUs (`1` lane on `<= 3 GiB` RAM or `<= 2` CPUs; `clamp(cores / 2, 1, 4)` lanes on multi-core PCs), storing exact `lanes` inside the `AEGIS2` header.
  - Optional **Keyfile** hashed via streaming `BLAKE2b-512` (64 KiB chunks, no full-file RAM load).
  - Argon2id profiles: *Fast* (`16 MiB`, 2 passes), *Standard* (`64 MiB`, 3 passes), *Paranoid* (`128 MiB`, 4 passes), and *Ultra* (`256 MiB`, 4 passes for 8+ GiB systems). On modest 2 GB RAM hardware, *Fast* or *Standard* is recommended for smooth performance.
  - Anti-DoS bounds & strict parser validation: max `256 MiB` memory, `16` passes, `8` lanes (`memKiB >= 8 * lanes`), unknown reserved `Flags` bits rejected, and uncompressed `OrigLen` cross-checked against ciphertext size.
- **Hybrid Post-Quantum Encryption:** `ML-KEM-1024` (NIST FIPS 203) + `X25519` combined with domain-separated `BLAKE2b-256` (`NppAegis-PQ-Hybrid-v2`). Exported private keys are encrypted at rest with `Argon2id` + `XChaCha20-Poly1305`.
- **Any File Extension Supported:** `NppAegis` inspects the editor content for `-----BEGIN NPPAEGIS ENCRYPTED-----` rather than checking file extensions. You can name files `.txt`, `.aegis`, `.md`, or anything you like (**`.aegis`** is suggested if you want to quickly distinguish encrypted notes).
- **Optional Compression (`miniz`, disabled by default):** Off by default (`compressLongText = false`) to avoid inadvertent CRIME-style size leakage on edited documents. When manually enabled, DEFLATE runs only if plaintext is `>= 5 MiB` and compressed output is smaller than the original (max document/decompression cap: `64 MiB`).
- **Workflow Integration, Read-Only Guard & Auto-Lock:**
  - Optional auto-prompt to decrypt when opening encrypted files (`NPPN_FILEOPENED` / `NPPN_BUFFERACTIVATED`).
  - **Read-Only Guard on Locked Tabs:** Automatically marks tabs displaying `NPPAEGIS ENCRYPTED` blocks as Read-Only (`SCI_SETREADONLY`) to prevent accidental keystrokes from corrupting Base64 armor (automatically unlocked again after decrypting).
  - **Drag & Drop:** Drop `.pub`, `.key`, or *keyfiles* directly onto *Encrypt / Decrypt* and *Post-Quantum Keys* dialogs (without saving `.key` paths to disk).
  - Automatic re-encryption on **Ctrl+S** and **Save All** using active tab session credentials (wiped on *Lock now*, tab close, auto-lock, or Notepad++ exit).
  - **Automatic Session Lock:** Automatically re-encrypts all open unlocked tabs and wipes session RAM credentials on **Windows Lock (`Win+L`)**, **System Suspend/Hibernate**, or **Inactivity timeout** (configurable in *Preferences*: `Off`, `5`, `15` [default], or `30` minutes).
  - **Clipboard Hygiene:** Clears the active Windows clipboard after OK if it still holds the pasted password; sensitive copies (*Generator* / *Private key*) are excluded from Windows Clipboard History (`Win+V`) & cloud sync and auto-wiped after **30 seconds** (`"Copied (30s)"` button feedback).
  - Automatic save (`NPPM_SAVECURRENTFILE`) after encrypting a full document that already exists on disk.
  - Weak-password confirmation prompt when encrypting or creating a private key with a *Weak* (Red) password.
  - Explicit error dialogs if interactive re-encryption fails (e.g., document exceeds `64 MiB`).
  - Hardware lane count (`1..4` Argon2id lanes) shown directly inside *Preferences*.
- **CSPRNG Generator (`BCryptGenRandom`):**
  - Random passwords (`8–256` characters) with unbiased rejection sampling.
  - *Diceware*-style passphrases (`6–24` words, default `8` = 88 bits) using built-in **2,048-word** ASCII wordlists derived from BIP-39 in Spanish and English (exact 11 bits/word; `12` words = 132 bits) or any user-supplied `.txt` wordlist (capped safely at `100,000` words and `256` bytes/line without control characters).
  - Built-in password picker inside *Encrypt* and *Post-quantum keys* that injects directly in memory without touching the clipboard, plus a real-time strength bar (Red / Yellow / Green).
- **Hashes:** `BLAKE2b-256`, `BLAKE2b-512`, `SHA3-256`, `SHA3-512`.
- **Memory & Binary Hygiene:** Best-effort `VirtualLock` / `VirtualUnlock` (checked at runtime) on small key buffers, `SecureZeroMemory` + `crypto_wipe`, Edit control overwriting on dialog close, optional Scintilla undo purge (`SCI_EMPTYUNDOBUFFER`), `config.xml` check for active Notepad++ plaintext backups, and static C/C++ runtime linking (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, zero external third-party runtime DLLs).
- **Bilingual UI:** English and Spanish with live menu switching from *Preferences*.

---

## Technical Specification (`NPPAEGIS` / `AEGIS2`)

All encrypted blocks use a single unified format wrapped in standard Base64 ASCII armor:
- Encrypted message: `-----BEGIN NPPAEGIS ENCRYPTED-----` ... `-----END NPPAEGIS ENCRYPTED-----`
- Hybrid public key: `-----BEGIN NPPAEGIS PUBLIC KEY-----` ... `-----END NPPAEGIS PUBLIC KEY-----`
- Encrypted private key: `-----BEGIN NPPAEGIS PRIVATE KEY-----` ... `-----END NPPAEGIS PRIVATE KEY-----`

### Binary Envelope Layout (`AEGIS2` / legacy `AEGIS1`)
All multi-byte integers are little-endian (`uint32_t`).

| Field | Size | Description |
|---|---|---|
| `Magic` | 6 bytes | ASCII `"AEGIS2"` (readers also accept `"AEGIS1"` for backward compatibility) |
| `Mode` | 1 byte | `0x01` = Password (+ optional Keyfile), `0x02` = Hybrid PQ |
| `Flags` | 1 byte | Bit 0 (`0x01`): DEFLATE compressed; Bit 1 (`0x02`): Keyfile required (bits `2..7` must be `0`) |
| `ModeHeader` | Variable | See below |
| `Nonce` | 24 bytes | Random `XChaCha20` nonce (`BCryptGenRandom`) |
| `OrigLen` | 4 bytes | Uncompressed plaintext length (`uint32_t`, capped at `64 MiB`) |
| `Ciphertext` | `N` bytes | `XChaCha20` encrypted payload |
| `Tag` | 16 bytes | `Poly1305` MAC tag |

- **Authenticated Additional Data (AAD):** Every byte from `Magic` through `OrigLen` (inclusive) is passed as AAD to `crypto_aead_lock` / `crypto_aead_unlock`.
- **Mode `0x01` (`ModeHeader`, `33` bytes in `AEGIS2` / `32` bytes in `AEGIS1`):** `argon_mem_kib (4B)` | `argon_iters (4B)` | `argon_lanes (1B, AEGIS2 only)` | `salt (24B)`.
  Key derivation (`AEGIS2`): `K_enc = BLAKE2b-256("NppAegis-Sym-v2" || Argon2id(pass = password_utf8, salt = salt, key = BLAKE2b-512(keyfile) if present, lanes = argon_lanes))`.
- **Mode `0x02` (`ModeHeader`, `1600` bytes):** `ephemeral_x25519_pk (32B)` | `mlkem1024_ct (1568B)`.
  Key derivation:
  `K_enc = BLAKE2b-256("NppAegis-PQ-Hybrid-v2" || ss_mlkem1024 || ss_x25519 || eph_x25519_pk || recip_x25519_pk || recip_mlkem1024_pk || mlkem1024_ct)`.

---

## Quick Usage Guide
- **Personal notes (Password mode):** Open your note → **Plugins → NppAegis → Encrypt...** → enter a password (+ optional keyfile) → OK. Next time you open the file, enter the same password to unlock it; pressing **Ctrl+S** or **Save All** automatically re-encrypts before writing to disk.
- **Sharing secrets without sharing a password (Hybrid Post-Quantum mode):**
  1. Receiver goes to **Post-quantum keys...**, sets a password to protect their private key, generates a keypair, and shares only their **Public key (`.pub`)** (safe to send anywhere).
  2. Sender chooses **Encrypt... → Post-Quantum Hybrid**, pastes the receiver's **`.pub`** key, and clicks OK to produce an `NPPAEGIS ENCRYPTED` block.
  3. Receiver opens that block, pastes their own **Private key (`.key`)** + password, and decrypts it.

---

## Notepad++ Menu
**Plugins → NppAegis**:
1. `Encrypt...`
2. `Decrypt...`
3. `Lock now`
4. `Random generator...`
5. `Post-quantum keys...`
6. `Hash (BLAKE2b / SHA-3)...`
7. `Preferences...`
8. `About NppAegis...`

> **Keyboard Shortcuts Tip:** No default hotkeys are hardcoded so `NppAegis` never conflicts with your existing Notepad++ or keyboard-layout shortcuts. You can assign custom shortcuts anytime in **Settings → Shortcut Mapper → Plugin commands** (e.g. binding **Lock now** to `Ctrl+Alt+L`).

## Installation (x64)
- **Quick install:** Run [`install.bat`](install.bat) (auto-requests Administrator rights, copies `NppAegis.dll` to `C:\Program Files\Notepad++\plugins\NppAegis\NppAegis.dll`, and prints its SHA-256 hash; run `install.bat /uninstall` to remove).
- **Manual install:** Copy `build/NppAegis.dll` to `C:\Program Files\Notepad++\plugins\NppAegis\NppAegis.dll` and restart Notepad++.

> **Important:** To prevent Notepad++ from writing temporary plaintext drafts to `%AppData%\Notepad++\backup\`, disable *Settings → Preferences → Backup → Enable session snapshot and periodic backup*. On first encryption, `NppAegis` checks `config.xml` and warns you if it is still enabled.

> **OS Note:** The DLL targets the Win32 x64 ABI starting from Windows 7 (`_WIN32_WINNT=0x0601`), though running on a currently supported OS (Windows 10 / 11) is recommended.

## Standalone CLI (`aegis-cli`, Windows & Linux)
Need to encrypt any file type (images, archives, backups, keys) on Windows or Linux without Notepad++? Build `aegis` (`build/aegis.exe` on Windows, `build/aegis` on Linux) from the same repository (`cli/main.cpp`) with zero external dependencies:

```bash
make cli
make test-cli
```

Common commands:
- `aegis enc secret.txt` — Encrypts to binary `secret.txt.aegis` (prompts to securely shred original unless `--keep` or `--shred` is given; add `--armor` for Notepad++-compatible Base64 text, `-k keyfile`, `-p fast|standard|paranoid|ultra`, or `--pub recipient.pub` for hybrid PQ).
- `aegis dec secret.txt.aegis` — Auto-detects binary vs ASCII armor (`AEGIS2` / `AEGIS1`) and decrypts (`--priv my.key` for hybrid PQ).
- `aegis keygen -o alice` — Generates `alice.pub` and password-protected `alice.key` (`0600` on Linux).
- `aegis gen --diceware --es --words 6` — Generates CSPRNG passwords (`--pwd`) or Diceware passphrases.
- `aegis hash large.iso --algo sha3-256` — Streaming 64 KiB O(1)-RAM hash (`blake2b-256`, `blake2b-512`, `sha3-256`, `sha3-512`).
- `aegis inspect secret.txt.aegis` — Inspects envelope version, mode, compression, keyfile requirement, and Argon2id parameters without a password.
- **Bilingual CLI:** Automatically detects Spanish/English from OS/locale (`LANG`/`LC_ALL` or Windows UI language), overridable anytime with `--lang <es|en>` or `AEGIS_LANG=en|es`.

> **Note on `--shred`:** `--shred` overwrites the original file with CSPRNG bytes and flushes before unlinking, but on SSDs/NVMe or Copy-on-Write filesystems (Btrfs/ZFS) hardware wear-leveling may retain old physical blocks.

---

## Building, CI & Continuous Fuzzing
Requirements:
- [w64devkit](https://github.com/skeeto/w64devkit) (x64, MinGW-w64 GCC + GNU Make) at `C:\w64devkit`.
- Notepad++ 64-bit (v8.3+).

```cmd
set PATH=C:\w64devkit\bin;%PATH%
make
make cli
make test
make test-cli
```

- **Local tests (`make test`):** Executes unit checks, Known Answer Tests (`SHA3-256`, `BLAKE2b-256`, `NppAegis-Sym-v2` domain separation, `ML-KEM-1024 + X25519` ciphertext binding), `AEGIS1` backward-compatibility checks, strict flag/bounds rejections, and a 10,000-iteration deterministic regression fuzz check.
- **GitHub Actions CI ([`ci.yml`](.github/workflows/ci.yml)):** Rebuilds `NppAegis.dll` and `aegis.exe` on `windows-latest` (`make test` + `make test-cli`), builds and tests the native Linux CLI (`make cli` + `make test-cli` on `ubuntu-latest`), checks security binary flags & system DLL imports, and publishes `NppAegis-win-x64.zip`, `aegis-cli-linux-x64.tar.gz`, and SHA-256 checksums.
- **Continuous Fuzzing ([`fuzz.yml`](.github/workflows/fuzz.yml)):** Compiles [`tests/fuzz_parser.cpp`](tests/fuzz_parser.cpp) with Clang `libFuzzer` + AddressSanitizer/UBSan on Linux and runs millions of mutations across Base64, envelope headers, and armor key parsers on crypto pushes, PRs, and weekly schedules.

## Contributing, Security & Changelog
Contributions, bug reports, feature ideas, translations, and Pull Requests are warmly welcome!
- Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening an issue or Pull Request.
- Found a security vulnerability? Please report it responsibly as described in [SECURITY.md](SECURITY.md).
- Release history: [CHANGELOG.md](CHANGELOG.md).

## Third-Party Libraries (Vendored in `third_party/`)
All cryptographic and compression libraries are vendored directly inside `third_party/` (no external package manager downloads at build time):
- **Monocypher** (`BSD-2-Clause` / `CC0-1.0`)
- **PQClean ML-KEM-1024 & FIPS 202** (`CC0-1.0`)
- **miniz 3.1.2** (`MIT` / Unlicense)
- **BIP-39 Wordlists (EN/ES)** (`MIT`)
- **Notepad++ Plugin Template headers** (`GPL-3.0`)

## License
Distributed under the **GNU General Public License v3.0 (GPLv3)**. See [LICENSE](LICENSE) for details.

## Credits
Created by **Kenny Waddell** — [github.com/KennyWaddell](https://github.com/KennyWaddell)
