# Contributing to NppAegis

> ¡Toda ayuda es bienvenida! Reportes de bugs, ideas, mejoras de interfaz, traducciones, auditorías de código y Pull Requests ayudan a que **NppAegis** sea más seguro y útil para todos.

---

## Ways to Contribute / Formas de aportar

- **Report bugs:** Use the [Bug Report template](.github/ISSUE_TEMPLATE/bug_report.md).
- **Suggest features or UX improvements:** Use the [Feature Request template](.github/ISSUE_TEMPLATE/feature_request.md).
- **Review cryptography & C++ code:** Security reviews, parser edge cases, and clean test vectors are especially appreciated.
- **Submit Pull Requests:** Improvements to stability, accessibility, documentation, and performance on both modest and modern hardware.

---

## Development Setup (Windows x64)

### Requirements
- **w64devkit** (MinGW-w64 GCC + GNU Make, x64) installed at `C:\w64devkit`
- **Notepad++ 64-bit** (v8.3+) for manual plugin testing

### Build & Test
```cmd
set PATH=C:\w64devkit\bin;%PATH%
make clean
make
make test
```

> **Note for 2 GB RAM systems:** Run `make` sequentially without `-j` parallel flags to keep memory usage low.

---

## Code & Design Guidelines

1. **Minimalist & Portable:** Keep zero external runtime dependencies (static C/C++ runtime, Win32 x64 API, and built-in C/C++ libraries only).
2. **Bilingual UI (ES + EN):** Any new UI string must be added to `StrId` in `include/AegisLang.h` and both Spanish and English columns in `src/AegisLang.cpp` (validated by `static_assert`).
3. **Strict Crypto & Memory Hygiene:**
   - Wipe sensitive stack/heap buffers with `secureWipe` / `secureWipeString` / `secureWipeBytes`.
   - Maintain backward compatibility when reading older envelopes (`AEGIS1`) alongside `AEGIS2`.
   - Validate all untrusted lengths, flags, and bounds before allocating memory.
   - Compile with `-Wall -Wextra` cleanly (zero new warnings) and pass `make test`.
4. **Keep PRs Focused & Verify CI:** One clear purpose per Pull Request using the [PR template](.github/PULL_REQUEST_TEMPLATE.md). All PRs run [ci.yml](.github/workflows/ci.yml) (MinGW-w64 build + `make test`) and crypto PRs run [fuzz.yml](.github/workflows/fuzz.yml) (`libFuzzer` + ASan/UBSan).
5. **Changelog:** Add a concise entry to [CHANGELOG.md](CHANGELOG.md) when introducing user-visible changes.

Thank you for helping improve **NppAegis**! / ¡Gracias por ayudar a mejorar **NppAegis**!
