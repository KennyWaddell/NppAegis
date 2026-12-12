## Summary / Resumen
Describe the changes made in this Pull Request and why they are needed.

## Type of Change / Tipo de cambio
- [ ] Bug fix / Corrección de error
- [ ] New feature / Nueva funcionalidad
- [ ] Security or cryptographic hardening / Mejora criptográfica o de seguridad
- [ ] Documentation / Documentación

## Checklist
- [ ] Compiles cleanly on Windows x64 (`w64devkit`) with `-Wall -Wextra` and static linking
- [ ] All tests pass (`make test`: unit tests, KATs, compatibility checks, and 10k parser fuzzing)
- [ ] Both Spanish and English strings updated in `AegisLang.h` / `AegisLang.cpp` (if UI changed)
- [ ] Sensitive buffers wiped with `secureWipe*` and untrusted lengths/flags validated
- [ ] No new external runtime DLL dependencies introduced
- [ ] `README.md` / `README.es.md` updated if format, options, or threat model changed
