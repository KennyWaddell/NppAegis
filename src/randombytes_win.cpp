#include <windows.h>
#include <bcrypt.h>
#include <stddef.h>
#include <stdint.h>

extern "C" {
#include "randombytes.h"
}

int randombytes(uint8_t *output, size_t n) {
    if (n == 0) {
        return 0;
    }
    NTSTATUS status = BCryptGenRandom(
        NULL,
        output,
        static_cast<ULONG>(n),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );
    return (status >= 0) ? 0 : -1;
}
