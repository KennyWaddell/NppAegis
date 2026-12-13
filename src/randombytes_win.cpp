#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif
#include <stddef.h>
#include <stdint.h>

extern "C" {
#include "randombytes.h"
}

int randombytes(uint8_t *output, size_t n) {
    if (n == 0) {
        return 0;
    }
#ifdef _WIN32
    NTSTATUS status = BCryptGenRandom(
        NULL,
        output,
        static_cast<ULONG>(n),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );
    return (status >= 0) ? 0 : -1;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t done = 0;
    while (done < n) {
        ssize_t r = read(fd, output + done, n - done);
        if (r <= 0) {
            close(fd);
            return -1;
        }
        done += static_cast<size_t>(r);
    }
    close(fd);
    return 0;
#endif
}
