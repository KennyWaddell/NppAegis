#include "AegisCrypto.h"
#include "AegisRandom.h"

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

constexpr const char *AEGIS_CLI_VERSION = "1.3.0";
// 96 MiB accommodates the 64 MiB core plaintext cap + Base64 ASCII armor overhead on 2 GiB RAM systems.
constexpr size_t MAX_IN_MEMORY_FILE_BYTES = 96ULL * 1024ULL * 1024ULL;
constexpr size_t STREAM_CHUNK_BYTES = 65536;

bool g_isSpanish = false;

inline const char *tr(const char *es, const char *en) {
    return g_isSpanish ? es : en;
}

bool parseLangCode(const std::string &s, bool &outIsEs) {
    if (s == "es" || s == "ES") { outIsEs = true; return true; }
    if (s == "en" || s == "EN") { outIsEs = false; return true; }
    return false;
}

void detectDefaultLanguage() {
    const char *envLang = std::getenv("AEGIS_LANG");
    if (envLang && parseLangCode(envLang, g_isSpanish)) {
        return;
    }
    for (const char *var : { "LC_ALL", "LC_MESSAGES", "LANG" }) {
        const char *val = std::getenv(var);
        if (val && val[0] != '\0') {
            if (std::strncmp(val, "es", 2) == 0 || std::strncmp(val, "ES", 2) == 0) {
                g_isSpanish = true;
                return;
            }
            if (std::strncmp(val, "en", 2) == 0 || std::strncmp(val, "EN", 2) == 0) {
                g_isSpanish = false;
                return;
            }
        }
    }
#ifdef _WIN32
    LANGID lid = GetUserDefaultUILanguage();
    g_isSpanish = ((lid & 0xFFu) == LANG_SPANISH);
#endif
}

enum ExitCode : int {
    EXIT_OK = 0,
    EXIT_ERR = 1,
    EXIT_AUTH = 2
};

std::wstring utf8ToWide(const std::string &utf8) {
    std::wstring out;
    size_t i = 0;
    while (i < utf8.size()) {
        uint8_t c = static_cast<uint8_t>(utf8[i]);
        uint32_t cp = 0;
        if (c < 0x80u) {
            cp = c;
            i += 1;
        } else if ((c & 0xE0u) == 0xC0u && i + 1 < utf8.size()) {
            cp = ((c & 0x1Fu) << 6) | (static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((c & 0xF0u) == 0xE0u && i + 2 < utf8.size()) {
            cp = ((c & 0x0Fu) << 12) |
                 ((static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((c & 0xF8u) == 0xF0u && i + 3 < utf8.size()) {
            cp = ((c & 0x07u) << 18) |
                 ((static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(utf8[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            cp = c;
            i += 1;
        }
#ifdef _WIN32
        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<wchar_t>(cp));
        } else {
            cp -= 0x10000u;
            out.push_back(static_cast<wchar_t>(0xD800u + (cp >> 10)));
            out.push_back(static_cast<wchar_t>(0xDC00u + (cp & 0x3FFu)));
        }
#else
        out.push_back(static_cast<wchar_t>(cp));
#endif
    }
    return out;
}

#ifdef _WIN32
std::string wideToUtf8(const wchar_t *wstr, int wlen) {
    if (!wstr || wlen == 0) {
        return "";
    }
    int utf8Len = WideCharToMultiByte(CP_UTF8, 0, wstr, wlen, nullptr, 0, nullptr, nullptr);
    if (utf8Len <= 0) {
        return "";
    }
    std::string out(static_cast<size_t>(utf8Len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, wlen, &out[0], utf8Len, nullptr, nullptr);
    return out;
}
#endif

FILE *openFileUtf8(const std::string &path, const char *mode) {
#ifdef _WIN32
    std::wstring wpath = utf8ToWide(path);
    std::wstring wmode;
    for (const char *p = mode; *p; ++p) {
        wmode.push_back(static_cast<wchar_t>(*p));
    }
    return _wfopen(wpath.c_str(), wmode.c_str());
#else
    return std::fopen(path.c_str(), mode);
#endif
}

int removeFileUtf8(const std::string &path) {
#ifdef _WIN32
    return _wremove(utf8ToWide(path).c_str());
#else
    return std::remove(path.c_str());
#endif
}

bool fileExists(const std::string &path) {
    FILE *f = openFileUtf8(path, "rb");
    if (f) {
        std::fclose(f);
        return true;
    }
    return false;
}

#ifdef _WIN32
HANDLE openConsoleInput() {
    return CreateFileA(
        "CONIN$",
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr
    );
}
#endif

bool isInteractiveTty() {
#ifdef _WIN32
    HANDLE h = CreateFileA("CONIN$", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD mode = 0;
    bool ok = (GetConsoleMode(h, &mode) != FALSE);
    CloseHandle(h);
    return ok;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

bool readLineFromTtyHidden(const char *prompt, std::string &out) {
    out.clear();
#ifdef _WIN32
    HANDLE hConIn = openConsoleInput();
    if (hConIn == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD oldMode = 0;
    if (!GetConsoleMode(hConIn, &oldMode)) {
        CloseHandle(hConIn);
        return false;
    }
    std::fprintf(stderr, "%s", prompt);
    std::fflush(stderr);

    DWORD newMode = (oldMode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;
    SetConsoleMode(hConIn, newMode);

    wchar_t wbuf[512]{};
    DWORD readChars = 0;
    BOOL ok = ReadConsoleW(hConIn, wbuf, 511, &readChars, nullptr);
    SetConsoleMode(hConIn, oldMode);
    CloseHandle(hConIn);
    std::fprintf(stderr, "\n");

    if (!ok) {
        aegis::secureWipe(wbuf, sizeof(wbuf));
        return false;
    }
    size_t wlen = static_cast<size_t>(readChars);
    while (wlen > 0 && (wbuf[wlen - 1] == L'\n' || wbuf[wlen - 1] == L'\r')) {
        --wlen;
    }
    out = wideToUtf8(wbuf, static_cast<int>(wlen));
    aegis::secureWipe(wbuf, sizeof(wbuf));
    return true;
#else
    FILE *tty = std::fopen("/dev/tty", "r+");
    if (!tty) {
        return false;
    }
    int fd = fileno(tty);
    termios oldT{}, newT{};
    if (tcgetattr(fd, &oldT) != 0) {
        std::fclose(tty);
        return false;
    }
    std::fprintf(stderr, "%s", prompt);
    std::fflush(stderr);

    newT = oldT;
    newT.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(fd, TCSAFLUSH, &newT);

    char buf[512]{};
    bool ok = (std::fgets(buf, sizeof(buf), tty) != nullptr);
    tcsetattr(fd, TCSANOW, &oldT);
    std::fclose(tty);
    std::fprintf(stderr, "\n");

    if (!ok) {
        aegis::secureWipe(buf, sizeof(buf));
        return false;
    }
    size_t len = std::strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        --len;
    }
    out.assign(buf, len);
    aegis::secureWipe(buf, sizeof(buf));
    return true;
#endif
}

bool readPasswordPrompt(bool confirmTwice, bool passwordStdin, bool stdinBusy, std::string &outPwd) {
    outPwd.clear();
    if (passwordStdin) {
        if (stdinBusy) {
            std::fprintf(stderr, "%s\n", tr(
                "Error: --password-stdin no puede usarse cuando stdin tambien lee datos ('-').",
                "Error: --password-stdin cannot be used when stdin is also reading data ('-')."));
            return false;
        }
        int ch = 0;
        while ((ch = std::fgetc(stdin)) != EOF) {
            if (ch == '\n') {
                break;
            }
            if (ch != '\r') {
                outPwd.push_back(static_cast<char>(ch));
            }
        }
        if (outPwd.empty()) {
            std::fprintf(stderr, "%s\n", tr(
                "Error: no se pudo leer la contrasena desde stdin.",
                "Error: failed to read password from stdin."));
            return false;
        }
        return true;
    }

    if (!readLineFromTtyHidden(tr("Contrasena: ", "Password: "), outPwd)) {
        std::fprintf(stderr, "%s\n", tr(
            "Error: no hay TTY disponible; usa --password-stdin en scripts.",
            "Error: no TTY available; use --password-stdin in scripts."));
        return false;
    }
    if (outPwd.empty()) {
        std::fprintf(stderr, "%s\n", tr(
            "Error: la contrasena no puede estar vacia.",
            "Error: password cannot be empty."));
        return false;
    }
    if (confirmTwice) {
        std::string second;
        if (!readLineFromTtyHidden(tr("Confirmar contrasena: ", "Confirm password: "), second)) {
            aegis::secureWipeString(outPwd);
            outPwd.clear();
            return false;
        }
        bool match = (outPwd == second);
        aegis::secureWipeString(second);
        if (!match) {
            aegis::secureWipeString(outPwd);
            outPwd.clear();
            std::fprintf(stderr, "%s\n", tr(
                "Error: las contrasenas no coinciden.",
                "Error: passwords do not match."));
            return false;
        }
    }
    return true;
}

bool askYesNo(const char *prompt) {
    if (!isInteractiveTty()) {
        return false;
    }
#ifdef _WIN32
    HANDLE hConIn = openConsoleInput();
    if (hConIn == INVALID_HANDLE_VALUE) {
        return false;
    }
    std::fprintf(stderr, "%s", prompt);
    std::fflush(stderr);
    wchar_t wbuf[32]{};
    DWORD n = 0;
    BOOL ok = ReadConsoleW(hConIn, wbuf, 31, &n, nullptr);
    CloseHandle(hConIn);
    if (!ok || n == 0) {
        return false;
    }
    return wbuf[0] == L's' || wbuf[0] == L'S' || wbuf[0] == L'y' || wbuf[0] == L'Y';
#else
    FILE *tty = std::fopen("/dev/tty", "r");
    if (!tty) {
        return false;
    }
    std::fprintf(stderr, "%s", prompt);
    std::fflush(stderr);
    char buf[32]{};
    bool ok = (std::fgets(buf, sizeof(buf), tty) != nullptr);
    std::fclose(tty);
    if (!ok) {
        return false;
    }
    char c = static_cast<char>(std::tolower(static_cast<unsigned char>(buf[0])));
    return c == 's' || c == 'y';
#endif
}

bool readInputBytes(const std::string &path, std::vector<uint8_t> &out) {
    out.clear();
    if (path == "-") {
        uint8_t buf[STREAM_CHUNK_BYTES]{};
        while (true) {
            size_t n = std::fread(buf, 1, sizeof(buf), stdin);
            if (n > 0) {
                if (out.size() + n > MAX_IN_MEMORY_FILE_BYTES) {
                    aegis::secureWipe(buf, sizeof(buf));
                    aegis::secureWipeBytes(out);
                    out.clear();
                    std::fprintf(stderr, "%s\n", tr("Error: entrada supera el limite de 96 MiB en memoria.", "Error: input exceeds 96 MiB in-memory limit."));
                    return false;
                }
                out.insert(out.end(), buf, buf + n);
            }
            if (n < sizeof(buf)) {
                break;
            }
        }
        aegis::secureWipe(buf, sizeof(buf));
        return !std::ferror(stdin);
    }

    FILE *f = openFileUtf8(path, "rb");
    if (!f) {
        std::fprintf(stderr, tr("Error: no se pudo abrir '%s'.\n", "Error: failed to open '%s'.\n"), path.c_str());
        return false;
    }
    std::fseek(f, 0, SEEK_END);
    long long sz =
#ifdef _WIN32
        _ftelli64(f);
#else
        static_cast<long long>(ftello(f));
#endif
    std::fseek(f, 0, SEEK_SET);
    if (sz < 0 || static_cast<unsigned long long>(sz) > MAX_IN_MEMORY_FILE_BYTES) {
        std::fclose(f);
        std::fprintf(stderr, "%s\n", tr("Error: archivo invalido o supera el limite de 96 MiB.", "Error: invalid file or exceeds 96 MiB limit."));
        return false;
    }

    out.resize(static_cast<size_t>(sz));
    size_t total = 0;
    while (total < out.size()) {
        size_t n = std::fread(out.data() + total, 1, out.size() - total, f);
        if (n == 0) {
            break;
        }
        total += n;
    }
    bool err = (std::ferror(f) != 0) || (total != out.size());
    std::fclose(f);
    if (err) {
        aegis::secureWipeBytes(out);
        out.clear();
        std::fprintf(stderr, "Error leyendo '%s'.\n", path.c_str());
        return false;
    }
    return true;
}

bool readInputText(const std::string &path, std::string &out) {
    std::vector<uint8_t> bytes;
    if (!readInputBytes(path, bytes)) {
        return false;
    }
    out.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    aegis::secureWipeBytes(bytes);
    return true;
}

bool flushAndSyncFile(FILE *f) {
    if (std::fflush(f) != 0) {
        return false;
    }
#ifdef _WIN32
    return _commit(_fileno(f)) == 0;
#else
    if (fsync(fileno(f)) == 0) {
        return true;
    }
    return errno == EINVAL || errno == EROFS;
#endif
}

bool writeOutputBytes(const std::string &path, const uint8_t *data, size_t len, bool toStdout, bool force, bool restrictPerm) {
    if (toStdout || path == "-") {
        size_t written = 0;
        while (written < len) {
            size_t n = std::fwrite(data + written, 1, len - written, stdout);
            if (n == 0) {
                std::fprintf(stderr, "Error escribiendo en stdout.\n");
                return false;
            }
            written += n;
        }
        std::fflush(stdout);
        return !std::ferror(stdout);
    }

#ifdef _WIN32
    (void)restrictPerm;
    std::wstring wpath = utf8ToWide(path);
    DWORD disp = force ? CREATE_ALWAYS : CREATE_NEW;
    HANDLE hFile = CreateFileW(wpath.c_str(), GENERIC_WRITE, 0, nullptr, disp, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (!force && (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS)) {
            std::fprintf(stderr, tr("Error: '%s' ya existe. Usa -f/--force para sobrescribir.\n", "Error: '%s' already exists. Use -f/--force to overwrite.\n"), path.c_str());
        } else {
            std::fprintf(stderr, tr("Error: no se pudo crear '%s'.\n", "Error: failed to create '%s'.\n"), path.c_str());
        }
        return false;
    }
    size_t written = 0;
    bool ok = true;
    while (written < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - written, 16ULL * 1024ULL * 1024ULL));
        DWORD nw = 0;
        if (!WriteFile(hFile, data + written, chunk, &nw, nullptr) || nw == 0) {
            ok = false;
            break;
        }
        written += nw;
    }
    if (ok) {
        ok = (FlushFileBuffers(hFile) != FALSE);
    }
    CloseHandle(hFile);
    if (!ok) {
        removeFileUtf8(path);
        std::fprintf(stderr, "Error escribiendo '%s'.\n", path.c_str());
        return false;
    }
    return true;
#else
    // Create atomically with restricted 0600 mode from byte 0 when writing private keys.
    mode_t fmode = restrictPerm ? (S_IRUSR | S_IWUSR) : (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    int flags = O_WRONLY | O_CREAT | (force ? O_TRUNC : O_EXCL);
    int fd = open(path.c_str(), flags, fmode);
    if (fd < 0) {
        if (!force && errno == EEXIST) {
            std::fprintf(stderr, tr("Error: '%s' ya existe. Usa -f/--force para sobrescribir.\n", "Error: '%s' already exists. Use -f/--force to overwrite.\n"), path.c_str());
        } else {
            std::fprintf(stderr, tr("Error: no se pudo crear '%s'.\n", "Error: failed to create '%s'.\n"), path.c_str());
        }
        return false;
    }
    if (restrictPerm) {
        fchmod(fd, S_IRUSR | S_IWUSR);
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        removeFileUtf8(path);
        std::fprintf(stderr, tr("Error: no se pudo abrir stream para '%s'.\n", "Error: failed to open stream for '%s'.\n"), path.c_str());
        return false;
    }

    size_t written = 0;
    while (written < len) {
        size_t n = std::fwrite(data + written, 1, len - written, f);
        if (n == 0) {
            break;
        }
        written += n;
    }
    bool ok = (written == len) && !std::ferror(f) && flushAndSyncFile(f);
    std::fclose(f);

    if (!ok) {
        removeFileUtf8(path);
        std::fprintf(stderr, "Error escribiendo '%s'.\n", path.c_str());
        return false;
    }
    return true;
#endif
}

bool secureShredFile(const std::string &path) {
    FILE *f = openFileUtf8(path, "r+b");
    if (!f) {
        std::fprintf(stderr, tr("Advertencia: no se pudo abrir '%s' para borrado seguro.\n", "Warning: failed to open '%s' for secure shredding.\n"), path.c_str());
        return false;
    }
    std::fseek(f, 0, SEEK_END);
    long long sz =
#ifdef _WIN32
        _ftelli64(f);
#else
        static_cast<long long>(ftello(f));
#endif
    std::fseek(f, 0, SEEK_SET);

    if (sz > 0) {
        std::vector<uint8_t> noise(STREAM_CHUNK_BYTES);
        long long remaining = sz;
        while (remaining > 0) {
            size_t chunk = static_cast<size_t>(std::min<long long>(remaining, static_cast<long long>(noise.size())));
            if (!aegis::randomBytes(noise.data(), chunk)) {
                std::memset(noise.data(), 0, chunk);
            }
            if (std::fwrite(noise.data(), 1, chunk, f) != chunk) {
                break;
            }
            remaining -= static_cast<long long>(chunk);
        }
        aegis::secureWipeBytes(noise);
        flushAndSyncFile(f);
    }
    std::fclose(f);

    if (removeFileUtf8(path) != 0) {
        std::fprintf(stderr, tr("Advertencia: no se pudo eliminar '%s'.\n", "Warning: failed to remove '%s'.\n"), path.c_str());
        return false;
    }
    return true;
}

bool requireArg(size_t &i, const std::vector<std::string> &args, const char *flag, std::string &out) {
    if (i + 1 >= args.size()) {
        std::fprintf(stderr, tr("Error: '%s' requiere un argumento.\n", "Error: '%s' requires an argument.\n"), flag);
        return false;
    }
    out = args[++i];
    return true;
}

bool parseUintRange(const std::string &s, uint32_t minVal, uint32_t maxVal, const char *flag, uint32_t &out) {
    if (s.empty()) {
        std::fprintf(stderr, tr("Error: valor invalido para '%s'.\n", "Error: invalid value for '%s'.\n"), flag);
        return false;
    }
    char *endPtr = nullptr;
    errno = 0;
    unsigned long val = std::strtoul(s.c_str(), &endPtr, 10);
    if (errno != 0 || endPtr == s.c_str() || *endPtr != '\0' || val < minVal || val > maxVal) {
        std::fprintf(stderr, tr("Error: '%s' requiere un entero entre %u y %u.\n", "Error: '%s' requires an integer between %u and %u.\n"), flag, minVal, maxVal);
        return false;
    }
    out = static_cast<uint32_t>(val);
    return true;
}

bool parseArgonProfile(const std::string &s, aegis::ArgonProfile &out) {
    if (s == "fast") { out = aegis::ArgonProfile::Fast; return true; }
    if (s == "standard") { out = aegis::ArgonProfile::Standard; return true; }
    if (s == "paranoid") { out = aegis::ArgonProfile::Paranoid; return true; }
    if (s == "ultra") { out = aegis::ArgonProfile::Ultra; return true; }
    return false;
}

bool parseHashAlgo(const std::string &s, aegis::HashAlgorithm &out) {
    if (s == "blake2b-256") { out = aegis::HashAlgorithm::Blake2b_256; return true; }
    if (s == "blake2b-512") { out = aegis::HashAlgorithm::Blake2b_512; return true; }
    if (s == "sha3-256") { out = aegis::HashAlgorithm::Sha3_256; return true; }
    if (s == "sha3-512") { out = aegis::HashAlgorithm::Sha3_512; return true; }
    return false;
}

bool loadKeyfileIfGiven(const std::string &keyfilePath, aegis::KeyfileDigest &outDigest, bool &hasKeyfile) {
    outDigest.wipe();
    hasKeyfile = false;
    if (keyfilePath.empty()) {
        return true;
    }
    if (!aegis::computeKeyfileDigestFromFile(utf8ToWide(keyfilePath), outDigest)) {
        std::fprintf(stderr, tr("Error: no se pudo leer el keyfile '%s' (vacio o inaccesible).\n", "Error: failed to read keyfile '%s' (empty or inaccessible).\n"), keyfilePath.c_str());
        return false;
    }
    hasKeyfile = true;
    return true;
}

const char *statusToString(aegis::CryptoStatus st) {
    switch (st) {
    case aegis::CryptoStatus::Ok: return "OK";
    case aegis::CryptoStatus::InvalidFormat: return tr("Formato invalido o corrupto", "Invalid or corrupted format");
    case aegis::CryptoStatus::UnsupportedVersion: return tr("Version de formato no soportada", "Unsupported format version");
    case aegis::CryptoStatus::AuthFailed: return tr("Autenticacion fallida (contrasena, keyfile o llave incorrecta)", "Authentication failed (wrong password, keyfile, or key)");
    case aegis::CryptoStatus::CompressionError: return tr("Error de compresion/descompresion", "Compression/decompression error");
    case aegis::CryptoStatus::DecompressionLimit: return tr("Limite de descompresion excedido", "Decompression limit exceeded");
    case aegis::CryptoStatus::RngError: return tr("Error del generador aleatorio del sistema", "System RNG error");
    case aegis::CryptoStatus::KeyfileReadError: return tr("Error leyendo el keyfile", "Error reading keyfile");
    case aegis::CryptoStatus::InvalidKey: return tr("Llave publica o privada invalida", "Invalid public or private key");
    }
    return tr("Error desconocido", "Unknown error");
}

void printHelp() {
    if (g_isSpanish) {
        std::printf(
            "aegis v%s - Cifrado poscuantico y autenticado (NppAegis CLI)\n\n"
            "Uso:\n"
            "  aegis <comando> [opciones]\n\n"
            "Comandos:\n"
            "  encrypt, enc <archivo|->   Cifra un archivo (binario .aegis por defecto)\n"
            "  decrypt, dec <archivo|->   Descifra un archivo (auto-detecta binario o armor)\n"
            "  keygen                     Genera par de llaves poscuantico ML-KEM-1024 + X25519\n"
            "  gen                        Genera contrasena aleatoria o frase Diceware\n"
            "  hash <archivo|->           Calcula hash en streaming (64 KiB RAM constante)\n"
            "  inspect, info <archivo|->  Muestra metadatos del sobre sin pedir contrasena\n"
            "  --lang <es|en>             Fuerza idioma de la CLI (o env AEGIS_LANG)\n"
            "  --help, -h                 Muestra esta ayuda\n"
            "  --version, -v              Muestra la version\n\n"
            "Opciones de encrypt / enc:\n"
            "  -o <ruta>                  Archivo de salida (defecto: <archivo>.aegis)\n"
            "  --stdout                   Escribe el resultado en stdout\n"
            "  -k <keyfile>               Archivo llave adicional (BLAKE2b-512)\n"
            "  -p <perfil>                Perfil Argon2id: fast|standard|paranoid|ultra (defecto: standard)\n"
            "  --pub <archivo.pub>        Cifrado hibrido poscuantico para un destinatario\n"
            "  --armor                    Salida en texto ASCII Armor (compatible con Notepad++)\n"
            "  --compress                 Comprime el payload con zlib (>= 5 MiB) antes de cifrar\n"
            "  --shred                    Sobrescribe con CSPRNG y borra el original tras cifrar*\n"
            "  --keep                     Conserva el original sin preguntar\n"
            "  -f, --force                Sobrescribe el archivo de salida si existe\n"
            "  -y, --yes                  Omite confirmacion si la contrasena es debil\n"
            "  --password-stdin           Lee la contrasena desde la primera linea de stdin\n\n"
            "Opciones de decrypt / dec:\n"
            "  -o <ruta>                  Archivo de salida (defecto: quita .aegis)\n"
            "  --stdout                   Escribe el texto plano en stdout\n"
            "  -k <keyfile>               Keyfile requerido por el sobre o la llave privada\n"
            "  --priv <archivo.key>       Llave privada para descifrar sobres hibridos\n"
            "  -f, --force                Sobrescribe el archivo de salida si existe\n"
            "  --password-stdin           Lee la contrasena desde la primera linea de stdin\n\n"
            "Opciones de keygen:\n"
            "  -o <prefijo>               Prefijo de salida <prefijo>.pub/.key (defecto: aegis_key)\n"
            "  -k <keyfile>               Proteger tambien la llave privada con keyfile\n"
            "  -p <perfil>                Perfil Argon2id para cifrar .key (defecto: standard)\n"
            "  -f, --force                Sobrescribe .pub/.key si ya existen\n"
            "  -y, --yes                  Omite aviso de contrasena debil\n"
            "  --password-stdin           Lee la contrasena desde stdin\n\n"
            "Opciones de gen:\n"
            "  --pwd | --diceware         Tipo de generador (defecto: --pwd)\n"
            "  --len <N>                  Longitud de contrasena (8..128, defecto: 20)\n"
            "  --no-ambig                 Excluye caracteres ambiguos (0/O/o, 1/I/l)\n"
            "  --no-symbols               Solo letras y digitos\n"
            "  --es | --en                Diccionario Diceware (defecto: --es)\n"
            "  --wordlist <ruta>          Diccionario Diceware personalizado\n"
            "  --words <N>                Numero de palabras (3..16, defecto: 6)\n"
            "  --sep <texto>              Separador Diceware (defecto: -)\n"
            "  --cap                      Capitaliza palabras Diceware\n"
            "  --num                      Anade digito aleatorio al final\n\n"
            "Opciones de hash:\n"
            "  --algo <nombre>            blake2b-256 (defecto) | blake2b-512 | sha3-256 | sha3-512\n\n"
            "*Nota SSD/CoW: en discos SSD, NVMe o sistemas CoW (Btrfs/ZFS), el wear-leveling del\n"
            " controlador puede retener bloques fisicos antiguos tras --shred.\n",
            AEGIS_CLI_VERSION
        );
    } else {
        std::printf(
            "aegis v%s - Authenticated & Post-Quantum Encryption (NppAegis CLI)\n\n"
            "Usage:\n"
            "  aegis <command> [options]\n\n"
            "Commands:\n"
            "  encrypt, enc <file|->      Encrypt a file (binary .aegis by default)\n"
            "  decrypt, dec <file|->      Decrypt a file (auto-detects binary or armor)\n"
            "  keygen                     Generate post-quantum ML-KEM-1024 + X25519 keypair\n"
            "  gen                        Generate random password or Diceware passphrase\n"
            "  hash <file|->              Compute streaming hash (64 KiB constant RAM)\n"
            "  inspect, info <file|->     Show envelope metadata without a password\n"
            "  --lang <es|en>             Force CLI language (or env AEGIS_LANG)\n"
            "  --help, -h                 Show this help\n"
            "  --version, -v              Show version\n\n"
            "Options for encrypt / enc:\n"
            "  -o <path>                  Output file (default: <file>.aegis)\n"
            "  --stdout                   Write output to stdout\n"
            "  -k <keyfile>               Additional keyfile (BLAKE2b-512)\n"
            "  -p <profile>               Argon2id profile: fast|standard|paranoid|ultra (default: standard)\n"
            "  --pub <file.pub>           Post-quantum hybrid encryption for a recipient\n"
            "  --armor                    Output ASCII Armor text (Notepad++ compatible)\n"
            "  --compress                 Compress payload with zlib (>= 5 MiB) before encrypting\n"
            "  --shred                    Overwrite with CSPRNG and delete original after encrypting*\n"
            "  --keep                     Keep original file without prompting\n"
            "  -f, --force                Overwrite output file if it exists\n"
            "  -y, --yes                  Skip weak-password confirmation prompt\n"
            "  --password-stdin           Read password from the first line of stdin\n\n"
            "Options for decrypt / dec:\n"
            "  -o <path>                  Output file (default: strips .aegis)\n"
            "  --stdout                   Write plaintext to stdout\n"
            "  -k <keyfile>               Keyfile required by envelope or private key\n"
            "  --priv <file.key>          Private key to decrypt hybrid envelopes\n"
            "  -f, --force                Overwrite output file if it exists\n"
            "  --password-stdin           Read password from the first line of stdin\n\n"
            "Options for keygen:\n"
            "  -o <prefix>                Output prefix <prefix>.pub/.key (default: aegis_key)\n"
            "  -k <keyfile>               Also protect private key with a keyfile\n"
            "  -p <profile>               Argon2id profile for .key (default: standard)\n"
            "  -f, --force                Overwrite .pub/.key if they already exist\n"
            "  -y, --yes                  Skip weak-password warning\n"
            "  --password-stdin           Read password from stdin\n\n"
            "Options for gen:\n"
            "  --pwd | --diceware         Generator mode (default: --pwd)\n"
            "  --len <N>                  Password length (8..128, default: 20)\n"
            "  --no-ambig                 Exclude ambiguous characters (0/O/o, 1/I/l)\n"
            "  --no-symbols               Letters and digits only\n"
            "  --es | --en                Diceware wordlist (default: --es)\n"
            "  --wordlist <path>          Custom Diceware wordlist\n"
            "  --words <N>                Number of words (3..16, default: 6)\n"
            "  --sep <text>               Diceware separator (default: -)\n"
            "  --cap                      Capitalize Diceware words\n"
            "  --num                      Append a random digit\n\n"
            "Options for hash:\n"
            "  --algo <name>              blake2b-256 (default) | blake2b-512 | sha3-256 | sha3-512\n\n"
            "*SSD/CoW note: on SSDs, NVMe drives, or CoW filesystems (Btrfs/ZFS), controller\n"
            " wear-leveling may retain old physical blocks after --shred.\n",
            AEGIS_CLI_VERSION
        );
    }
}

int cmdEncrypt(const std::vector<std::string> &args) {
    std::string inputPath;
    std::string outputPath;
    std::string keyfilePath;
    std::string pubPath;
    std::string profileStr;
    aegis::ArgonProfile profile = aegis::ArgonProfile::Standard;
    bool profileExplicit = false;
    bool toStdout = false;
    bool armor = false;
    bool compress = false;
    bool shred = false;
    bool keep = false;
    bool force = false;
    bool yes = false;
    bool passwordStdin = false;

    for (size_t i = 2; i < args.size(); ++i) {
        const std::string &arg = args[i];
        if (arg == "-o") { if (!requireArg(i, args, "-o", outputPath)) return EXIT_ERR; }
        else if (arg == "-k") { if (!requireArg(i, args, "-k", keyfilePath)) return EXIT_ERR; }
        else if (arg == "--pub") { if (!requireArg(i, args, "--pub", pubPath)) return EXIT_ERR; }
        else if (arg == "-p") {
            if (!requireArg(i, args, "-p", profileStr)) return EXIT_ERR;
            if (!parseArgonProfile(profileStr, profile)) {
                std::fprintf(stderr, "%s\n", tr("Error: perfil Argon2id invalido.", "Error: invalid Argon2id profile."));
                return EXIT_ERR;
            }
            profileExplicit = true;
        }
        else if (arg == "--stdout") { toStdout = true; }
        else if (arg == "--armor") { armor = true; }
        else if (arg == "--compress") { compress = true; }
        else if (arg == "--shred") { shred = true; }
        else if (arg == "--keep") { keep = true; }
        else if (arg == "-f" || arg == "--force") { force = true; }
        else if (arg == "-y" || arg == "--yes") { yes = true; }
        else if (arg == "--password-stdin") { passwordStdin = true; }
        else if (arg == "-" || arg[0] != '-') {
            if (!inputPath.empty()) {
                std::fprintf(stderr, tr("Error: argumento inesperado '%s'.\n", "Error: unexpected argument '%s'.\n"), arg.c_str());
                return EXIT_ERR;
            }
            inputPath = arg;
        } else {
            std::fprintf(stderr, tr("Error: opcion desconocida '%s'.\n", "Error: unknown option '%s'.\n"), arg.c_str());
            return EXIT_ERR;
        }
    }

    if (inputPath.empty()) {
        std::fprintf(stderr, "%s\n", tr("Error: debes indicar un archivo de entrada o '-'.", "Error: please specify an input file or '-'."));
        return EXIT_ERR;
    }
    if (shred && keep) {
        std::fprintf(stderr, "%s\n", tr("Error: --shred y --keep son mutuamente excluyentes.", "Error: --shred and --keep are mutually exclusive."));
        return EXIT_ERR;
    }
    if (!pubPath.empty() && (!keyfilePath.empty() || profileExplicit)) {
        std::fprintf(stderr, "%s\n", tr("Error: -k y -p no aplican al modo hibrido --pub.", "Error: -k and -p do not apply to --pub hybrid mode."));
        return EXIT_ERR;
    }
    if (inputPath == "-" && outputPath.empty() && !toStdout) {
        toStdout = true;
    }
    if (!toStdout && outputPath.empty()) {
        outputPath = inputPath + ".aegis";
    }
    if (shred && !toStdout && inputPath == outputPath) {
        std::fprintf(stderr, "%s\n", tr("Error: --shred no puede usarse cuando entrada y salida son el mismo archivo.", "Error: --shred cannot be used when input and output are the same file."));
        return EXIT_ERR;
    }
    if (!toStdout && !force && fileExists(outputPath)) {
        std::fprintf(stderr, tr("Error: '%s' ya existe. Usa -f/--force para sobrescribir.\n", "Error: '%s' already exists. Use -f/--force to overwrite.\n"), outputPath.c_str());
        return EXIT_ERR;
    }

    std::vector<uint8_t> plainBytes;
    if (!readInputBytes(inputPath, plainBytes)) {
        return EXIT_ERR;
    }

    aegis::CryptoStatus st = aegis::CryptoStatus::Ok;
    std::vector<uint8_t> outRaw;
    std::string outArmor;

    if (!pubPath.empty()) {
        std::string pubText;
        if (!readInputText(pubPath, pubText)) {
            aegis::secureWipeBytes(plainBytes);
            return EXIT_ERR;
        }
        aegis::HybridPublicKey pub{};
        if (!aegis::importPublicKeyArmor(pubText, pub)) {
            aegis::secureWipeBytes(plainBytes);
            std::fprintf(stderr, tr("Error: llave publica invalida en '%s'.\n", "Error: invalid public key in '%s'.\n"), pubPath.c_str());
            return EXIT_ERR;
        }
        if (armor) {
            std::string plainStr(reinterpret_cast<const char *>(plainBytes.data()), plainBytes.size());
            st = aegis::encryptHybrid(plainStr, pub, compress, outArmor);
            aegis::secureWipeString(plainStr);
        } else {
            st = aegis::encryptHybridRaw(plainBytes.data(), plainBytes.size(), pub, compress, outRaw);
        }
    } else {
        aegis::KeyfileDigest kf;
        bool hasKf = false;
        if (!loadKeyfileIfGiven(keyfilePath, kf, hasKf)) {
            aegis::secureWipeBytes(plainBytes);
            return EXIT_ERR;
        }
        std::string pwd;
        if (!readPasswordPrompt(!passwordStdin, passwordStdin, inputPath == "-", pwd)) {
            aegis::secureWipeBytes(plainBytes);
            kf.wipe();
            return EXIT_ERR;
        }
        auto strength = aegis::estimatePasswordStrength(pwd);
        if (strength.level == aegis::PasswordStrengthLevel::Weak && !yes && !passwordStdin) {
            std::fprintf(stderr, tr("Advertencia: contrasena debil (%d/100).\n", "Warning: weak password (%d/100).\n"), strength.score);
            if (!askYesNo("Continuar de todos modos? [s/N]: ")) {
                aegis::secureWipeString(pwd);
                aegis::secureWipeBytes(plainBytes);
                kf.wipe();
                return EXIT_ERR;
            }
        }
        if (armor) {
            std::string plainStr(reinterpret_cast<const char *>(plainBytes.data()), plainBytes.size());
            st = aegis::encryptPasswordWithDigest(plainStr, pwd, hasKf ? &kf : nullptr, profile, compress, outArmor);
            aegis::secureWipeString(plainStr);
        } else {
            st = aegis::encryptPasswordRawWithDigest(plainBytes.data(), plainBytes.size(), pwd, hasKf ? &kf : nullptr, profile, compress, outRaw);
        }
        aegis::secureWipeString(pwd);
        kf.wipe();
    }

    aegis::secureWipeBytes(plainBytes);
    if (st != aegis::CryptoStatus::Ok) {
        std::fprintf(stderr, "Error al cifrar: %s\n", statusToString(st));
        return EXIT_ERR;
    }

    bool wrote = armor
        ? writeOutputBytes(outputPath, reinterpret_cast<const uint8_t *>(outArmor.data()), outArmor.size(), toStdout, force, false)
        : writeOutputBytes(outputPath, outRaw.data(), outRaw.size(), toStdout, force, false);
    if (!wrote) {
        return EXIT_ERR;
    }

    if (!toStdout) {
        std::fprintf(stderr, tr("Cifrado correctamente: %s\n", "Encrypted successfully: %s\n"), outputPath.c_str());
    }

    if (inputPath != "-") {
        if (shred) {
            if (secureShredFile(inputPath)) {
                std::fprintf(stderr, tr("Original borrado de forma segura: %s\n", "Original securely shredded: %s\n"), inputPath.c_str());
            }
        } else if (!keep && !toStdout && !passwordStdin && isInteractiveTty()) {
            if (askYesNo(tr("Borrar el original de forma segura? [s/N]: ", "Securely shred original? [y/N]: "))) {
                if (secureShredFile(inputPath)) {
                    std::fprintf(stderr, tr("Original borrado de forma segura: %s\n", "Original securely shredded: %s\n"), inputPath.c_str());
                }
            }
        }
    }
    return EXIT_OK;
}

int cmdDecrypt(const std::vector<std::string> &args) {
    std::string inputPath;
    std::string outputPath;
    std::string keyfilePath;
    std::string privPath;
    bool toStdout = false;
    bool force = false;
    bool passwordStdin = false;

    for (size_t i = 2; i < args.size(); ++i) {
        const std::string &arg = args[i];
        if (arg == "-o") { if (!requireArg(i, args, "-o", outputPath)) return EXIT_ERR; }
        else if (arg == "-k") { if (!requireArg(i, args, "-k", keyfilePath)) return EXIT_ERR; }
        else if (arg == "--priv") { if (!requireArg(i, args, "--priv", privPath)) return EXIT_ERR; }
        else if (arg == "--stdout") { toStdout = true; }
        else if (arg == "-f" || arg == "--force") { force = true; }
        else if (arg == "--password-stdin") { passwordStdin = true; }
        else if (arg == "-" || arg[0] != '-') {
            if (!inputPath.empty()) {
                std::fprintf(stderr, tr("Error: argumento inesperado '%s'.\n", "Error: unexpected argument '%s'.\n"), arg.c_str());
                return EXIT_ERR;
            }
            inputPath = arg;
        } else {
            std::fprintf(stderr, tr("Error: opcion desconocida '%s'.\n", "Error: unknown option '%s'.\n"), arg.c_str());
            return EXIT_ERR;
        }
    }

    if (inputPath.empty()) {
        std::fprintf(stderr, "%s\n", tr("Error: debes indicar un archivo de entrada o '-'.", "Error: please specify an input file or '-'."));
        return EXIT_ERR;
    }

    if (inputPath == "-" && outputPath.empty() && !toStdout) {
        toStdout = true;
    }
    if (!toStdout && outputPath.empty()) {
        const std::string ext = ".aegis";
        if (inputPath.size() > ext.size() &&
            inputPath.compare(inputPath.size() - ext.size(), ext.size(), ext) == 0) {
            outputPath = inputPath.substr(0, inputPath.size() - ext.size());
        } else {
            std::fprintf(stderr, "%s\n", tr("Error: especifica -o <ruta> o --stdout (la entrada no termina en .aegis).", "Error: specify -o <path> or --stdout (input does not end with .aegis)."));
            return EXIT_ERR;
        }
    }
    if (!toStdout && !force && fileExists(outputPath)) {
        std::fprintf(stderr, tr("Error: '%s' ya existe. Usa -f/--force para sobrescribir.\n", "Error: '%s' already exists. Use -f/--force to overwrite.\n"), outputPath.c_str());
        return EXIT_ERR;
    }

    std::string inData;
    if (!readInputText(inputPath, inData)) {
        return EXIT_ERR;
    }

    aegis::EnvelopeInfo info = aegis::inspectInput(inData);
    if (!info.valid) {
        std::fprintf(stderr, "%s\n", tr("Error: el archivo no contiene un sobre AEGIS valido.", "Error: file does not contain a valid AEGIS envelope."));
        return EXIT_ERR;
    }

    aegis::KeyfileDigest kf;
    bool hasKf = false;
    if (!loadKeyfileIfGiven(keyfilePath, kf, hasKf)) {
        return EXIT_ERR;
    }

    std::vector<uint8_t> plainBytes;
    aegis::CryptoStatus st = aegis::CryptoStatus::Ok;

    if (info.mode == aegis::EnvelopeMode::HybridPQ) {
        if (privPath.empty()) {
            std::fprintf(stderr, "%s\n", tr("Error: este archivo usa cifrado hibrido poscuantico; indica --priv <archivo.key>.", "Error: this file uses post-quantum hybrid encryption; provide --priv <file.key>."));
            kf.wipe();
            return EXIT_ERR;
        }
        std::string privArmor;
        if (!readInputText(privPath, privArmor)) {
            kf.wipe();
            return EXIT_ERR;
        }
        std::string pwd;
        if (!readPasswordPrompt(false, passwordStdin, inputPath == "-", pwd)) {
            aegis::secureWipeString(privArmor);
            kf.wipe();
            return EXIT_ERR;
        }
        aegis::HybridKeypair pair;
        st = aegis::importPrivateKeyArmorWithDigest(privArmor, pwd, hasKf ? &kf : nullptr, pair);
        aegis::secureWipeString(pwd);
        aegis::secureWipeString(privArmor);
        kf.wipe();

        if (st != aegis::CryptoStatus::Ok) {
            std::fprintf(stderr, "Error al abrir llave privada: %s\n", statusToString(st));
            return (st == aegis::CryptoStatus::AuthFailed || st == aegis::CryptoStatus::InvalidKey) ? EXIT_AUTH : EXIT_ERR;
        }
        st = aegis::decryptAnyHybrid(inData, pair, plainBytes);
        pair.wipe();
    } else {
        if (info.keyfileRequired && !hasKf) {
            std::fprintf(stderr, "%s\n", tr("Error: este sobre requiere keyfile (-k <keyfile>).", "Error: this envelope requires a keyfile (-k <keyfile>)."));
            kf.wipe();
            return EXIT_AUTH;
        }
        std::string pwd;
        if (!readPasswordPrompt(false, passwordStdin, inputPath == "-", pwd)) {
            kf.wipe();
            return EXIT_ERR;
        }
        st = aegis::decryptAnyPasswordWithDigest(inData, pwd, hasKf ? &kf : nullptr, plainBytes);
        aegis::secureWipeString(pwd);
        kf.wipe();
    }

    if (st != aegis::CryptoStatus::Ok) {
        aegis::secureWipeBytes(plainBytes);
        std::fprintf(stderr, "Error al descifrar: %s\n", statusToString(st));
        return (st == aegis::CryptoStatus::AuthFailed || st == aegis::CryptoStatus::InvalidKey) ? EXIT_AUTH : EXIT_ERR;
    }

    bool wrote = writeOutputBytes(outputPath, plainBytes.data(), plainBytes.size(), toStdout, force, false);
    aegis::secureWipeBytes(plainBytes);
    if (!wrote) {
        return EXIT_ERR;
    }
    if (!toStdout) {
        std::fprintf(stderr, tr("Descifrado correctamente: %s\n", "Decrypted successfully: %s\n"), outputPath.c_str());
    }
    return EXIT_OK;
}

int cmdKeygen(const std::vector<std::string> &args) {
    std::string prefix = "aegis_key";
    std::string keyfilePath;
    std::string profileStr;
    aegis::ArgonProfile profile = aegis::ArgonProfile::Standard;
    bool force = false;
    bool yes = false;
    bool passwordStdin = false;

    for (size_t i = 2; i < args.size(); ++i) {
        const std::string &arg = args[i];
        if (arg == "-o") { if (!requireArg(i, args, "-o", prefix)) return EXIT_ERR; }
        else if (arg == "-k") { if (!requireArg(i, args, "-k", keyfilePath)) return EXIT_ERR; }
        else if (arg == "-p") {
            if (!requireArg(i, args, "-p", profileStr)) return EXIT_ERR;
            if (!parseArgonProfile(profileStr, profile)) {
                std::fprintf(stderr, "%s\n", tr("Error: perfil Argon2id invalido.", "Error: invalid Argon2id profile."));
                return EXIT_ERR;
            }
        }
        else if (arg == "-f" || arg == "--force") { force = true; }
        else if (arg == "-y" || arg == "--yes") { yes = true; }
        else if (arg == "--password-stdin") { passwordStdin = true; }
        else {
            std::fprintf(stderr, tr("Error: opcion desconocida '%s'.\n", "Error: unknown option '%s'.\n"), arg.c_str());
            return EXIT_ERR;
        }
    }

    std::string pubOut = prefix + ".pub";
    std::string privOut = prefix + ".key";
    if (!force && (fileExists(pubOut) || fileExists(privOut))) {
        std::fprintf(stderr, tr("Error: '%s' o '%s' ya existe. Usa -f/--force para sobrescribir.\n", "Error: '%s' or '%s' already exists. Use -f/--force to overwrite.\n"), pubOut.c_str(), privOut.c_str());
        return EXIT_ERR;
    }

    aegis::KeyfileDigest kf;
    bool hasKf = false;
    if (!loadKeyfileIfGiven(keyfilePath, kf, hasKf)) {
        return EXIT_ERR;
    }

    std::string pwd;
    if (!readPasswordPrompt(!passwordStdin, passwordStdin, false, pwd)) {
        kf.wipe();
        return EXIT_ERR;
    }
    auto strength = aegis::estimatePasswordStrength(pwd);
    if (strength.level == aegis::PasswordStrengthLevel::Weak && !yes && !passwordStdin) {
        std::fprintf(stderr, tr("Advertencia: contrasena debil (%d/100).\n", "Warning: weak password (%d/100).\n"), strength.score);
        if (!askYesNo("Continuar de todos modos? [s/N]: ")) {
            aegis::secureWipeString(pwd);
            kf.wipe();
            return EXIT_ERR;
        }
    }

    aegis::HybridKeypair pair;
    aegis::CryptoStatus st = aegis::generateHybridKeypair(pair);
    if (st != aegis::CryptoStatus::Ok) {
        aegis::secureWipeString(pwd);
        kf.wipe();
        std::fprintf(stderr, "Error generando par de llaves: %s\n", statusToString(st));
        return EXIT_ERR;
    }

    std::string pubArmor = aegis::exportPublicKeyArmor(pair.pub);
    std::string privArmor;
    st = aegis::exportPrivateKeyArmorWithDigest(pair, pwd, hasKf ? &kf : nullptr, profile, privArmor);
    aegis::secureWipeString(pwd);
    kf.wipe();
    pair.wipe();

    if (st != aegis::CryptoStatus::Ok || pubArmor.empty()) {
        aegis::secureWipeString(privArmor);
        std::fprintf(stderr, "Error exportando llaves: %s\n", statusToString(st));
        return EXIT_ERR;
    }

    bool okPub = writeOutputBytes(pubOut, reinterpret_cast<const uint8_t *>(pubArmor.data()), pubArmor.size(), false, force, false);
    if (!okPub) {
        aegis::secureWipeString(privArmor);
        return EXIT_ERR;
    }
    bool okPriv = writeOutputBytes(privOut, reinterpret_cast<const uint8_t *>(privArmor.data()), privArmor.size(), false, force, true);
    aegis::secureWipeString(privArmor);
    if (!okPriv) {
        removeFileUtf8(pubOut);
        return EXIT_ERR;
    }
    std::fprintf(stderr, tr("Llave publica: %s\nLlave privada: %s\n", "Public key: %s\nPrivate key: %s\n"), pubOut.c_str(), privOut.c_str());
    return EXIT_OK;
}

int cmdGen(const std::vector<std::string> &args) {
    bool diceware = false;
    aegis::PasswordGenOptions pwdOpts{};
    aegis::PassphraseGenOptions passOpts{};
    passOpts.wordCount = 6;

    for (size_t i = 2; i < args.size(); ++i) {
        const std::string &arg = args[i];
        std::string val;
        if (arg == "--pwd") { diceware = false; }
        else if (arg == "--diceware") { diceware = true; }
        else if (arg == "--len") {
            if (!requireArg(i, args, "--len", val)) return EXIT_ERR;
            if (!parseUintRange(val, 8u, 128u, "--len", pwdOpts.length)) return EXIT_ERR;
        }
        else if (arg == "--no-ambig") { pwdOpts.excludeAmbiguous = true; }
        else if (arg == "--no-symbols") { pwdOpts.useSymbols = false; }
        else if (arg == "--es") { diceware = true; passOpts.source = aegis::WordlistSource::Spanish; }
        else if (arg == "--en") { diceware = true; passOpts.source = aegis::WordlistSource::English; }
        else if (arg == "--wordlist") {
            if (!requireArg(i, args, "--wordlist", val)) return EXIT_ERR;
            diceware = true;
            passOpts.source = aegis::WordlistSource::CustomFile;
            passOpts.customFilePath = utf8ToWide(val);
        }
        else if (arg == "--words") {
            if (!requireArg(i, args, "--words", val)) return EXIT_ERR;
            diceware = true;
            if (!parseUintRange(val, 3u, 16u, "--words", passOpts.wordCount)) return EXIT_ERR;
        }
        else if (arg == "--sep") {
            diceware = true;
            if (!requireArg(i, args, "--sep", passOpts.separator)) return EXIT_ERR;
        }
        else if (arg == "--cap") { diceware = true; passOpts.capitalize = true; }
        else if (arg == "--num") { diceware = true; passOpts.appendDigit = true; }
        else {
            std::fprintf(stderr, tr("Error: opcion desconocida '%s'.\n", "Error: unknown option '%s'.\n"), arg.c_str());
            return EXIT_ERR;
        }
    }

    std::string generated;
    bool ok = diceware
        ? aegis::generatePassphrase(passOpts, generated)
        : aegis::generateRandomPassword(pwdOpts, generated);

    if (!ok || generated.empty()) {
        std::fprintf(stderr, "Error generando contrasena.\n");
        return EXIT_ERR;
    }
    std::printf("%s\n", generated.c_str());
    aegis::secureWipeString(generated);
    return EXIT_OK;
}

int cmdHash(const std::vector<std::string> &args) {
    std::string inputPath;
    std::string algoStr;
    aegis::HashAlgorithm algo = aegis::HashAlgorithm::Blake2b_256;

    for (size_t i = 2; i < args.size(); ++i) {
        const std::string &arg = args[i];
        if (arg == "--algo") {
            if (!requireArg(i, args, "--algo", algoStr)) return EXIT_ERR;
            if (!parseHashAlgo(algoStr, algo)) {
                std::fprintf(stderr, "%s\n", tr("Error: algoritmo invalido (usa blake2b-256|blake2b-512|sha3-256|sha3-512).", "Error: invalid algorithm (use blake2b-256|blake2b-512|sha3-256|sha3-512)."));
                return EXIT_ERR;
            }
        } else if (arg == "-" || arg[0] != '-') {
            if (!inputPath.empty()) {
                std::fprintf(stderr, tr("Error: argumento inesperado '%s'.\n", "Error: unexpected argument '%s'.\n"), arg.c_str());
                return EXIT_ERR;
            }
            inputPath = arg;
        } else {
            std::fprintf(stderr, tr("Error: opcion desconocida '%s'.\n", "Error: unknown option '%s'.\n"), arg.c_str());
            return EXIT_ERR;
        }
    }

    if (inputPath.empty()) {
        std::fprintf(stderr, "%s\n", tr("Error: indica un archivo o '-' para stdin.", "Error: specify a file or '-' for stdin."));
        return EXIT_ERR;
    }

    FILE *f = (inputPath == "-") ? stdin : openFileUtf8(inputPath, "rb");
    if (!f) {
        std::fprintf(stderr, tr("Error: no se pudo abrir '%s'.\n", "Error: failed to open '%s'.\n"), inputPath.c_str());
        return EXIT_ERR;
    }

    aegis::HashStream hs(algo);
    uint8_t buf[STREAM_CHUNK_BYTES]{};
    while (true) {
        size_t n = std::fread(buf, 1, sizeof(buf), f);
        if (n > 0) {
            hs.update(buf, n);
        }
        if (n < sizeof(buf)) {
            break;
        }
    }
    bool err = (std::ferror(f) != 0);
    if (f != stdin) {
        std::fclose(f);
    }
    aegis::secureWipe(buf, sizeof(buf));
    if (err) {
        std::fprintf(stderr, "Error leyendo '%s'.\n", inputPath.c_str());
        return EXIT_ERR;
    }

    std::string hex = hs.finalizeHex();
    std::printf("%s  %s\n", hex.c_str(), inputPath.c_str());
    return EXIT_OK;
}

int cmdInspect(const std::vector<std::string> &args) {
    if (args.size() < 3) {
        std::fprintf(stderr, "%s\n", tr("Error: indica un archivo o '-'.", "Error: specify a file or '-'."));
        return EXIT_ERR;
    }
    if (args.size() > 3) {
        std::fprintf(stderr, tr("Error: argumento inesperado '%s'.\n", "Error: unexpected argument '%s'.\n"), args[3].c_str());
        return EXIT_ERR;
    }
    const std::string &inputPath = args[2];
    if (inputPath != "-" && inputPath[0] == '-') {
        std::fprintf(stderr, tr("Error: opcion desconocida '%s'.\n", "Error: unknown option '%s'.\n"), inputPath.c_str());
        return EXIT_ERR;
    }
    std::string inData;
    if (!readInputText(inputPath, inData)) {
        return EXIT_ERR;
    }
    aegis::EnvelopeInfo info = aegis::inspectInput(inData);
    if (!info.valid) {
        std::fprintf(stderr, "%s\n", tr("Error: formato AEGIS invalido.", "Error: invalid AEGIS format."));
        return EXIT_ERR;
    }
    bool isBinary = (inData.size() >= 6 &&
                     (std::memcmp(inData.data(), "AEGIS2", 6) == 0 ||
                      std::memcmp(inData.data(), "AEGIS1", 6) == 0));
    std::printf("%s  AEGIS v%u (%s)\n",
                tr("Formato:   ", "Format:    "),
                info.formatVersion,
                isBinary ? tr("Binario", "Binary") : "ASCII Armor");
    std::printf("%s  %s\n",
                tr("Modo:      ", "Mode:      "),
                info.mode == aegis::EnvelopeMode::HybridPQ
                    ? tr("Hibrido Poscuantico (ML-KEM-1024 + X25519)", "Post-Quantum Hybrid (ML-KEM-1024 + X25519)")
                    : tr("Contrasena (Argon2id)", "Password (Argon2id)"));
    std::printf("%s  XChaCha20-Poly1305\n", tr("Cifrado:   ", "Cipher:    "));
    std::printf("%s  %s\n",
                tr("Comprimido:", "Compressed:"),
                info.compressed ? tr("Si (zlib)", "Yes (zlib)") : "No");
    if (info.mode == aegis::EnvelopeMode::Password) {
        std::printf("Keyfile:     %s\n", info.keyfileRequired ? tr("Requerido", "Required") : "No");
        std::printf("Argon2id:    %u KiB, %u iters, %u %s\n",
                    info.argonMemKiB, info.argonIters, info.argonLanes,
                    tr("carriles", "lanes"));
    }
    return EXIT_OK;
}

} // namespace

int main(int argc, char **argv) {
    detectDefaultLanguage();

    std::vector<std::string> rawArgs;
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);

    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv && wargc > 0) {
        rawArgs.reserve(static_cast<size_t>(wargc));
        for (int i = 0; i < wargc; ++i) {
            rawArgs.push_back(wideToUtf8(wargv[i], -1));
            if (!rawArgs.back().empty() && rawArgs.back().back() == '\0') {
                rawArgs.back().pop_back();
            }
        }
        LocalFree(wargv);
    } else
#endif
    {
        rawArgs.reserve(static_cast<size_t>(argc));
        for (int i = 0; i < argc; ++i) {
            rawArgs.emplace_back(argv[i]);
        }
    }

    // Extract global --lang <es|en> from any position so subcommands stay clean.
    std::vector<std::string> args;
    args.reserve(rawArgs.size());
    for (size_t i = 0; i < rawArgs.size(); ++i) {
        if (i > 0 && rawArgs[i] == "--lang") {
            if (i + 1 >= rawArgs.size()) {
                std::fprintf(stderr, "%s\n", tr("Error: '--lang' requiere 'es' o 'en'.", "Error: '--lang' requires 'es' or 'en'."));
                return EXIT_ERR;
            }
            if (!parseLangCode(rawArgs[i + 1], g_isSpanish)) {
                std::fprintf(stderr, "%s\n", tr("Error: idioma invalido (usa 'es' o 'en').", "Error: invalid language (use 'es' or 'en')."));
                return EXIT_ERR;
            }
            ++i;
            continue;
        }
        args.push_back(rawArgs[i]);
    }

    if (args.size() < 2) {
        printHelp();
        return EXIT_ERR;
    }

    const std::string &cmd = args[1];
    if (cmd == "--help" || cmd == "-h") {
        printHelp();
        return EXIT_OK;
    }
    if (cmd == "--version" || cmd == "-v") {
        std::printf("aegis-cli %s\n", AEGIS_CLI_VERSION);
        return EXIT_OK;
    }
    if (cmd == "encrypt" || cmd == "enc") {
        return cmdEncrypt(args);
    }
    if (cmd == "decrypt" || cmd == "dec") {
        return cmdDecrypt(args);
    }
    if (cmd == "keygen") {
        return cmdKeygen(args);
    }
    if (cmd == "gen") {
        return cmdGen(args);
    }
    if (cmd == "hash") {
        return cmdHash(args);
    }
    if (cmd == "inspect" || cmd == "info") {
        return cmdInspect(args);
    }

    std::fprintf(stderr, tr("Error: comando desconocido '%s'. Usa --help.\n", "Error: unknown command '%s'. Use --help.\n"), cmd.c_str());
    return EXIT_ERR;
}
