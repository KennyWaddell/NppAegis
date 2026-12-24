#include "AegisCrypto.h"

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cstring>

extern "C" {
#include "monocypher.h"
#include "miniz.h"
#include "api.h"
#include "fips202.h"
}

namespace aegis {
namespace {

constexpr uint8_t MAGIC_ENVELOPE_V1[6] = { 'A', 'E', 'G', 'I', 'S', '1' };
constexpr uint8_t MAGIC_ENVELOPE_V2[6] = { 'A', 'E', 'G', 'I', 'S', '2' };
constexpr uint8_t MAGIC_PUBKEY[8]      = { 'A', 'E', 'G', 'I', 'S', 'P', 'K', '1' };
constexpr uint8_t MAGIC_PRIVKEY[8]     = { 'A', 'E', 'G', 'I', 'S', 'S', 'K', '1' };

constexpr uint8_t FLAG_COMPRESSED       = 0x01;
constexpr uint8_t FLAG_KEYFILE_REQUIRED = 0x02;
constexpr uint8_t FLAG_VALID_MASK       = FLAG_COMPRESSED | FLAG_KEYFILE_REQUIRED;

constexpr size_t SALT_BYTES        = 24;
constexpr size_t NONCE_BYTES       = 24;
constexpr size_t MAC_BYTES         = 16;
constexpr size_t KEY_BYTES         = 32;
constexpr size_t X25519_BYTES      = 32;
constexpr size_t MLKEM_PK_BYTES    = PQCLEAN_MLKEM1024_CLEAN_CRYPTO_PUBLICKEYBYTES;
constexpr size_t MLKEM_SK_BYTES    = PQCLEAN_MLKEM1024_CLEAN_CRYPTO_SECRETKEYBYTES;
constexpr size_t MLKEM_CT_BYTES    = PQCLEAN_MLKEM1024_CLEAN_CRYPTO_CIPHERTEXTBYTES;
constexpr size_t MLKEM_SS_BYTES    = PQCLEAN_MLKEM1024_CLEAN_CRYPTO_BYTES;

constexpr size_t COMPRESS_THRESHOLD = 5u * 1024u * 1024u; // Compress only if >= 5 MiB
constexpr size_t MAX_DECOMPRESS_LEN = 64u * 1024u * 1024u; // 64 MiB safety cap
constexpr uint32_t MAX_ARGON_MEM_KIB = 262144u;     // 256 MiB safety cap against DoS headers
constexpr uint32_t MAX_ARGON_ITERS   = 16u;         // Max 16 passes safety cap
constexpr uint32_t MAX_ARGON_LANES   = 8u;          // Max 8 lanes safety cap

const char *ARMOR_MSG_BEGIN = "-----BEGIN NPPAEGIS ENCRYPTED-----";
const char *ARMOR_MSG_END   = "-----END NPPAEGIS ENCRYPTED-----";
const char *ARMOR_PK_BEGIN  = "-----BEGIN NPPAEGIS PUBLIC KEY-----";
const char *ARMOR_PK_END    = "-----END NPPAEGIS PUBLIC KEY-----";
const char *ARMOR_SK_BEGIN  = "-----BEGIN NPPAEGIS PRIVATE KEY-----";
const char *ARMOR_SK_END    = "-----END NPPAEGIS PRIVATE KEY-----";

inline void writeU32LE(std::vector<uint8_t> &buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

inline uint32_t readU32LE(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline const uint8_t *safeConstPtr(const uint8_t *p, size_t len) {
    static const uint8_t DUMMY_BYTE = 0;
    return (p != nullptr && len > 0) ? p : &DUMMY_BYTE;
}

inline uint8_t *safeMutPtr(std::vector<uint8_t> &v) {
    static uint8_t dummyByte = 0;
    return v.empty() ? &dummyByte : v.data();
}

void argonParams(ArgonProfile profile, uint32_t &memKiB, uint32_t &iters) {
    switch (profile) {
    case ArgonProfile::Fast:
        memKiB = 16384; // 16 MiB
        iters = 2;
        break;
    case ArgonProfile::Paranoid:
        memKiB = 131072; // 128 MiB
        iters = 4;
        break;
    case ArgonProfile::Ultra:
        memKiB = 262144; // 256 MiB
        iters = 4;
        break;
    case ArgonProfile::Standard:
    default:
        memKiB = 65536; // 64 MiB
        iters = 3;
        break;
    }
}

bool derivePasswordKey(
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    const uint8_t salt[SALT_BYTES],
    uint32_t memKiB,
    uint32_t iters,
    uint32_t lanes,
    uint8_t formatVersion,
    uint8_t outKey[KEY_BYTES]
) {
    if (lanes < 1 || lanes > MAX_ARGON_LANES ||
        memKiB < 8u * lanes || memKiB > MAX_ARGON_MEM_KIB ||
        iters < 1 || iters > MAX_ARGON_ITERS) {
        return false;
    }
    std::vector<uint8_t> workArea(static_cast<size_t>(memKiB) * 1024u);

    crypto_argon2_config cfg{};
    cfg.algorithm = CRYPTO_ARGON2_ID;
    cfg.nb_blocks = memKiB;
    cfg.nb_passes = iters;
    cfg.nb_lanes  = lanes;

    crypto_argon2_inputs inputs{};
    inputs.pass      = reinterpret_cast<const uint8_t *>(passwordUtf8.data());
    inputs.pass_size = static_cast<uint32_t>(passwordUtf8.size());
    inputs.salt      = salt;
    inputs.salt_size = SALT_BYTES;

    crypto_argon2_extras extras{};
    if (keyfile != nullptr && keyfile->present) {
        extras.key      = keyfile->hash64;
        extras.key_size = sizeof(keyfile->hash64);
    }

    uint8_t argonOut[KEY_BYTES]{};
    crypto_argon2(argonOut, KEY_BYTES, workArea.data(), cfg, inputs, extras);
    secureWipeBytes(workArea);

    if (formatVersion >= 2) {
        // Explicit domain separation for symmetric key derivation (AEGIS2)
        static const uint8_t SYM_DOMAIN[] = "NppAegis-Sym-v2";
        crypto_blake2b_ctx ctx;
        crypto_blake2b_init(&ctx, KEY_BYTES);
        crypto_blake2b_update(&ctx, SYM_DOMAIN, sizeof(SYM_DOMAIN) - 1);
        crypto_blake2b_update(&ctx, argonOut, KEY_BYTES);
        crypto_blake2b_final(&ctx, outKey);
        crypto_wipe(&ctx, sizeof(ctx));
    } else {
        std::memcpy(outKey, argonOut, KEY_BYTES);
    }

    secureWipe(argonOut, sizeof(argonOut));
    return true;
}

void digestFromBytes(const std::vector<uint8_t> *bytes, KeyfileDigest &out) {
    out.wipe();
    if (bytes != nullptr && !bytes->empty()) {
        crypto_blake2b(out.hash64, sizeof(out.hash64), bytes->data(), bytes->size());
        out.present = true;
    }
}

bool isAllZero32(const uint8_t buf[32]) {
    static const uint8_t ZEROS[32]{};
    return crypto_verify32(buf, ZEROS) == 0;
}

struct LockedSecretGuard {
    void *ptr = nullptr;
    size_t len = 0;
    bool locked = false;

    LockedSecretGuard(void *p, size_t n) : ptr(p), len(n) {
#ifdef _WIN32
        if (ptr && len > 0) {
            locked = (VirtualLock(ptr, len) != FALSE);
        }
#endif
    }
    ~LockedSecretGuard() {
        if (ptr && len > 0) {
            secureWipe(ptr, len);
#ifdef _WIN32
            if (locked) {
                VirtualUnlock(ptr, len);
            }
#endif
        }
    }
};

void deriveHybridKey(
    const uint8_t ssMlkem[MLKEM_SS_BYTES],
    const uint8_t ssX25519[X25519_BYTES],
    const uint8_t ephPk[X25519_BYTES],
    const uint8_t recipX25519Pk[X25519_BYTES],
    const uint8_t recipMlkemPk[MLKEM_PK_BYTES],
    const uint8_t mlkemCt[MLKEM_CT_BYTES],
    uint8_t outKey[KEY_BYTES]
) {
    static const uint8_t DOMAIN_SEP[] = "NppAegis-PQ-Hybrid-v2";
    crypto_blake2b_ctx ctx;
    crypto_blake2b_init(&ctx, KEY_BYTES);
    crypto_blake2b_update(&ctx, DOMAIN_SEP, sizeof(DOMAIN_SEP) - 1);
    crypto_blake2b_update(&ctx, ssMlkem, MLKEM_SS_BYTES);
    crypto_blake2b_update(&ctx, ssX25519, X25519_BYTES);
    crypto_blake2b_update(&ctx, ephPk, X25519_BYTES);
    crypto_blake2b_update(&ctx, recipX25519Pk, X25519_BYTES);
    crypto_blake2b_update(&ctx, recipMlkemPk, MLKEM_PK_BYTES);
    crypto_blake2b_update(&ctx, mlkemCt, MLKEM_CT_BYTES);
    crypto_blake2b_final(&ctx, outKey);
    crypto_wipe(&ctx, sizeof(ctx));
}

std::string wrapArmor(const char *beginLine, const char *endLine, const std::vector<uint8_t> &raw) {
    std::string b64 = base64Encode(raw.data(), raw.size(), 64);
    std::string out;
    out.reserve(std::strlen(beginLine) + b64.size() + std::strlen(endLine) + 8);
    out.append(beginLine);
    out.append("\r\n");
    out.append(b64);
    if (!b64.empty() && b64.back() != '\n') {
        out.append("\r\n");
    }
    out.append(endLine);
    return out;
}

bool unwrapArmor(const std::string &text, const char *beginLine, const char *endLine, std::vector<uint8_t> &outRaw) {
    size_t posBegin = text.find(beginLine);
    if (posBegin == std::string::npos) {
        return false;
    }
    size_t payloadStart = posBegin + std::strlen(beginLine);
    size_t posEnd = text.find(endLine, payloadStart);
    if (posEnd == std::string::npos) {
        return false;
    }
    std::string body = text.substr(payloadStart, posEnd - payloadStart);
    return base64Decode(body, outRaw);
}

void preparePayload(
    const uint8_t *plain,
    size_t plainLen,
    bool enableCompression,
    std::vector<uint8_t> &outPayload,
    bool &outCompressed
) {
    outCompressed = false;
    if (enableCompression && plainLen >= COMPRESS_THRESHOLD && plainLen <= MAX_DECOMPRESS_LEN) {
        mz_ulong bound = mz_compressBound(static_cast<mz_ulong>(plainLen));
        std::vector<uint8_t> comp(bound);
        mz_ulong compLen = bound;
        int rc = mz_compress2(comp.data(), &compLen, plain, static_cast<mz_ulong>(plainLen), MZ_DEFAULT_LEVEL);
        if (rc == MZ_OK && compLen < plainLen) {
            comp.resize(compLen);
            outPayload = std::move(comp);
            outCompressed = true;
            return;
        }
        secureWipeBytes(comp);
    }
    outPayload.assign(plain, plain + plainLen);
}

bool decodeEnvelopeHeader(
    const std::vector<uint8_t> &raw,
    EnvelopeInfo &info,
    size_t &headerLen,
    const uint8_t *&noncePtr,
    uint32_t &origLen,
    const uint8_t *&cipherPtr,
    size_t &cipherLen,
    const uint8_t *&macPtr,
    const uint8_t *&saltOutPtr
) {
    // Minimum: magic(6) + mode(1) + flags(1) + nonce(24) + origLen(4) + mac(16) = 52 bytes
    if (raw.size() < 52) {
        return false;
    }
    if (std::memcmp(raw.data(), MAGIC_ENVELOPE_V2, sizeof(MAGIC_ENVELOPE_V2)) == 0) {
        info.formatVersion = 2;
    } else if (std::memcmp(raw.data(), MAGIC_ENVELOPE_V1, sizeof(MAGIC_ENVELOPE_V1)) == 0) {
        info.formatVersion = 1;
    } else {
        return false;
    }

    uint8_t modeByte = raw[6];
    uint8_t flags = raw[7];
    // Reject unknown / reserved flag bits
    if ((flags & ~FLAG_VALID_MASK) != 0) {
        return false;
    }
    info.compressed = (flags & FLAG_COMPRESSED) != 0;
    info.keyfileRequired = (flags & FLAG_KEYFILE_REQUIRED) != 0;

    size_t pos = 8;
    saltOutPtr = nullptr;
    if (modeByte == static_cast<uint8_t>(EnvelopeMode::Password)) {
        info.mode = EnvelopeMode::Password;
        size_t modeHdrSize = (info.formatVersion >= 2) ? (4 + 4 + 1 + SALT_BYTES) : (4 + 4 + SALT_BYTES);
        if (raw.size() < pos + modeHdrSize + NONCE_BYTES + 4 + MAC_BYTES) {
            return false;
        }
        info.argonMemKiB = readU32LE(raw.data() + pos);
        pos += 4;
        info.argonIters = readU32LE(raw.data() + pos);
        pos += 4;
        if (info.formatVersion >= 2) {
            info.argonLanes = raw[pos];
            pos += 1;
        } else {
            info.argonLanes = 1;
        }
        if (info.argonLanes < 1 || info.argonLanes > MAX_ARGON_LANES ||
            info.argonMemKiB < 8u * info.argonLanes || info.argonMemKiB > MAX_ARGON_MEM_KIB ||
            info.argonIters < 1 || info.argonIters > MAX_ARGON_ITERS) {
            return false;
        }
        saltOutPtr = raw.data() + pos;
        pos += SALT_BYTES;
    } else if (modeByte == static_cast<uint8_t>(EnvelopeMode::HybridPQ)) {
        info.mode = EnvelopeMode::HybridPQ;
        // eph_x25519_pk(32) + mlkem_ct(1568) = 1600 bytes
        if (raw.size() < pos + X25519_BYTES + MLKEM_CT_BYTES + NONCE_BYTES + 4 + MAC_BYTES) {
            return false;
        }
        pos += X25519_BYTES + MLKEM_CT_BYTES;
    } else {
        return false;
    }

    noncePtr = raw.data() + pos;
    pos += NONCE_BYTES;

    origLen = readU32LE(raw.data() + pos);
    pos += 4;
    if (origLen > MAX_DECOMPRESS_LEN) {
        return false;
    }

    headerLen = pos;
    if (raw.size() < headerLen + MAC_BYTES) {
        return false;
    }

    cipherLen = raw.size() - headerLen - MAC_BYTES;
    if (!info.compressed && cipherLen != origLen) {
        return false;
    }
    if (cipherLen > MAX_DECOMPRESS_LEN + 1024u) {
        return false;
    }
    if (info.compressed && (origLen == 0 || cipherLen == 0)) {
        return false;
    }
    cipherPtr = raw.data() + headerLen;
    macPtr = raw.data() + headerLen + cipherLen;
    info.valid = true;
    return true;
}

CryptoStatus lockRawEnvelope(
    const uint8_t *plain,
    size_t plainLen,
    bool enableCompression,
    uint8_t modeByte,
    uint8_t extraFlags,
    const std::vector<uint8_t> &modeHeader,
    const uint8_t key[KEY_BYTES],
    std::vector<uint8_t> &outRaw
) {
    if (plainLen > MAX_DECOMPRESS_LEN) {
        return CryptoStatus::CompressionError;
    }

    uint8_t nonce[NONCE_BYTES]{};
    if (!randomBytes(nonce, sizeof(nonce))) {
        return CryptoStatus::RngError;
    }

    std::vector<uint8_t> payload;
    bool compressed = false;
    preparePayload(plain, plainLen, enableCompression, payload, compressed);

    uint8_t flags = extraFlags | (compressed ? FLAG_COMPRESSED : 0);

    std::vector<uint8_t> header;
    header.reserve(8 + modeHeader.size() + NONCE_BYTES + 4);
    header.insert(header.end(), MAGIC_ENVELOPE_V2, MAGIC_ENVELOPE_V2 + sizeof(MAGIC_ENVELOPE_V2));
    header.push_back(modeByte);
    header.push_back(flags);
    header.insert(header.end(), modeHeader.begin(), modeHeader.end());
    header.insert(header.end(), nonce, nonce + NONCE_BYTES);
    writeU32LE(header, static_cast<uint32_t>(plainLen));

    outRaw.resize(header.size() + payload.size() + MAC_BYTES);
    std::memcpy(outRaw.data(), header.data(), header.size());

    uint8_t *cipherOut = outRaw.data() + header.size();
    uint8_t *macOut = cipherOut + payload.size();

    crypto_aead_lock(
        cipherOut,
        macOut,
        key,
        nonce,
        header.data(),
        header.size(),
        safeConstPtr(payload.data(), payload.size()),
        payload.size()
    );

    secureWipe(nonce, sizeof(nonce));
    secureWipeBytes(payload);
    return CryptoStatus::Ok;
}

CryptoStatus finishDecryptPayload(
    const std::vector<uint8_t> &decrypted,
    bool compressed,
    uint32_t origLen,
    std::vector<uint8_t> &outPlain
) {
    if (!compressed) {
        if (decrypted.size() != origLen) {
            return CryptoStatus::InvalidFormat;
        }
        outPlain = decrypted;
        return CryptoStatus::Ok;
    }

    if (origLen > MAX_DECOMPRESS_LEN) {
        return CryptoStatus::DecompressionLimit;
    }
    outPlain.resize(origLen);
    mz_ulong destLen = origLen;
    int rc = mz_uncompress(safeMutPtr(outPlain), &destLen, safeConstPtr(decrypted.data(), decrypted.size()), static_cast<mz_ulong>(decrypted.size()));
    if (rc != MZ_OK || destLen != origLen) {
        secureWipeBytes(outPlain);
        outPlain.clear();
        return CryptoStatus::CompressionError;
    }
    return CryptoStatus::Ok;
}

bool isRawEnvelopePrefix(const std::string &data) {
    if (data.size() < sizeof(MAGIC_ENVELOPE_V2)) {
        return false;
    }
    return std::memcmp(data.data(), MAGIC_ENVELOPE_V2, sizeof(MAGIC_ENVELOPE_V2)) == 0 ||
           std::memcmp(data.data(), MAGIC_ENVELOPE_V1, sizeof(MAGIC_ENVELOPE_V1)) == 0;
}

std::string bytesToHex(const uint8_t *digest, size_t digestLen) {
    static const char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(digestLen * 2);
    for (size_t i = 0; i < digestLen; ++i) {
        out.push_back(HEX[(digest[i] >> 4) & 0xF]);
        out.push_back(HEX[digest[i] & 0xF]);
    }
    return out;
}

} // namespace

HybridKeypair::~HybridKeypair() {
    wipe();
}

void HybridKeypair::wipe() {
    secureWipeBytes(x25519_sk);
    secureWipeBytes(mlkem_sk);
    x25519_sk.clear();
    mlkem_sk.clear();
}

KeyfileDigest::~KeyfileDigest() {
    wipe();
}

void KeyfileDigest::wipe() {
    secureWipe(hash64, sizeof(hash64));
#ifdef _WIN32
    if (locked) {
        VirtualUnlock(hash64, sizeof(hash64));
        locked = false;
    }
#else
    locked = false;
#endif
    present = false;
}

bool computeKeyfileDigestFromFile(const std::wstring &filePath, KeyfileDigest &outDigest) {
    outDigest.wipe();
    if (filePath.empty()) {
        return false;
    }

    crypto_blake2b_ctx ctx;
    crypto_blake2b_init(&ctx, sizeof(outDigest.hash64));
    std::vector<uint8_t> buf(65536);

#ifndef _WIN32
    std::string utf8Path;
    utf8Path.reserve(filePath.size());
    for (wchar_t wc : filePath) {
        uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80u) {
            utf8Path.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            utf8Path.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            utf8Path.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            utf8Path.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            utf8Path.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            utf8Path.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            utf8Path.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            utf8Path.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            utf8Path.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            utf8Path.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    int fd = open(utf8Path.c_str(), O_RDONLY);
    if (fd < 0) {
        crypto_wipe(&ctx, sizeof(ctx));
        return false;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        crypto_wipe(&ctx, sizeof(ctx));
        return false;
    }
    ssize_t bytesRead = 0;
    bool ok = true;
    while ((bytesRead = read(fd, buf.data(), buf.size())) > 0) {
        crypto_blake2b_update(&ctx, buf.data(), static_cast<size_t>(bytesRead));
    }
    if (bytesRead < 0) {
        ok = false;
    }
    close(fd);
    secureWipeBytes(buf);
    if (!ok) {
        crypto_wipe(&ctx, sizeof(ctx));
        return false;
    }
    crypto_blake2b_final(&ctx, outDigest.hash64);
    crypto_wipe(&ctx, sizeof(ctx));
    outDigest.locked = false;
    outDigest.present = true;
    return true;
#else
    HANDLE hFile = CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        crypto_wipe(&ctx, sizeof(ctx));
        return false;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart <= 0) {
        CloseHandle(hFile);
        crypto_wipe(&ctx, sizeof(ctx));
        return false;
    }

    DWORD bytesRead = 0;
    BOOL ok = FALSE;
    while ((ok = ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr)) != FALSE && bytesRead > 0) {
        crypto_blake2b_update(&ctx, buf.data(), bytesRead);
    }
    CloseHandle(hFile);
    secureWipeBytes(buf);

    if (!ok) {
        crypto_wipe(&ctx, sizeof(ctx));
        return false;
    }

    crypto_blake2b_final(&ctx, outDigest.hash64);
    crypto_wipe(&ctx, sizeof(ctx));
    outDigest.locked = (VirtualLock(outDigest.hash64, sizeof(outDigest.hash64)) != FALSE);
    outDigest.present = true;
    return true;
#endif
}

void secureWipe(void *ptr, size_t len) {
    if (ptr && len > 0) {
        crypto_wipe(ptr, len);
#ifdef _WIN32
        SecureZeroMemory(ptr, len);
#endif
    }
}

void secureWipeString(std::string &s) {
    if (!s.empty()) {
        secureWipe(&s[0], s.size());
    }
}

void secureWipeBytes(std::vector<uint8_t> &v) {
    if (!v.empty()) {
        secureWipe(v.data(), v.size());
    }
}

bool randomBytes(uint8_t *out, size_t len) {
    if (len == 0) {
        return true;
    }
#ifdef _WIN32
    NTSTATUS st = BCryptGenRandom(NULL, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return st >= 0;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, out + done, len - done);
        if (r <= 0) {
            close(fd);
            return false;
        }
        done += static_cast<size_t>(r);
    }
    close(fd);
    return true;
#endif
}

std::string base64Encode(const uint8_t *data, size_t len, size_t wrapCols) {
    static const char TBL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (len == 0) {
        return "";
    }
    std::string out;
    size_t rawOutLen = ((len + 2) / 3) * 4;
    out.reserve(rawOutLen + (wrapCols > 0 ? (rawOutLen / wrapCols) * 2 + 2 : 0));

    size_t col = 0;
    auto pushChar = [&](char c) {
        out.push_back(c);
        if (wrapCols > 0 && ++col == wrapCols) {
            out.append("\r\n");
            col = 0;
        }
    };

    for (size_t i = 0; i < len; i += 3) {
        uint32_t b0 = data[i];
        uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0;
        uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0;
        uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        pushChar(TBL[(triple >> 18) & 0x3F]);
        pushChar(TBL[(triple >> 12) & 0x3F]);
        pushChar((i + 1 < len) ? TBL[(triple >> 6) & 0x3F] : '=');
        pushChar((i + 2 < len) ? TBL[triple & 0x3F] : '=');
    }
    return out;
}

bool base64Decode(const std::string &in, std::vector<uint8_t> &out) {
    static const int8_t REV[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };

    std::string clean;
    clean.reserve(in.size());
    for (unsigned char c : in) {
        if (std::isspace(c)) {
            continue;
        }
        if (c == '=' || REV[c] >= 0) {
            clean.push_back(static_cast<char>(c));
        } else {
            return false;
        }
    }

    if (clean.empty() || (clean.size() % 4) != 0) {
        return false;
    }

    size_t outLen = (clean.size() / 4) * 3;
    if (clean[clean.size() - 1] == '=') outLen--;
    if (clean[clean.size() - 2] == '=') outLen--;

    out.clear();
    out.reserve(outLen);

    for (size_t i = 0; i < clean.size(); i += 4) {
        uint8_t c0 = static_cast<uint8_t>(clean[i]);
        uint8_t c1 = static_cast<uint8_t>(clean[i + 1]);
        uint8_t c2 = static_cast<uint8_t>(clean[i + 2]);
        uint8_t c3 = static_cast<uint8_t>(clean[i + 3]);

        const bool isLastGroup = (i + 4 == clean.size());
        if ((c2 == '=' || c3 == '=') && !isLastGroup) {
            out.clear();
            return false;
        }
        if (c2 == '=' && c3 != '=') {
            out.clear();
            return false;
        }

        int v0 = REV[c0];
        int v1 = REV[c1];
        int v2 = (c2 == '=') ? 0 : REV[c2];
        int v3 = (c3 == '=') ? 0 : REV[c3];
        if (v0 < 0 || v1 < 0 || (c2 != '=' && v2 < 0) || (c3 != '=' && v3 < 0)) {
            out.clear();
            return false;
        }

        uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                          (static_cast<uint32_t>(v1) << 12) |
                          (static_cast<uint32_t>(v2) << 6) |
                          static_cast<uint32_t>(v3);

        out.push_back(static_cast<uint8_t>((triple >> 16) & 0xFF));
        if (c2 != '=') out.push_back(static_cast<uint8_t>((triple >> 8) & 0xFF));
        if (c3 != '=') out.push_back(static_cast<uint8_t>(triple & 0xFF));
    }
    return true;
}

uint32_t detectOptimalArgonLanes() {
#ifdef _WIN32
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    uint64_t totalRam = 0;
    if (GlobalMemoryStatusEx(&ms)) {
        totalRam = ms.ullTotalPhys;
    }
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    if (totalRam > 0 && totalRam <= 3ULL * 1024ULL * 1024ULL * 1024ULL) {
        return 1;
    }
    if (si.dwNumberOfProcessors <= 2) {
        return 1;
    }
    return std::clamp<uint32_t>(si.dwNumberOfProcessors / 2u, 1u, 4u);
#else
    return 2u;
#endif
}

EnvelopeInfo inspectEnvelopeBytes(const std::vector<uint8_t> &raw) {
    EnvelopeInfo info{};
    size_t headerLen = 0;
    const uint8_t *noncePtr = nullptr;
    uint32_t origLen = 0;
    const uint8_t *cipherPtr = nullptr;
    size_t cipherLen = 0;
    const uint8_t *macPtr = nullptr;
    const uint8_t *saltPtr = nullptr;
    decodeEnvelopeHeader(raw, info, headerLen, noncePtr, origLen, cipherPtr, cipherLen, macPtr, saltPtr);
    return info;
}

EnvelopeInfo inspectArmored(const std::string &armoredText) {
    EnvelopeInfo info{};
    std::vector<uint8_t> raw;
    if (!unwrapArmor(armoredText, ARMOR_MSG_BEGIN, ARMOR_MSG_END, raw)) {
        return info;
    }
    return inspectEnvelopeBytes(raw);
}

EnvelopeInfo inspectInput(const std::string &data) {
    if (isRawEnvelopePrefix(data)) {
        std::vector<uint8_t> raw(data.begin(), data.end());
        return inspectEnvelopeBytes(raw);
    }
    return inspectArmored(data);
}

CryptoStatus encryptPasswordRawWithDigest(
    const uint8_t *plaintext,
    size_t plaintextLen,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    ArgonProfile profile,
    bool enableCompression,
    std::vector<uint8_t> &outRaw
) {
    uint32_t memKiB = 0, iters = 0;
    argonParams(profile, memKiB, iters);
    uint32_t lanes = detectOptimalArgonLanes();

    uint8_t salt[SALT_BYTES]{};
    if (!randomBytes(salt, sizeof(salt))) {
        return CryptoStatus::RngError;
    }

    uint8_t key[KEY_BYTES]{};
    LockedSecretGuard keyGuard(key, sizeof(key));
    if (!derivePasswordKey(passwordUtf8, keyfile, salt, memKiB, iters, lanes, 2, key)) {
        secureWipe(salt, sizeof(salt));
        return CryptoStatus::InvalidFormat;
    }

    std::vector<uint8_t> modeHeader;
    modeHeader.reserve(9 + SALT_BYTES);
    writeU32LE(modeHeader, memKiB);
    writeU32LE(modeHeader, iters);
    modeHeader.push_back(static_cast<uint8_t>(lanes));
    modeHeader.insert(modeHeader.end(), salt, salt + SALT_BYTES);

    uint8_t extraFlags = (keyfile && keyfile->present) ? FLAG_KEYFILE_REQUIRED : 0;

    CryptoStatus st = lockRawEnvelope(
        safeConstPtr(plaintext, plaintextLen),
        plaintextLen,
        enableCompression,
        static_cast<uint8_t>(EnvelopeMode::Password),
        extraFlags,
        modeHeader,
        key,
        outRaw
    );

    secureWipe(key, sizeof(key));
    secureWipe(salt, sizeof(salt));
    return st;
}

CryptoStatus encryptPasswordWithDigest(
    const std::string &plaintextUtf8,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    ArgonProfile profile,
    bool enableCompression,
    std::string &outArmored
) {
    std::vector<uint8_t> raw;
    CryptoStatus st = encryptPasswordRawWithDigest(
        reinterpret_cast<const uint8_t *>(plaintextUtf8.data()),
        plaintextUtf8.size(),
        passwordUtf8,
        keyfile,
        profile,
        enableCompression,
        raw
    );
    if (st == CryptoStatus::Ok) {
        outArmored = wrapArmor(ARMOR_MSG_BEGIN, ARMOR_MSG_END, raw);
    }
    return st;
}

CryptoStatus encryptPassword(
    const std::string &plaintextUtf8,
    const std::string &passwordUtf8,
    const std::vector<uint8_t> *keyfileBytes,
    ArgonProfile profile,
    bool enableCompression,
    std::string &outArmored
) {
    KeyfileDigest kf;
    digestFromBytes(keyfileBytes, kf);
    return encryptPasswordWithDigest(plaintextUtf8, passwordUtf8, &kf, profile, enableCompression, outArmored);
}

CryptoStatus decryptPasswordRawWithDigest(
    const std::vector<uint8_t> &raw,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    std::vector<uint8_t> &outPlaintext
) {
    EnvelopeInfo info{};
    size_t headerLen = 0;
    const uint8_t *noncePtr = nullptr;
    uint32_t origLen = 0;
    const uint8_t *cipherPtr = nullptr;
    size_t cipherLen = 0;
    const uint8_t *macPtr = nullptr;
    const uint8_t *saltPtr = nullptr;

    if (!decodeEnvelopeHeader(raw, info, headerLen, noncePtr, origLen, cipherPtr, cipherLen, macPtr, saltPtr)) {
        return CryptoStatus::InvalidFormat;
    }
    if (info.mode != EnvelopeMode::Password || saltPtr == nullptr) {
        return CryptoStatus::InvalidFormat;
    }

    uint8_t key[KEY_BYTES]{};
    LockedSecretGuard keyGuard(key, sizeof(key));
    if (!derivePasswordKey(passwordUtf8, keyfile, saltPtr, info.argonMemKiB, info.argonIters, info.argonLanes, info.formatVersion, key)) {
        return CryptoStatus::InvalidFormat;
    }

    std::vector<uint8_t> decrypted(cipherLen);
    int rc = crypto_aead_unlock(
        safeMutPtr(decrypted),
        macPtr,
        key,
        noncePtr,
        raw.data(),
        headerLen,
        cipherPtr,
        cipherLen
    );
    secureWipe(key, sizeof(key));

    if (rc != 0) {
        secureWipeBytes(decrypted);
        return CryptoStatus::AuthFailed;
    }

    CryptoStatus st = finishDecryptPayload(decrypted, info.compressed, origLen, outPlaintext);
    secureWipeBytes(decrypted);
    return st;
}

CryptoStatus decryptAnyPasswordWithDigest(
    const std::string &data,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    std::vector<uint8_t> &outPlaintext
) {
    std::vector<uint8_t> raw;
    if (isRawEnvelopePrefix(data)) {
        raw.assign(data.begin(), data.end());
    } else if (!unwrapArmor(data, ARMOR_MSG_BEGIN, ARMOR_MSG_END, raw)) {
        return CryptoStatus::InvalidFormat;
    }
    return decryptPasswordRawWithDigest(raw, passwordUtf8, keyfile, outPlaintext);
}

CryptoStatus decryptPasswordWithDigest(
    const std::string &armoredText,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    std::string &outPlaintextUtf8
) {
    std::vector<uint8_t> raw;
    if (!unwrapArmor(armoredText, ARMOR_MSG_BEGIN, ARMOR_MSG_END, raw)) {
        return CryptoStatus::InvalidFormat;
    }

    std::vector<uint8_t> plainBytes;
    CryptoStatus st = decryptPasswordRawWithDigest(raw, passwordUtf8, keyfile, plainBytes);
    if (st == CryptoStatus::Ok) {
        if (plainBytes.empty()) {
            outPlaintextUtf8.clear();
        } else {
            outPlaintextUtf8.assign(reinterpret_cast<const char *>(plainBytes.data()), plainBytes.size());
        }
    }
    secureWipeBytes(plainBytes);
    return st;
}

CryptoStatus decryptPassword(
    const std::string &armoredText,
    const std::string &passwordUtf8,
    const std::vector<uint8_t> *keyfileBytes,
    std::string &outPlaintextUtf8
) {
    KeyfileDigest kf;
    digestFromBytes(keyfileBytes, kf);
    return decryptPasswordWithDigest(armoredText, passwordUtf8, &kf, outPlaintextUtf8);
}

CryptoStatus generateHybridKeypair(HybridKeypair &outPair) {
    outPair.wipe();
    outPair.pub.x25519_pk.resize(X25519_BYTES);
    outPair.x25519_sk.resize(X25519_BYTES);
    outPair.pub.mlkem_pk.resize(MLKEM_PK_BYTES);
    outPair.mlkem_sk.resize(MLKEM_SK_BYTES);

    if (!randomBytes(outPair.x25519_sk.data(), X25519_BYTES)) {
        outPair.wipe();
        return CryptoStatus::RngError;
    }
    crypto_x25519_public_key(outPair.pub.x25519_pk.data(), outPair.x25519_sk.data());

    if (PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(outPair.pub.mlkem_pk.data(), outPair.mlkem_sk.data()) != 0) {
        outPair.wipe();
        return CryptoStatus::RngError;
    }
    return CryptoStatus::Ok;
}

CryptoStatus encryptHybridRaw(
    const uint8_t *plaintext,
    size_t plaintextLen,
    const HybridPublicKey &recipientPub,
    bool enableCompression,
    std::vector<uint8_t> &outRaw
) {
    if (recipientPub.x25519_pk.size() != X25519_BYTES || recipientPub.mlkem_pk.size() != MLKEM_PK_BYTES) {
        return CryptoStatus::InvalidKey;
    }

    uint8_t ephSk[X25519_BYTES]{};
    uint8_t ephPk[X25519_BYTES]{};
    uint8_t ssX25519[X25519_BYTES]{};
    LockedSecretGuard ephGuard(ephSk, sizeof(ephSk));
    LockedSecretGuard ssXGuard(ssX25519, sizeof(ssX25519));
    if (!randomBytes(ephSk, sizeof(ephSk))) {
        return CryptoStatus::RngError;
    }
    crypto_x25519_public_key(ephPk, ephSk);
    crypto_x25519(ssX25519, ephSk, recipientPub.x25519_pk.data());
    secureWipe(ephSk, sizeof(ephSk));
    if (isAllZero32(ssX25519)) {
        secureWipe(ssX25519, sizeof(ssX25519));
        return CryptoStatus::InvalidKey;
    }

    std::vector<uint8_t> mlkemCt(MLKEM_CT_BYTES);
    uint8_t ssMlkem[MLKEM_SS_BYTES]{};
    LockedSecretGuard ssMGuard(ssMlkem, sizeof(ssMlkem));
    if (PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(mlkemCt.data(), ssMlkem, recipientPub.mlkem_pk.data()) != 0) {
        secureWipe(ssX25519, sizeof(ssX25519));
        return CryptoStatus::RngError;
    }

    uint8_t key[KEY_BYTES]{};
    LockedSecretGuard keyGuard(key, sizeof(key));
    deriveHybridKey(ssMlkem, ssX25519, ephPk, recipientPub.x25519_pk.data(), recipientPub.mlkem_pk.data(), mlkemCt.data(), key);
    secureWipe(ssMlkem, sizeof(ssMlkem));
    secureWipe(ssX25519, sizeof(ssX25519));

    std::vector<uint8_t> modeHeader;
    modeHeader.reserve(X25519_BYTES + MLKEM_CT_BYTES);
    modeHeader.insert(modeHeader.end(), ephPk, ephPk + X25519_BYTES);
    modeHeader.insert(modeHeader.end(), mlkemCt.begin(), mlkemCt.end());

    CryptoStatus st = lockRawEnvelope(
        safeConstPtr(plaintext, plaintextLen),
        plaintextLen,
        enableCompression,
        static_cast<uint8_t>(EnvelopeMode::HybridPQ),
        0,
        modeHeader,
        key,
        outRaw
    );
    secureWipe(key, sizeof(key));
    return st;
}

CryptoStatus encryptHybrid(
    const std::string &plaintextUtf8,
    const HybridPublicKey &recipientPub,
    bool enableCompression,
    std::string &outArmored
) {
    std::vector<uint8_t> raw;
    CryptoStatus st = encryptHybridRaw(
        reinterpret_cast<const uint8_t *>(plaintextUtf8.data()),
        plaintextUtf8.size(),
        recipientPub,
        enableCompression,
        raw
    );
    if (st == CryptoStatus::Ok) {
        outArmored = wrapArmor(ARMOR_MSG_BEGIN, ARMOR_MSG_END, raw);
    }
    return st;
}

CryptoStatus decryptHybridRaw(
    const std::vector<uint8_t> &raw,
    const HybridKeypair &recipientPair,
    std::vector<uint8_t> &outPlaintext
) {
    if (recipientPair.x25519_sk.size() != X25519_BYTES ||
        recipientPair.pub.x25519_pk.size() != X25519_BYTES ||
        recipientPair.pub.mlkem_pk.size() != MLKEM_PK_BYTES ||
        recipientPair.mlkem_sk.size() != MLKEM_SK_BYTES) {
        return CryptoStatus::InvalidKey;
    }

    EnvelopeInfo info{};
    size_t headerLen = 0;
    const uint8_t *noncePtr = nullptr;
    uint32_t origLen = 0;
    const uint8_t *cipherPtr = nullptr;
    size_t cipherLen = 0;
    const uint8_t *macPtr = nullptr;
    const uint8_t *unusedSalt = nullptr;

    if (!decodeEnvelopeHeader(raw, info, headerLen, noncePtr, origLen, cipherPtr, cipherLen, macPtr, unusedSalt)) {
        return CryptoStatus::InvalidFormat;
    }
    if (info.mode != EnvelopeMode::HybridPQ) {
        return CryptoStatus::InvalidFormat;
    }

    const uint8_t *ephPkPtr = raw.data() + 8;
    const uint8_t *mlkemCtPtr = ephPkPtr + X25519_BYTES;

    uint8_t ssX25519[X25519_BYTES]{};
    LockedSecretGuard ssXGuard(ssX25519, sizeof(ssX25519));
    crypto_x25519(ssX25519, recipientPair.x25519_sk.data(), ephPkPtr);
    if (isAllZero32(ssX25519)) {
        secureWipe(ssX25519, sizeof(ssX25519));
        return CryptoStatus::InvalidKey;
    }

    uint8_t ssMlkem[MLKEM_SS_BYTES]{};
    LockedSecretGuard ssMGuard(ssMlkem, sizeof(ssMlkem));
    PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(ssMlkem, mlkemCtPtr, recipientPair.mlkem_sk.data());

    uint8_t key[KEY_BYTES]{};
    LockedSecretGuard keyGuard(key, sizeof(key));
    deriveHybridKey(ssMlkem, ssX25519, ephPkPtr, recipientPair.pub.x25519_pk.data(), recipientPair.pub.mlkem_pk.data(), mlkemCtPtr, key);
    secureWipe(ssMlkem, sizeof(ssMlkem));
    secureWipe(ssX25519, sizeof(ssX25519));

    std::vector<uint8_t> decrypted(cipherLen);
    int rc = crypto_aead_unlock(
        safeMutPtr(decrypted),
        macPtr,
        key,
        noncePtr,
        raw.data(),
        headerLen,
        cipherPtr,
        cipherLen
    );
    secureWipe(key, sizeof(key));

    if (rc != 0) {
        secureWipeBytes(decrypted);
        return CryptoStatus::AuthFailed;
    }

    CryptoStatus st = finishDecryptPayload(decrypted, info.compressed, origLen, outPlaintext);
    secureWipeBytes(decrypted);
    return st;
}

CryptoStatus decryptAnyHybrid(
    const std::string &data,
    const HybridKeypair &recipientPair,
    std::vector<uint8_t> &outPlaintext
) {
    std::vector<uint8_t> raw;
    if (isRawEnvelopePrefix(data)) {
        raw.assign(data.begin(), data.end());
    } else if (!unwrapArmor(data, ARMOR_MSG_BEGIN, ARMOR_MSG_END, raw)) {
        return CryptoStatus::InvalidFormat;
    }
    return decryptHybridRaw(raw, recipientPair, outPlaintext);
}

CryptoStatus decryptHybrid(
    const std::string &armoredText,
    const HybridKeypair &recipientPair,
    std::string &outPlaintextUtf8
) {
    std::vector<uint8_t> raw;
    if (!unwrapArmor(armoredText, ARMOR_MSG_BEGIN, ARMOR_MSG_END, raw)) {
        return CryptoStatus::InvalidFormat;
    }

    std::vector<uint8_t> plainBytes;
    CryptoStatus st = decryptHybridRaw(raw, recipientPair, plainBytes);
    if (st == CryptoStatus::Ok) {
        if (plainBytes.empty()) {
            outPlaintextUtf8.clear();
        } else {
            outPlaintextUtf8.assign(reinterpret_cast<const char *>(plainBytes.data()), plainBytes.size());
        }
    }
    secureWipeBytes(plainBytes);
    return st;
}

std::string exportPublicKeyArmor(const HybridPublicKey &pub) {
    if (pub.x25519_pk.size() != X25519_BYTES || pub.mlkem_pk.size() != MLKEM_PK_BYTES) {
        return "";
    }
    std::vector<uint8_t> raw;
    raw.reserve(sizeof(MAGIC_PUBKEY) + X25519_BYTES + MLKEM_PK_BYTES);
    raw.insert(raw.end(), MAGIC_PUBKEY, MAGIC_PUBKEY + sizeof(MAGIC_PUBKEY));
    raw.insert(raw.end(), pub.x25519_pk.begin(), pub.x25519_pk.end());
    raw.insert(raw.end(), pub.mlkem_pk.begin(), pub.mlkem_pk.end());
    return wrapArmor(ARMOR_PK_BEGIN, ARMOR_PK_END, raw);
}

bool importPublicKeyArmor(const std::string &armored, HybridPublicKey &outPub) {
    std::vector<uint8_t> raw;
    if (!unwrapArmor(armored, ARMOR_PK_BEGIN, ARMOR_PK_END, raw)) {
        return false;
    }
    if (raw.size() != sizeof(MAGIC_PUBKEY) + X25519_BYTES + MLKEM_PK_BYTES) {
        return false;
    }
    if (std::memcmp(raw.data(), MAGIC_PUBKEY, sizeof(MAGIC_PUBKEY)) != 0) {
        return false;
    }
    size_t pos = sizeof(MAGIC_PUBKEY);
    outPub.x25519_pk.assign(raw.begin() + pos, raw.begin() + pos + X25519_BYTES);
    pos += X25519_BYTES;
    outPub.mlkem_pk.assign(raw.begin() + pos, raw.begin() + pos + MLKEM_PK_BYTES);
    return true;
}

CryptoStatus exportPrivateKeyArmorWithDigest(
    const HybridKeypair &pair,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    ArgonProfile profile,
    std::string &outArmored
) {
    if (pair.x25519_sk.size() != X25519_BYTES ||
        pair.mlkem_sk.size() != MLKEM_SK_BYTES ||
        pair.pub.x25519_pk.size() != X25519_BYTES ||
        pair.pub.mlkem_pk.size() != MLKEM_PK_BYTES) {
        return CryptoStatus::InvalidKey;
    }

    std::vector<uint8_t> bundle;
    bundle.reserve(sizeof(MAGIC_PRIVKEY) + X25519_BYTES * 2 + MLKEM_PK_BYTES + MLKEM_SK_BYTES);
    bundle.insert(bundle.end(), MAGIC_PRIVKEY, MAGIC_PRIVKEY + sizeof(MAGIC_PRIVKEY));
    bundle.insert(bundle.end(), pair.pub.x25519_pk.begin(), pair.pub.x25519_pk.end());
    bundle.insert(bundle.end(), pair.pub.mlkem_pk.begin(), pair.pub.mlkem_pk.end());
    bundle.insert(bundle.end(), pair.x25519_sk.begin(), pair.x25519_sk.end());
    bundle.insert(bundle.end(), pair.mlkem_sk.begin(), pair.mlkem_sk.end());

    uint32_t memKiB = 0, iters = 0;
    argonParams(profile, memKiB, iters);
    uint32_t lanes = detectOptimalArgonLanes();

    uint8_t salt[SALT_BYTES]{};
    if (!randomBytes(salt, sizeof(salt))) {
        secureWipeBytes(bundle);
        return CryptoStatus::RngError;
    }

    uint8_t key[KEY_BYTES]{};
    LockedSecretGuard keyGuard(key, sizeof(key));
    if (!derivePasswordKey(passwordUtf8, keyfile, salt, memKiB, iters, lanes, 2, key)) {
        secureWipe(salt, sizeof(salt));
        secureWipeBytes(bundle);
        return CryptoStatus::InvalidFormat;
    }

    std::vector<uint8_t> modeHeader;
    writeU32LE(modeHeader, memKiB);
    writeU32LE(modeHeader, iters);
    modeHeader.push_back(static_cast<uint8_t>(lanes));
    modeHeader.insert(modeHeader.end(), salt, salt + SALT_BYTES);

    uint8_t extraFlags = (keyfile && keyfile->present) ? FLAG_KEYFILE_REQUIRED : 0;

    std::vector<uint8_t> raw;
    CryptoStatus st = lockRawEnvelope(
        bundle.data(),
        bundle.size(),
        false,
        static_cast<uint8_t>(EnvelopeMode::Password),
        extraFlags,
        modeHeader,
        key,
        raw
    );

    secureWipe(key, sizeof(key));
    secureWipe(salt, sizeof(salt));
    secureWipeBytes(bundle);

    if (st == CryptoStatus::Ok) {
        outArmored = wrapArmor(ARMOR_SK_BEGIN, ARMOR_SK_END, raw);
    }
    return st;
}

CryptoStatus exportPrivateKeyArmor(
    const HybridKeypair &pair,
    const std::string &passwordUtf8,
    const std::vector<uint8_t> *keyfileBytes,
    ArgonProfile profile,
    std::string &outArmored
) {
    KeyfileDigest kf;
    digestFromBytes(keyfileBytes, kf);
    return exportPrivateKeyArmorWithDigest(pair, passwordUtf8, &kf, profile, outArmored);
}

CryptoStatus importPrivateKeyArmorWithDigest(
    const std::string &armored,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    HybridKeypair &outPair
) {
    outPair.wipe();
    std::vector<uint8_t> raw;
    if (!unwrapArmor(armored, ARMOR_SK_BEGIN, ARMOR_SK_END, raw)) {
        return CryptoStatus::InvalidKey;
    }

    EnvelopeInfo info{};
    size_t headerLen = 0;
    const uint8_t *noncePtr = nullptr;
    uint32_t origLen = 0;
    const uint8_t *cipherPtr = nullptr;
    size_t cipherLen = 0;
    const uint8_t *macPtr = nullptr;
    const uint8_t *saltPtr = nullptr;

    if (!decodeEnvelopeHeader(raw, info, headerLen, noncePtr, origLen, cipherPtr, cipherLen, macPtr, saltPtr)) {
        return CryptoStatus::InvalidKey;
    }
    constexpr size_t EXPECTED = sizeof(MAGIC_PRIVKEY) + X25519_BYTES * 2 + MLKEM_PK_BYTES + MLKEM_SK_BYTES;
    if (info.mode != EnvelopeMode::Password || info.compressed || cipherLen != EXPECTED || saltPtr == nullptr) {
        return CryptoStatus::InvalidKey;
    }

    uint8_t key[KEY_BYTES]{};
    LockedSecretGuard keyGuard(key, sizeof(key));
    if (!derivePasswordKey(passwordUtf8, keyfile, saltPtr, info.argonMemKiB, info.argonIters, info.argonLanes, info.formatVersion, key)) {
        return CryptoStatus::InvalidKey;
    }

    std::vector<uint8_t> bundle(cipherLen);
    int rc = crypto_aead_unlock(
        safeMutPtr(bundle),
        macPtr,
        key,
        noncePtr,
        raw.data(),
        headerLen,
        cipherPtr,
        cipherLen
    );
    secureWipe(key, sizeof(key));

    if (rc != 0) {
        secureWipeBytes(bundle);
        return CryptoStatus::AuthFailed;
    }

    if (bundle.size() != EXPECTED || std::memcmp(bundle.data(), MAGIC_PRIVKEY, sizeof(MAGIC_PRIVKEY)) != 0) {
        secureWipeBytes(bundle);
        return CryptoStatus::InvalidKey;
    }

    size_t pos = sizeof(MAGIC_PRIVKEY);
    outPair.pub.x25519_pk.assign(bundle.begin() + pos, bundle.begin() + pos + X25519_BYTES); pos += X25519_BYTES;
    outPair.pub.mlkem_pk.assign(bundle.begin() + pos, bundle.begin() + pos + MLKEM_PK_BYTES); pos += MLKEM_PK_BYTES;
    outPair.x25519_sk.assign(bundle.begin() + pos, bundle.begin() + pos + X25519_BYTES); pos += X25519_BYTES;
    outPair.mlkem_sk.assign(bundle.begin() + pos, bundle.begin() + pos + MLKEM_SK_BYTES);

    secureWipeBytes(bundle);
    return CryptoStatus::Ok;
}

CryptoStatus importPrivateKeyArmor(
    const std::string &armored,
    const std::string &passwordUtf8,
    const std::vector<uint8_t> *keyfileBytes,
    HybridKeypair &outPair
) {
    KeyfileDigest kf;
    digestFromBytes(keyfileBytes, kf);
    return importPrivateKeyArmorWithDigest(armored, passwordUtf8, &kf, outPair);
}

PasswordStrength estimatePasswordStrength(const std::string &passwordUtf8) {
    PasswordStrength res{};
    if (passwordUtf8.empty()) {
        return res;
    }

    bool hasLower = false, hasUpper = false, hasDigit = false, hasSymbol = false;
    int uniqueChars = 0;
    bool seen[256]{};

    for (unsigned char c : passwordUtf8) {
        if (!seen[c]) {
            seen[c] = true;
            uniqueChars++;
        }
        if (c >= 'a' && c <= 'z') hasLower = true;
        else if (c >= 'A' && c <= 'Z') hasUpper = true;
        else if (c >= '0' && c <= '9') hasDigit = true;
        else hasSymbol = true;
    }

    int score = 0;
    size_t len = passwordUtf8.size();
    score += static_cast<int>(std::min<size_t>(len, 32) * 2.5); // up to 80 pts for length
    int classes = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
    score += classes * 5; // up to 20 pts for character variety

    // Count word-like segments (helpful for lowercase Diceware passphrases)
    int separators = 0;
    for (unsigned char c : passwordUtf8) {
        if (c == '-' || c == ' ' || c == '_' || c == '.') {
            separators++;
        }
    }
    if (separators >= 3 && len >= 24 && uniqueChars >= 10) {
        score += 12;
    }

    // Penalty for very low character diversity (e.g., "aaaaaaaaaaaa")
    if (len >= 6 && uniqueChars <= 3) {
        score -= 40;
    } else if (uniqueChars < static_cast<int>(len / 3)) {
        score -= 15;
    }

    // Penalty for simple ascending/descending runs (e.g., "123456", "abcdef")
    int run = 1, maxRun = 1;
    for (size_t i = 1; i < len; ++i) {
        int diff = static_cast<int>(passwordUtf8[i]) - static_cast<int>(passwordUtf8[i - 1]);
        if (diff == 1 || diff == -1) {
            run++;
            if (run > maxRun) maxRun = run;
        } else {
            run = 1;
        }
    }
    if (maxRun >= 4) {
        score -= (maxRun - 3) * 8;
    }

    score = std::clamp(score, 0, 100);
    res.score = score;
    if (len < 8 || score < 42) {
        res.level = PasswordStrengthLevel::Weak;
    } else if (score < 72) {
        res.level = PasswordStrengthLevel::Medium;
    } else {
        res.level = PasswordStrengthLevel::Strong;
    }
    return res;
}

std::string computeHashHex(const uint8_t *data, size_t len, HashAlgorithm algo) {
    uint8_t digest[64]{};
    size_t digestLen = 32;

    std::string computeHashHexSafeDummy;
    const uint8_t *safeData = safeConstPtr(data, len);
    (void)computeHashHexSafeDummy;

    switch (algo) {
    case HashAlgorithm::Blake2b_256:
        digestLen = 32;
        crypto_blake2b(digest, digestLen, safeData, len);
        break;
    case HashAlgorithm::Blake2b_512:
        digestLen = 64;
        crypto_blake2b(digest, digestLen, safeData, len);
        break;
    case HashAlgorithm::Sha3_256:
        digestLen = 32;
        sha3_256(digest, safeData, len);
        break;
    case HashAlgorithm::Sha3_512:
        digestLen = 64;
        sha3_512(digest, safeData, len);
        break;
    }

    return bytesToHex(digest, digestLen);
}

struct HashStream::Impl {
    HashAlgorithm algo;
    bool finalized = false;
    crypto_blake2b_ctx blake{};
    sha3_256incctx sha3_256_ctx{};
    sha3_512incctx sha3_512_ctx{};
};

HashStream::HashStream(HashAlgorithm algo) : impl_(new Impl{algo, false, {}, {}, {}}) {
    switch (algo) {
    case HashAlgorithm::Blake2b_256:
        crypto_blake2b_init(&impl_->blake, 32);
        break;
    case HashAlgorithm::Blake2b_512:
        crypto_blake2b_init(&impl_->blake, 64);
        break;
    case HashAlgorithm::Sha3_256:
        sha3_256_inc_init(&impl_->sha3_256_ctx);
        break;
    case HashAlgorithm::Sha3_512:
        sha3_512_inc_init(&impl_->sha3_512_ctx);
        break;
    }
}

HashStream::~HashStream() {
    if (!impl_) {
        return;
    }
    if (!impl_->finalized) {
        if (impl_->algo == HashAlgorithm::Sha3_256) {
            sha3_256_inc_ctx_release(&impl_->sha3_256_ctx);
        } else if (impl_->algo == HashAlgorithm::Sha3_512) {
            sha3_512_inc_ctx_release(&impl_->sha3_512_ctx);
        }
    }
    crypto_wipe(&impl_->blake, sizeof(impl_->blake));
    delete impl_;
    impl_ = nullptr;
}

void HashStream::update(const uint8_t *data, size_t len) {
    if (!impl_ || impl_->finalized || len == 0 || data == nullptr) {
        return;
    }
    switch (impl_->algo) {
    case HashAlgorithm::Blake2b_256:
    case HashAlgorithm::Blake2b_512:
        crypto_blake2b_update(&impl_->blake, data, len);
        break;
    case HashAlgorithm::Sha3_256:
        sha3_256_inc_absorb(&impl_->sha3_256_ctx, data, len);
        break;
    case HashAlgorithm::Sha3_512:
        sha3_512_inc_absorb(&impl_->sha3_512_ctx, data, len);
        break;
    }
}

std::string HashStream::finalizeHex() {
    if (!impl_ || impl_->finalized) {
        return "";
    }
    impl_->finalized = true;
    uint8_t digest[64]{};
    size_t digestLen = 32;
    switch (impl_->algo) {
    case HashAlgorithm::Blake2b_256:
        digestLen = 32;
        crypto_blake2b_final(&impl_->blake, digest);
        break;
    case HashAlgorithm::Blake2b_512:
        digestLen = 64;
        crypto_blake2b_final(&impl_->blake, digest);
        break;
    case HashAlgorithm::Sha3_256:
        digestLen = 32;
        sha3_256_inc_finalize(digest, &impl_->sha3_256_ctx);
        break;
    case HashAlgorithm::Sha3_512:
        digestLen = 64;
        sha3_512_inc_finalize(digest, &impl_->sha3_512_ctx);
        break;
    }
    return bytesToHex(digest, digestLen);
}

} // namespace aegis
