#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aegis {

enum class ArgonProfile : uint8_t {
    Fast = 0,      // 16 MiB, 2 iterations
    Standard = 1,  // 64 MiB, 3 iterations
    Paranoid = 2,  // 128 MiB, 4 iterations
    Ultra = 3      // 256 MiB, 4 iterations (for 8+ GiB RAM systems)
};

enum class EnvelopeMode : uint8_t {
    Unknown = 0,
    Password = 1,
    HybridPQ = 2
};

enum class PasswordStrengthLevel : uint8_t {
    Weak = 0,    // Red
    Medium = 1,  // Yellow
    Strong = 2   // Green
};

struct PasswordStrength {
    PasswordStrengthLevel level = PasswordStrengthLevel::Weak;
    int score = 0; // 0..100
};

struct EnvelopeInfo {
    bool valid = false;
    uint8_t formatVersion = 2; // 1 = AEGIS1 (legacy read), 2 = AEGIS2 (current)
    EnvelopeMode mode = EnvelopeMode::Unknown;
    bool compressed = false;
    bool keyfileRequired = false;
    uint32_t argonMemKiB = 0;
    uint32_t argonIters = 0;
    uint32_t argonLanes = 1;
};

struct HybridPublicKey {
    std::vector<uint8_t> x25519_pk;   // 32 bytes
    std::vector<uint8_t> mlkem_pk;    // 1568 bytes (ML-KEM-1024)
};

struct HybridKeypair {
    HybridPublicKey pub;
    std::vector<uint8_t> x25519_sk;   // 32 bytes
    std::vector<uint8_t> mlkem_sk;    // 3168 bytes (ML-KEM-1024)

    ~HybridKeypair();
    void wipe();
};

struct KeyfileDigest {
    bool present = false;
    bool locked = false;
    uint8_t hash64[64]{};

    ~KeyfileDigest();
    void wipe();
};

// Streams a keyfile in 64 KiB chunks to compute its BLAKE2b-512 digest without loading it into RAM.
bool computeKeyfileDigestFromFile(const std::wstring &filePath, KeyfileDigest &outDigest);

enum class CryptoStatus : uint8_t {
    Ok = 0,
    InvalidFormat,
    UnsupportedVersion,
    AuthFailed,
    CompressionError,
    DecompressionLimit,
    RngError,
    KeyfileReadError,
    InvalidKey
};

// Securely wipes a buffer so the compiler cannot optimize it away.
void secureWipe(void *ptr, size_t len);
void secureWipeString(std::string &s);
void secureWipeBytes(std::vector<uint8_t> &v);

// CSPRNG wrapper (BCryptGenRandom).
bool randomBytes(uint8_t *out, size_t len);

// Base64 helpers (standard alphabet, optional line wrapping).
std::string base64Encode(const uint8_t *data, size_t len, size_t wrapCols = 64);
bool base64Decode(const std::string &in, std::vector<uint8_t> &out);

// Inspects an armored or raw block without decrypting.
EnvelopeInfo inspectArmored(const std::string &armoredText);

// Returns adaptive Argon2id lane count based on host CPU cores & physical RAM (1 on <= 3 GiB RAM or <= 2 cores).
uint32_t detectOptimalArgonLanes();

// Password-based AEAD encryption (Argon2id + XChaCha20-Poly1305 + optional keyfile BLAKE2b).
CryptoStatus encryptPassword(
    const std::string &plaintextUtf8,
    const std::string &passwordUtf8,
    const std::vector<uint8_t> *keyfileBytes, // nullptr if no keyfile
    ArgonProfile profile,
    bool enableCompression,
    std::string &outArmored
);

CryptoStatus decryptPassword(
    const std::string &armoredText,
    const std::string &passwordUtf8,
    const std::vector<uint8_t> *keyfileBytes, // nullptr if no keyfile
    std::string &outPlaintextUtf8
);

CryptoStatus encryptPasswordWithDigest(
    const std::string &plaintextUtf8,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    ArgonProfile profile,
    bool enableCompression,
    std::string &outArmored
);

CryptoStatus decryptPasswordWithDigest(
    const std::string &armoredText,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    std::string &outPlaintextUtf8
);

// Post-Quantum Hybrid AEAD encryption (ML-KEM-1024 + X25519 + XChaCha20-Poly1305).
CryptoStatus generateHybridKeypair(HybridKeypair &outPair);

CryptoStatus encryptHybrid(
    const std::string &plaintextUtf8,
    const HybridPublicKey &recipientPub,
    bool enableCompression,
    std::string &outArmored
);

CryptoStatus decryptHybrid(
    const std::string &armoredText,
    const HybridKeypair &recipientPair,
    std::string &outPlaintextUtf8
);

// Armored public/private key serialization (private key is encrypted with Argon2id + XChaCha20-Poly1305).
std::string exportPublicKeyArmor(const HybridPublicKey &pub);
bool importPublicKeyArmor(const std::string &armored, HybridPublicKey &outPub);

CryptoStatus exportPrivateKeyArmor(
    const HybridKeypair &pair,
    const std::string &passwordUtf8,
    const std::vector<uint8_t> *keyfileBytes,
    ArgonProfile profile,
    std::string &outArmored
);

CryptoStatus importPrivateKeyArmor(
    const std::string &armored,
    const std::string &passwordUtf8,
    const std::vector<uint8_t> *keyfileBytes,
    HybridKeypair &outPair
);

CryptoStatus exportPrivateKeyArmorWithDigest(
    const HybridKeypair &pair,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    ArgonProfile profile,
    std::string &outArmored
);

CryptoStatus importPrivateKeyArmorWithDigest(
    const std::string &armored,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    HybridKeypair &outPair
);

// Fast password strength estimator (microseconds, zero heavy allocations).
PasswordStrength estimatePasswordStrength(const std::string &passwordUtf8);

// Raw binary & auto-detect (binary AEGIS1/AEGIS2 or ASCII armor) APIs for CLI / file encryption.
EnvelopeInfo inspectEnvelopeBytes(const std::vector<uint8_t> &raw);
EnvelopeInfo inspectInput(const std::string &data);

CryptoStatus encryptPasswordRawWithDigest(
    const uint8_t *plaintext,
    size_t plaintextLen,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    ArgonProfile profile,
    bool enableCompression,
    std::vector<uint8_t> &outRaw
);

CryptoStatus decryptPasswordRawWithDigest(
    const std::vector<uint8_t> &raw,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    std::vector<uint8_t> &outPlaintext
);

CryptoStatus decryptAnyPasswordWithDigest(
    const std::string &data,
    const std::string &passwordUtf8,
    const KeyfileDigest *keyfile,
    std::vector<uint8_t> &outPlaintext
);

CryptoStatus encryptHybridRaw(
    const uint8_t *plaintext,
    size_t plaintextLen,
    const HybridPublicKey &recipientPub,
    bool enableCompression,
    std::vector<uint8_t> &outRaw
);

CryptoStatus decryptHybridRaw(
    const std::vector<uint8_t> &raw,
    const HybridKeypair &recipientPair,
    std::vector<uint8_t> &outPlaintext
);

CryptoStatus decryptAnyHybrid(
    const std::string &data,
    const HybridKeypair &recipientPair,
    std::vector<uint8_t> &outPlaintext
);

// Modern cryptographic hashes (hex output).
enum class HashAlgorithm : uint8_t {
    Blake2b_256 = 0,
    Blake2b_512 = 1,
    Sha3_256 = 2,
    Sha3_512 = 3
};

std::string computeHashHex(const uint8_t *data, size_t len, HashAlgorithm algo);

// Streaming O(1)-RAM cryptographic hash helper.
class HashStream {
public:
    explicit HashStream(HashAlgorithm algo);
    ~HashStream();
    HashStream(const HashStream &) = delete;
    HashStream &operator=(const HashStream &) = delete;

    void update(const uint8_t *data, size_t len);
    std::string finalizeHex();

private:
    struct Impl;
    Impl *impl_ = nullptr;
};

} // namespace aegis
