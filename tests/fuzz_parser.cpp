#include "AegisCrypto.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

using namespace aegis;

static const HybridKeypair &getFuzzKeypair() {
    static HybridKeypair kp;
    static bool initialized = false;
    if (!initialized) {
        if (generateHybridKeypair(kp) != CryptoStatus::Ok) {
            std::abort();
        }
        initialized = true;
    }
    return kp;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 1024u * 1024u) {
        return 0;
    }

    std::string rawInput(reinterpret_cast<const char *>(data), size);

    // 1. Fuzz raw Base64 decoder directly
    {
        std::vector<uint8_t> b64Out;
        (void)base64Decode(rawInput, b64Out);
    }

    // 2. Fuzz ASCII-armored envelope & key parsers both raw and wrapped
    std::string b64Body = base64Encode(data, size, 64);
    std::string wrappedMsg = "-----BEGIN NPPAEGIS ENCRYPTED-----\r\n" + b64Body + "\r\n-----END NPPAEGIS ENCRYPTED-----";
    std::string wrappedPk  = "-----BEGIN NPPAEGIS PUBLIC KEY-----\r\n" + b64Body + "\r\n-----END NPPAEGIS PUBLIC KEY-----";
    std::string wrappedSk  = "-----BEGIN NPPAEGIS PRIVATE KEY-----\r\n" + b64Body + "\r\n-----END NPPAEGIS PRIVATE KEY-----";

    (void)inspectArmored(rawInput);
    EnvelopeInfo ei = inspectArmored(wrappedMsg);

    // Bound Argon2 work in fuzz target so libFuzzer maintains high exec/s while testing full unlock paths
    const bool allowKdf = !ei.valid || (ei.argonMemKiB <= 16384 && ei.argonIters <= 2);
    if (allowKdf) {
        std::string plainOut;
        (void)decryptPassword(wrappedMsg, "fuzz-pass", nullptr, plainOut);
    }

    {
        std::string hybOut;
        (void)decryptHybrid(wrappedMsg, getFuzzKeypair(), hybOut);
    }

    {
        HybridPublicKey pubOut;
        (void)importPublicKeyArmor(rawInput, pubOut);
        (void)importPublicKeyArmor(wrappedPk, pubOut);
    }

    if (allowKdf) {
        HybridKeypair skOut;
        (void)importPrivateKeyArmor(wrappedSk, "fuzz-pass", nullptr, skOut);
    }

    return 0;
}
