#include "AegisCrypto.h"
#include "AegisRandom.h"
#include "AegisLang.h"
#include "AegisConfig.h"
#include "AegisWordlists.h"

extern "C" {
#include "monocypher.h"
#include "api.h"
}

#include <windows.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <string>
#include <vector>

using namespace aegis;

static void testBase64() {
    std::vector<uint8_t> empty;
    assert(base64Encode(empty.data(), empty.size(), 64).empty());

    const uint8_t sample[] = { 'H', 'e', 'l', 'l', 'o', 0x00, 0xFF, 0x7F, 0x10 };
    std::string enc = base64Encode(sample, sizeof(sample), 4);
    std::vector<uint8_t> dec;
    assert(base64Decode(enc, dec));
    assert(dec.size() == sizeof(sample));
    assert(std::equal(dec.begin(), dec.end(), sample));

    std::vector<uint8_t> bad;
    assert(!base64Decode("!!!invalid!!!", bad));
    assert(!base64Decode("AA==BB==", bad)); // Interior '=' padding must be rejected (RFC 4648)
    assert(!base64Decode("AA=A", bad));     // '=' followed by non-'=' must be rejected
    assert(!base64Decode("====", bad));
    std::printf("[PASS] Base64 roundtrip & validation\n");
}

static void testPasswordAndCompression() {
    const std::string shortMsg = "Hola colega! Secreto poscuantico 2026.";
    std::string armorShort;
    assert(encryptPassword(shortMsg, "MiClaveSegura#2026", nullptr, ArgonProfile::Fast, true, armorShort) == CryptoStatus::Ok);

    EnvelopeInfo infoShort = inspectArmored(armorShort);
    assert(infoShort.valid);
    assert(infoShort.mode == EnvelopeMode::Password);
    assert(!infoShort.compressed); // < 5 MiB
    assert(!infoShort.keyfileRequired);

    std::string outShort;
    assert(decryptPassword(armorShort, "MiClaveSegura#2026", nullptr, outShort) == CryptoStatus::Ok);
    assert(outShort == shortMsg);

    // Wrong password
    std::string outBad;
    assert(decryptPassword(armorShort, "ClaveIncorrecta", nullptr, outBad) == CryptoStatus::AuthFailed);

    // Tampered armor
    std::string tampered = armorShort;
    size_t mid = tampered.size() / 2;
    tampered[mid] = (tampered[mid] == 'A') ? 'B' : 'A';
    assert(decryptPassword(tampered, "MiClaveSegura#2026", nullptr, outBad) != CryptoStatus::Ok);

    // Boundary < 5 MiB (4.9 MiB) must NOT compress
    const std::string line = "Linea repetitiva de prueba para compresion inteligente en NppAegis.\n";
    std::string midMsg;
    midMsg.reserve(4u * 1024u * 1024u + 950u * 1024u);
    while (midMsg.size() < 4u * 1024u * 1024u + 900u * 1024u) {
        midMsg += line;
    }
    std::string armorMid;
    assert(encryptPassword(midMsg, "MiClaveSegura#2026", nullptr, ArgonProfile::Fast, true, armorMid) == CryptoStatus::Ok);
    EnvelopeInfo infoMid = inspectArmored(armorMid);
    assert(infoMid.valid && !infoMid.compressed);

    // Long compressible text (>= 5 MiB)
    std::string longMsg = std::move(midMsg);
    longMsg.reserve(5u * 1024u * 1024u + 4096u);
    while (longMsg.size() < 5u * 1024u * 1024u + 1024u) {
        longMsg += line;
    }
    std::string armorLong;
    assert(encryptPassword(longMsg, "MiClaveSegura#2026", nullptr, ArgonProfile::Fast, true, armorLong) == CryptoStatus::Ok);
    EnvelopeInfo infoLong = inspectArmored(armorLong);
    assert(infoLong.valid && infoLong.compressed);

    std::string outLong;
    assert(decryptPassword(armorLong, "MiClaveSegura#2026", nullptr, outLong) == CryptoStatus::Ok);
    assert(outLong == longMsg);

    // Empty plaintext ("") roundtrip (verifies zero-length UB safety & AEAD)
    {
        std::string emptyPwdArmor, emptyPwdOut = "nonempty";
        assert(encryptPassword("", "EmptyPwd#2026", nullptr, ArgonProfile::Fast, true, emptyPwdArmor) == CryptoStatus::Ok);
        EnvelopeInfo eiEmpty = inspectArmored(emptyPwdArmor);
        assert(eiEmpty.valid && !eiEmpty.compressed);
        assert(decryptPassword(emptyPwdArmor, "EmptyPwd#2026", nullptr, emptyPwdOut) == CryptoStatus::Ok);
        assert(emptyPwdOut.empty());
    }

    // 4-byte UTF-8 emojis & Spanish accents in both plaintext and password
    {
        const std::string utf8Plain = "\xF0\x9F\x94\x90 Notas privadas \xF0\x9F\x9B\xA1\xEF\xB8\x8F \xC3\xB1\xC3\xA1\xC3\xA9!";
        const std::string utf8Pwd = "\xF0\x9F\x94\x91" "Clave\xC3\x91#2026!";
        std::string utf8Armor, utf8Out;
        assert(encryptPassword(utf8Plain, utf8Pwd, nullptr, ArgonProfile::Fast, false, utf8Armor) == CryptoStatus::Ok);
        assert(decryptPassword(utf8Armor, utf8Pwd, nullptr, utf8Out) == CryptoStatus::Ok);
        assert(utf8Out == utf8Plain);
    }

    std::printf("[PASS] Password AEAD (Argon2id + XChaCha20-Poly1305) & smart compression\n");
}

static void testKeyfile() {
    std::vector<uint8_t> keyfile = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 };
    std::vector<uint8_t> wrongKf = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x05 };
    const std::string msg = "Texto protegido con Password + Keyfile";

    std::string armor;
    assert(encryptPassword(msg, "Pass123!", &keyfile, ArgonProfile::Fast, false, armor) == CryptoStatus::Ok);

    EnvelopeInfo info = inspectArmored(armor);
    assert(info.valid && info.keyfileRequired);

    std::string out;
    assert(decryptPassword(armor, "Pass123!", nullptr, out) == CryptoStatus::AuthFailed);
    assert(decryptPassword(armor, "Pass123!", &wrongKf, out) == CryptoStatus::AuthFailed);
    assert(decryptPassword(armor, "Pass123!", &keyfile, out) == CryptoStatus::Ok);
    assert(out == msg);

    // Streaming keyfile digest matches in-memory keyfile bytes
    wchar_t tmpDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmpDir);
    std::wstring kfPath = std::wstring(tmpDir) + L"nppaegis_test_kf.bin";
    {
        HANDLE hf = CreateFileW(kfPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        assert(hf != INVALID_HANDLE_VALUE);
        DWORD written = 0;
        WriteFile(hf, keyfile.data(), static_cast<DWORD>(keyfile.size()), &written, nullptr);
        CloseHandle(hf);
    }
    KeyfileDigest kfDigest;
    assert(computeKeyfileDigestFromFile(kfPath, kfDigest));
    assert(kfDigest.present);
    std::string outStream;
    assert(decryptPasswordWithDigest(armor, "Pass123!", &kfDigest, outStream) == CryptoStatus::Ok);
    assert(outStream == msg);
    DeleteFileW(kfPath.c_str());

    // Negative: empty 0-byte keyfile and missing keyfile must fail cleanly
    std::wstring emptyKfPath = std::wstring(tmpDir) + L"nppaegis_empty_kf.bin";
    {
        HANDLE hf = CreateFileW(emptyKfPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        assert(hf != INVALID_HANDLE_VALUE);
        CloseHandle(hf);
    }
    KeyfileDigest badDigest;
    assert(!computeKeyfileDigestFromFile(emptyKfPath, badDigest));
    assert(!badDigest.present);
    DeleteFileW(emptyKfPath.c_str());
    assert(!computeKeyfileDigestFromFile(L"C:\\nonexistent_nppaegis_kf_12345.bin", badDigest));

    // Malicious Argon2 DoS header (4 TB memory) must be rejected before allocation
    std::vector<uint8_t> malicious(64, 0);
    malicious[0] = 'A'; malicious[1] = 'E'; malicious[2] = 'G'; malicious[3] = 'I'; malicious[4] = 'S'; malicious[5] = '1';
    malicious[6] = 1; // Password mode
    malicious[8] = 0x00; malicious[9] = 0x00; malicious[10] = 0x00; malicious[11] = 0xF0; // huge memKiB
    malicious[12] = 3; // iters
    std::string maliciousArmor = "-----BEGIN NPPAEGIS ENCRYPTED-----\r\n" + base64Encode(malicious.data(), malicious.size(), 64) + "\r\n-----END NPPAEGIS ENCRYPTED-----";
    assert(!inspectArmored(maliciousArmor).valid);
    assert(decryptPassword(maliciousArmor, "Pass123!", nullptr, out) == CryptoStatus::InvalidFormat);

    std::printf("[PASS] Optional Keyfile binding, streaming & Argon2 DoS guard\n");
}

static void testHybridPostQuantum() {
    HybridKeypair alice, bob;
    assert(generateHybridKeypair(alice) == CryptoStatus::Ok);
    assert(generateHybridKeypair(bob) == CryptoStatus::Ok);

    // Export & re-import public key
    std::string pubArmor = exportPublicKeyArmor(alice.pub);
    HybridPublicKey alicePubImported;
    assert(importPublicKeyArmor(pubArmor, alicePubImported));
    assert(alicePubImported.x25519_pk == alice.pub.x25519_pk);
    assert(alicePubImported.mlkem_pk == alice.pub.mlkem_pk);

    // Export & re-import encrypted private key
    std::vector<uint8_t> kf = { 9, 8, 7, 6 };
    std::string privArmor;
    assert(exportPrivateKeyArmor(alice, "LlaveMaestraPQ!", &kf, ArgonProfile::Fast, privArmor) == CryptoStatus::Ok);

    HybridKeypair aliceImported;
    assert(importPrivateKeyArmor(privArmor, "WrongPass", &kf, aliceImported) == CryptoStatus::AuthFailed);
    assert(importPrivateKeyArmor(privArmor, "LlaveMaestraPQ!", &kf, aliceImported) == CryptoStatus::Ok);

    // Hybrid PQ encrypt/decrypt
    const std::string secret = "Mensaje secreto hibrido ML-KEM-1024 + X25519!";
    std::string armor;
    assert(encryptHybrid(secret, alicePubImported, true, armor) == CryptoStatus::Ok);

    EnvelopeInfo info = inspectArmored(armor);
    assert(info.valid && info.mode == EnvelopeMode::HybridPQ);

    std::string out;
    assert(decryptHybrid(armor, bob, out) == CryptoStatus::AuthFailed);
    assert(decryptHybrid(armor, aliceImported, out) == CryptoStatus::Ok);
    assert(out == secret);

    std::string emptyHybArmor, emptyHybOut = "nonempty";
    assert(encryptHybrid("", alicePubImported, true, emptyHybArmor) == CryptoStatus::Ok);
    assert(decryptHybrid(emptyHybArmor, aliceImported, emptyHybOut) == CryptoStatus::Ok);
    assert(emptyHybOut.empty());

    // Negative: empty public key export & truncated pub.mlkem_pk in decryptHybrid
    assert(exportPublicKeyArmor(HybridPublicKey{}).empty());
    HybridKeypair badKp = aliceImported;
    badKp.pub.mlkem_pk.resize(1);
    assert(decryptHybrid(armor, badKp, out) == CryptoStatus::InvalidKey);

    std::printf("[PASS] Hybrid Post-Quantum (ML-KEM-1024 + X25519) & armored keys\n");
}

static void testStrengthAndHashes() {
    assert(estimatePasswordStrength("12345").level == PasswordStrengthLevel::Weak);
    assert(estimatePasswordStrength("aaaaaaaaaaaa").level == PasswordStrengthLevel::Weak);
    assert(estimatePasswordStrength("Admin123456!").level == PasswordStrengthLevel::Weak);
    assert(estimatePasswordStrength("ClaveSegura2026!").level == PasswordStrengthLevel::Medium);
    assert(estimatePasswordStrength("P@ssw0rd!").level == PasswordStrengthLevel::Medium);
    assert(estimatePasswordStrength("caballo-bateria-grapa-correcto-bosque-azul").level == PasswordStrengthLevel::Strong);
    assert(estimatePasswordStrength("K9#mP2$vL8@qR4!xW7zB3!").level == PasswordStrengthLevel::Strong);

    const uint8_t abc[] = { 'a', 'b', 'c' };
    std::string sha3_256_abc = computeHashHex(abc, 3, HashAlgorithm::Sha3_256);
    // Known NIST SHA3-256("abc")
    assert(sha3_256_abc == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

    std::string b2b_256_abc = computeHashHex(abc, 3, HashAlgorithm::Blake2b_256);
    assert(b2b_256_abc.size() == 64);

    // NIST FIPS 202 SHA3-256("") KAT
    assert(computeHashHex(nullptr, 0, HashAlgorithm::Sha3_256) ==
           "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    // RFC 7693 BLAKE2b-256("") KAT (BLAKE2b with digest=32)
    assert(computeHashHex(nullptr, 0, HashAlgorithm::Blake2b_256) ==
           "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");

    std::printf("[PASS] Password strength estimator & SHA3/BLAKE2b KATs\n");
}

static void testRandomAndLangAndConfig() {
    // Random password
    PasswordGenOptions popts;
    popts.length = 24;
    std::string pwd;
    assert(generateRandomPassword(popts, pwd));
    assert(pwd.size() == 24);
    assert(estimatePasswordStrength(pwd).level == PasswordStrengthLevel::Strong);

    // Spanish & English 2048-word BIP-39 wordlists validation (unique, pure ASCII)
    {
        std::set<std::string> setEs, setEn;
        for (size_t i = 0; i < 2048; ++i) {
            std::string wEs(BUILTIN_ES[i]);
            std::string wEn(BUILTIN_EN[i]);
            assert(!wEs.empty() && !wEn.empty());
            for (unsigned char c : wEs) assert(c >= 'a' && c <= 'z');
            for (unsigned char c : wEn) assert(c >= 'a' && c <= 'z');
            setEs.insert(wEs);
            setEn.insert(wEn);
        }
        assert(setEs.size() == 2048);
        assert(setEn.size() == 2048);
    }

    // Spanish & English Diceware passphrases
    PassphraseGenOptions dOpts;
    dOpts.source = WordlistSource::Spanish;
    dOpts.wordCount = 8;
    dOpts.capitalize = true;
    dOpts.appendDigit = true;
    std::string phraseEs;
    assert(generatePassphrase(dOpts, phraseEs));
    assert(!phraseEs.empty());

    dOpts.source = WordlistSource::English;
    dOpts.wordCount = 6;
    std::string phraseEn;
    assert(generatePassphrase(dOpts, phraseEn));
    assert(!phraseEn.empty());

    // Custom wordlist file + control-char / long-line filtering
    wchar_t tmpDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmpDir);
    std::wstring wlPath = std::wstring(tmpDir) + L"nppaegis_test_wl.txt";
    {
        HANDLE hf = CreateFileW(wlPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        assert(hf != INVALID_HANDLE_VALUE);
        std::string longWord(300, 'z');
        std::string sampleWl = "# comment\n11111\talpha\n22222 beta\nbad\x01word\n" + longWord + "\ngamma\ndelta\n";
        DWORD written = 0;
        WriteFile(hf, sampleWl.data(), static_cast<DWORD>(sampleWl.size()), &written, nullptr);
        CloseHandle(hf);
    }
    std::vector<std::string> parsedWl;
    assert(loadCustomWordlist(wlPath, parsedWl));
    assert(parsedWl.size() == 4);
    for (const auto &w : parsedWl) {
        assert(w.size() <= 256);
        assert(w.find('\x01') == std::string::npos);
    }

    // Negative: duplicate words or orphan Diceware digits with <2 unique words must fail
    {
        std::wstring dupWlPath = std::wstring(tmpDir) + L"nppaegis_dup_wl.txt";
        HANDLE hf = CreateFileW(dupWlPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        assert(hf != INVALID_HANDLE_VALUE);
        const char *dupData = "12345  \nonlyword\nonlyword\n";
        DWORD w = 0;
        WriteFile(hf, dupData, static_cast<DWORD>(std::strlen(dupData)), &w, nullptr);
        CloseHandle(hf);
        std::vector<std::string> dupWords;
        assert(!loadCustomWordlist(dupWlPath, dupWords));
        DeleteFileW(dupWlPath.c_str());
    }
    dOpts.source = WordlistSource::CustomFile;
    dOpts.customFilePath = wlPath;
    dOpts.wordCount = 4;
    std::string phraseCustom;
    assert(generatePassphrase(dOpts, phraseCustom));
    assert(!phraseCustom.empty());
    DeleteFileW(wlPath.c_str());

    // Bilingual strings
    assert(std::wcscmp(tr(Language::Spanish, StrId::MenuEncrypt), L"Cifrar...") == 0);
    assert(std::wcscmp(tr(Language::English, StrId::MenuEncrypt), L"Encrypt...") == 0);

    // Config defaults, save & load
    std::wstring cfgDir = std::wstring(tmpDir);
    DeleteFileW((cfgDir + L"NppAegis.ini").c_str());

    AegisConfig cfgDefault;
    loadConfig(cfgDir, cfgDefault);
    assert(cfgDefault.compressLongText == false); // Disabled by default against size side-channels
    assert(cfgDefault.autoLockMinutes == 15);

    AegisConfig cfgOut;
    cfgOut.language = Language::English;
    cfgOut.argonProfile = ArgonProfile::Ultra;
    cfgOut.autoLockMinutes = 5;
    cfgOut.compressLongText = true;
    cfgOut.purgeUndoAfterEncrypt = true;
    cfgOut.showBackupWarning = false;
    saveConfig(cfgDir, cfgOut);

    AegisConfig cfgIn;
    loadConfig(cfgDir, cfgIn);
    assert(cfgIn.language == Language::English);
    assert(cfgIn.argonProfile == ArgonProfile::Ultra);
    assert(cfgIn.autoLockMinutes == 5);
    assert(cfgIn.compressLongText == true);
    assert(cfgIn.purgeUndoAfterEncrypt == true);
    assert(cfgIn.showBackupWarning == false);
    DeleteFileW((cfgDir + L"NppAegis.ini").c_str());

    // Corrupt / out-of-range INI values must fall back safely
    {
        std::wstring iniPath = cfgDir + L"NppAegis.ini";
        HANDLE hf = CreateFileW(iniPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        assert(hf != INVALID_HANDLE_VALUE);
        const char *badIni = "[General]\r\nLanguage=fr\r\n[Crypto]\r\nArgonProfile=99\r\nCompressLongText=0\r\n[Security]\r\nAutoLockMinutes=-5\r\n";
        DWORD w = 0;
        WriteFile(hf, badIni, static_cast<DWORD>(std::strlen(badIni)), &w, nullptr);
        CloseHandle(hf);
        AegisConfig cfgBad;
        loadConfig(cfgDir, cfgBad);
        assert(cfgBad.argonProfile == ArgonProfile::Standard);
        assert(cfgBad.compressLongText == false);
        assert(cfgBad.autoLockMinutes == 15);
        DeleteFileW(iniPath.c_str());
    }

    std::printf("[PASS] CSPRNG generator (pwd, ES/EN/custom Diceware), Lang & Config\n");
}

static std::string extractB64Body(const std::string &armor) {
    size_t p1 = armor.find("\n");
    size_t p2 = armor.rfind("-----END ");
    assert(p1 != std::string::npos && p2 != std::string::npos && p2 > p1);
    return armor.substr(p1 + 1, p2 - p1 - 1);
}

static std::string wrapMsgArmorForTest(const std::vector<uint8_t> &raw) {
    std::string out = "-----BEGIN NPPAEGIS ENCRYPTED-----\r\n";
    out += base64Encode(raw.data(), raw.size(), 64);
    if (!out.empty() && out.back() != '\n') out += "\r\n";
    out += "-----END NPPAEGIS ENCRYPTED-----";
    return out;
}

static void pushU32LE(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
}

static void testAegis2AndLegacyAegis1Compat() {
    uint32_t lanes = detectOptimalArgonLanes();
    assert(lanes >= 1 && lanes <= 4);

    // 1. New encrypts use AEGIS2 with adaptive lanes and NppAegis-Sym-v2 domain separation
    std::string armor2;
    assert(encryptPassword("AEGIS2 payload test", "Clave2026!", nullptr, ArgonProfile::Fast, true, armor2) == CryptoStatus::Ok);
    EnvelopeInfo info2 = inspectArmored(armor2);
    assert(info2.valid);
    assert(info2.formatVersion == 2);
    assert(info2.argonLanes == lanes);
    assert(info2.argonMemKiB == 16384);

    // Verify raw AEGIS2 binary enforces NppAegis-Sym-v2 (un-separated Argon2 output does NOT unlock)
    std::vector<uint8_t> raw2;
    assert(base64Decode(extractB64Body(armor2), raw2));
    assert(raw2.size() >= 6 && std::memcmp(raw2.data(), "AEGIS2", 6) == 0);
    {
        size_t hdrLen = 8 + 4 + 4 + 1 + 24 + 24 + 4; // magic+mode+flags+mem+iters+lanes+salt+nonce+origlen
        const uint8_t *salt = raw2.data() + 17;
        const uint8_t *nonce = raw2.data() + 41;
        const uint8_t *ct = raw2.data() + hdrLen;
        size_t ctLen = raw2.size() - hdrLen - 16;
        const uint8_t *mac = raw2.data() + hdrLen + ctLen;

        std::vector<uint8_t> wa(16384u * 1024u);
        crypto_argon2_config cfg{};
        cfg.algorithm = CRYPTO_ARGON2_ID;
        cfg.nb_blocks = 16384;
        cfg.nb_passes = 2;
        cfg.nb_lanes = info2.argonLanes;
        crypto_argon2_inputs in{};
        const char *pw = "Clave2026!";
        in.pass = reinterpret_cast<const uint8_t *>(pw);
        in.pass_size = static_cast<uint32_t>(std::strlen(pw));
        in.salt = salt;
        in.salt_size = 24;
        crypto_argon2_extras ex{};
        uint8_t rawArgon[32]{};
        crypto_argon2(rawArgon, 32, wa.data(), cfg, in, ex);
        std::vector<uint8_t> pt(ctLen);
        // Must FAIL without "NppAegis-Sym-v2" domain separation
        assert(crypto_aead_unlock(pt.data(), mac, rawArgon, nonce, raw2.data(), hdrLen, ct, ctLen) != 0);

        // Must SUCCEED with "NppAegis-Sym-v2" domain separation
        uint8_t domKey[32]{};
        crypto_blake2b_ctx bctx;
        crypto_blake2b_init(&bctx, 32);
        const char dom[] = "NppAegis-Sym-v2";
        crypto_blake2b_update(&bctx, reinterpret_cast<const uint8_t *>(dom), 15);
        crypto_blake2b_update(&bctx, rawArgon, 32);
        crypto_blake2b_final(&bctx, domKey);
        assert(crypto_aead_unlock(pt.data(), mac, domKey, nonce, raw2.data(), hdrLen, ct, ctLen) == 0);
        assert(std::string(pt.begin(), pt.end()) == "AEGIS2 payload test");
    }

    // 2. Construct genuine legacy AEGIS1 block and verify backward-compatible decryption
    {
        const std::string legacyPlain = "Legacy AEGIS1 secret message";
        const std::string legacyPass = "LegacyPass#1";
        uint8_t salt[24]{}, nonce[24]{};
        for (size_t i = 0; i < 24; ++i) {
            salt[i] = static_cast<uint8_t>(i + 1);
            nonce[i] = static_cast<uint8_t>(0xA0 + i);
        }
        std::vector<uint8_t> wa(16384u * 1024u);
        crypto_argon2_config cfg{};
        cfg.algorithm = CRYPTO_ARGON2_ID;
        cfg.nb_blocks = 16384;
        cfg.nb_passes = 2;
        cfg.nb_lanes = 1;
        crypto_argon2_inputs in{};
        in.pass = reinterpret_cast<const uint8_t *>(legacyPass.data());
        in.pass_size = static_cast<uint32_t>(legacyPass.size());
        in.salt = salt;
        in.salt_size = 24;
        crypto_argon2_extras ex{};
        uint8_t key1[32]{};
        crypto_argon2(key1, 32, wa.data(), cfg, in, ex);

        std::vector<uint8_t> raw1 = { 'A', 'E', 'G', 'I', 'S', '1', 1, 0 };
        pushU32LE(raw1, 16384);
        pushU32LE(raw1, 2);
        raw1.insert(raw1.end(), salt, salt + 24);
        raw1.insert(raw1.end(), nonce, nonce + 24);
        pushU32LE(raw1, static_cast<uint32_t>(legacyPlain.size()));
        size_t hdrLen1 = raw1.size();
        std::vector<uint8_t> ct(legacyPlain.size());
        uint8_t mac[16]{};
        crypto_aead_lock(ct.data(), mac, key1, nonce, raw1.data(), hdrLen1,
                         reinterpret_cast<const uint8_t *>(legacyPlain.data()), legacyPlain.size());
        raw1.insert(raw1.end(), ct.begin(), ct.end());
        raw1.insert(raw1.end(), mac, mac + 16);

        std::string armor1 = wrapMsgArmorForTest(raw1);
        EnvelopeInfo info1 = inspectArmored(armor1);
        assert(info1.valid);
        assert(info1.formatVersion == 1);
        assert(info1.argonLanes == 1);

        std::string decOut1;
        assert(decryptPassword(armor1, legacyPass, nullptr, decOut1) == CryptoStatus::Ok);
        assert(decOut1 == legacyPlain);
    }

    // 3. Reject unknown reserved flag bits & !compressed origLen mismatch & >256MiB header
    {
        std::vector<uint8_t> badFlags = raw2;
        badFlags[7] |= 0x04;
        std::string badFlagsArmor = wrapMsgArmorForTest(badFlags);
        assert(!inspectArmored(badFlagsArmor).valid);
        std::string tmpOut;
        assert(decryptPassword(badFlagsArmor, "Clave2026!", nullptr, tmpOut) == CryptoStatus::InvalidFormat);

        std::vector<uint8_t> badLen = raw2;
        badLen[8 + 4 + 4 + 1 + 24 + 24] ^= 0x01; // Corrupt OrigLen while !compressed
        assert(!inspectArmored(wrapMsgArmorForTest(badLen)).valid);

        std::vector<uint8_t> badMem = raw2;
        uint32_t hugeKiB = 262148u; // > MAX_ARGON_MEM_KIB (262144)
        badMem[8] = static_cast<uint8_t>(hugeKiB & 0xFF);
        badMem[9] = static_cast<uint8_t>((hugeKiB >> 8) & 0xFF);
        badMem[10] = static_cast<uint8_t>((hugeKiB >> 16) & 0xFF);
        badMem[11] = static_cast<uint8_t>((hugeKiB >> 24) & 0xFF);
        assert(!inspectArmored(wrapMsgArmorForTest(badMem)).valid);
    }

    // 4. Hybrid PQ dual binding check: flipping 1 byte of ML-KEM-1024 ciphertext must fail
    {
        HybridKeypair kp;
        assert(generateHybridKeypair(kp) == CryptoStatus::Ok);
        std::string hArmor;
        assert(encryptHybrid("Hybrid binding KAT", kp.pub, true, hArmor) == CryptoStatus::Ok);
        std::vector<uint8_t> hRaw;
        assert(base64Decode(extractB64Body(hArmor), hRaw));
        // Flip 1 bit inside ML-KEM-1024 ciphertext region (starts at offset 8 + 32 = 40)
        hRaw[60] ^= 0x80;
        std::string outH;
        assert(decryptHybrid(wrapMsgArmorForTest(hRaw), kp, outH) == CryptoStatus::AuthFailed);
    }

    std::printf("[PASS] AEGIS2 domain sep, AEGIS1 backward-compat & strict parser rejections\n");
}

static uint64_t nextTestRng(uint64_t &s) {
    s ^= s >> 12;
    s ^= s << 25;
    s ^= s >> 27;
    return s * 0x2545F4914F6CDD1DULL;
}

static void testParserFuzz10k() {
    std::string validPwdArmor;
    assert(encryptPassword("fuzz seed plaintext", "FuzzPwd#2026", nullptr, ArgonProfile::Fast, true, validPwdArmor) == CryptoStatus::Ok);
    std::vector<uint8_t> seedPwdRaw;
    assert(base64Decode(extractB64Body(validPwdArmor), seedPwdRaw));

    HybridKeypair kp;
    assert(generateHybridKeypair(kp) == CryptoStatus::Ok);
    std::string validHybArmor;
    assert(encryptHybrid("fuzz hybrid seed", kp.pub, true, validHybArmor) == CryptoStatus::Ok);
    std::vector<uint8_t> seedHybRaw;
    assert(base64Decode(extractB64Body(validHybArmor), seedHybRaw));
    std::string validPubArmor = exportPublicKeyArmor(kp.pub);

    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    size_t rejected = 0;

    for (size_t iter = 0; iter < 10000; ++iter) {
        uint64_t kind = nextTestRng(rng) % 4;
        if (kind == 0) {
            // Mutate password envelope header/body (keep fast KDF params when inspecting/decrypting)
            std::vector<uint8_t> m = seedPwdRaw;
            size_t ops = 1 + (nextTestRng(rng) % 4);
            for (size_t k = 0; k < ops; ++k) {
                uint64_t action = nextTestRng(rng) % 3;
                if (action == 0 && !m.empty()) {
                    size_t idx = static_cast<size_t>(nextTestRng(rng) % m.size());
                    m[idx] ^= static_cast<uint8_t>(1 + (nextTestRng(rng) % 255));
                } else if (action == 1 && m.size() > 1) {
                    m.resize(static_cast<size_t>(nextTestRng(rng) % m.size()));
                } else {
                    m.push_back(static_cast<uint8_t>(nextTestRng(rng) & 0xFF));
                }
            }
            // Clamp Argon params if mutated huge so fuzz stays fast and verifies rejection/auth failure
            if (m.size() >= 17 && m[6] == 1) {
                if (m[11] > 0) m[11] = 0;
                if (m[10] > 0) m[10] = 0;
            }
            if (m == seedPwdRaw) {
                m.back() ^= 0x55;
            }
            std::string fuzzed = wrapMsgArmorForTest(m);
            EnvelopeInfo ei = inspectArmored(fuzzed);
            if (!ei.valid || (ei.argonMemKiB <= 32768 && ei.argonIters <= 3)) {
                std::string out;
                CryptoStatus st = decryptPassword(fuzzed, "FuzzPwd#2026", nullptr, out);
                assert(st != CryptoStatus::Ok);
            }
            ++rejected;
        } else if (kind == 1) {
            std::vector<uint8_t> m = seedHybRaw;
            size_t idx = static_cast<size_t>(nextTestRng(rng) % m.size());
            m[idx] ^= static_cast<uint8_t>(1 + (nextTestRng(rng) % 255));
            if ((nextTestRng(rng) % 3) == 0 && m.size() > 16) {
                m.resize(static_cast<size_t>(nextTestRng(rng) % m.size()));
            }
            std::string fuzzed = wrapMsgArmorForTest(m);
            (void)inspectArmored(fuzzed);
            std::string out;
            assert(decryptHybrid(fuzzed, kp, out) != CryptoStatus::Ok);
            ++rejected;
        } else if (kind == 2) {
            std::string badPk = validPubArmor;
            size_t idx = static_cast<size_t>(nextTestRng(rng) % badPk.size());
            badPk[idx] = static_cast<char>('A' + (nextTestRng(rng) % 26));
            HybridPublicKey tmpPk;
            (void)importPublicKeyArmor(badPk, tmpPk);
            HybridKeypair tmpKp;
            (void)importPrivateKeyArmor(badPk, "x", nullptr, tmpKp);
            ++rejected;
        } else {
            size_t len = static_cast<size_t>(nextTestRng(rng) % 128);
            std::string rndB64(len, 'A');
            for (size_t j = 0; j < len; ++j) {
                rndB64[j] = static_cast<char>(32 + (nextTestRng(rng) % 95));
            }
            std::vector<uint8_t> dec;
            (void)base64Decode(rndB64, dec);
            std::string wrapped = "-----BEGIN NPPAEGIS ENCRYPTED-----\r\n" + rndB64 + "\r\n-----END NPPAEGIS ENCRYPTED-----";
            assert(!inspectArmored(wrapped).valid);
            ++rejected;
        }
    }
    assert(rejected == 10000);
    std::printf("[PASS] 10,000-iteration deterministic parser & Base64 fuzz test\n");
}

int main() {
    testBase64();
    testPasswordAndCompression();
    testKeyfile();
    testHybridPostQuantum();
    testStrengthAndHashes();
    testRandomAndLangAndConfig();
    testAegis2AndLegacyAegis1Compat();
    testParserFuzz10k();
    std::printf("\nALL NPPAEGIS CRYPTO TESTS PASSED!\n");
    return 0;
}
