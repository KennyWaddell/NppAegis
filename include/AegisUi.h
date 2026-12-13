#pragma once

#include "AegisConfig.h"
#include "AegisCrypto.h"

#include <windows.h>
#include <functional>
#include <string>

namespace aegis {

struct SessionCredentials {
    EnvelopeMode mode = EnvelopeMode::Unknown;
    std::string passwordUtf8;
    KeyfileDigest keyfile;
    ArgonProfile profile = ArgonProfile::Standard;
    HybridPublicKey hybridPub;

    ~SessionCredentials() { wipe(); }
    void wipe() {
        secureWipeString(passwordUtf8);
        passwordUtf8.clear();
        keyfile.wipe();
        hybridPub.x25519_pk.clear();
        hybridPub.mlkem_pk.clear();
        mode = EnvelopeMode::Unknown;
    }
};

std::wstring utf8ToWide(const std::string &utf8);
std::string wideToUtf8(const std::wstring &wide);

bool showEncryptDialog(
    HINSTANCE hInst,
    HWND hParent,
    AegisConfig &cfg,
    const std::wstring &configDir,
    const std::string &plaintextUtf8,
    std::string &outArmored,
    bool &outPurgeUndo,
    SessionCredentials *outCreds = nullptr
);

bool showDecryptDialog(
    HINSTANCE hInst,
    HWND hParent,
    AegisConfig &cfg,
    const std::wstring &configDir,
    const std::string &armoredText,
    std::string &outPlaintextUtf8,
    SessionCredentials *outCreds = nullptr
);

void showGeneratorDialog(
    HINSTANCE hInst,
    HWND hParent,
    AegisConfig &cfg,
    const std::wstring &configDir,
    const std::function<void(const std::string &)> &insertCallback,
    bool isPasswordPicker = false
);

void showKeyManagerDialog(
    HINSTANCE hInst,
    HWND hParent,
    AegisConfig &cfg,
    const std::wstring &configDir
);

void showHashDialog(
    HINSTANCE hInst,
    HWND hParent,
    const AegisConfig &cfg,
    const std::string &targetTextUtf8,
    const std::function<void(const std::string &)> &insertCallback
);

bool showPreferencesDialog(
    HINSTANCE hInst,
    HWND hParent,
    AegisConfig &cfg,
    const std::wstring &configDir
);

void clearClipboardTimer();

} // namespace aegis
