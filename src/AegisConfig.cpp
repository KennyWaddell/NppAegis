#include "AegisConfig.h"

#include <windows.h>

namespace aegis {
namespace {

std::wstring getIniPath(const std::wstring &configDir) {
    if (configDir.empty()) {
        return L"NppAegis.ini";
    }
    if (configDir.back() == L'\\' || configDir.back() == L'/') {
        return configDir + L"NppAegis.ini";
    }
    return configDir + L"\\NppAegis.ini";
}

} // namespace

void loadConfig(const std::wstring &configDir, AegisConfig &cfg) {
    std::wstring ini = getIniPath(configDir);
    cfg.language = detectSystemLanguage();

    wchar_t langBuf[16]{};
    GetPrivateProfileStringW(L"General", L"Language", L"", langBuf, 16, ini.c_str());
    if (wcscmp(langBuf, L"es") == 0) {
        cfg.language = Language::Spanish;
    } else if (wcscmp(langBuf, L"en") == 0) {
        cfg.language = Language::English;
    }

    UINT prof = GetPrivateProfileIntW(L"Crypto", L"ArgonProfile", 1, ini.c_str());
    cfg.argonProfile = (prof <= 3) ? static_cast<ArgonProfile>(prof) : ArgonProfile::Standard;
    cfg.compressLongText = GetPrivateProfileIntW(L"Crypto", L"CompressLongText", 0, ini.c_str()) != 0;
    cfg.purgeUndoAfterEncrypt = GetPrivateProfileIntW(L"Security", L"PurgeUndoAfterEncrypt", 1, ini.c_str()) != 0;
    cfg.autoDecryptOnOpen = GetPrivateProfileIntW(L"Security", L"AutoDecryptOnOpen", 1, ini.c_str()) != 0;
    cfg.showBackupWarning = GetPrivateProfileIntW(L"Security", L"ShowBackupWarning", 1, ini.c_str()) != 0;
    cfg.showSaveEncryptNotice = GetPrivateProfileIntW(L"Security", L"ShowSaveEncryptNotice", 1, ini.c_str()) != 0;
    uint32_t rawLock = GetPrivateProfileIntW(L"Security", L"AutoLockMinutes", 15, ini.c_str());
    cfg.autoLockMinutes = (rawLock <= 120u) ? rawLock : 15u;

    wchar_t wlBuf[MAX_PATH]{};
    GetPrivateProfileStringW(L"Generator", L"CustomWordlist", L"", wlBuf, MAX_PATH, ini.c_str());
    cfg.customWordlistPath = wlBuf;
}

void saveConfig(const std::wstring &configDir, const AegisConfig &cfg) {
    std::wstring ini = getIniPath(configDir);
    WritePrivateProfileStringW(L"General", L"Language",
                               (cfg.language == Language::Spanish) ? L"es" : L"en", ini.c_str());

    wchar_t buf[16]{};
    wsprintfW(buf, L"%u", static_cast<unsigned>(cfg.argonProfile));
    WritePrivateProfileStringW(L"Crypto", L"ArgonProfile", buf, ini.c_str());
    WritePrivateProfileStringW(L"Crypto", L"CompressLongText", cfg.compressLongText ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Security", L"PurgeUndoAfterEncrypt", cfg.purgeUndoAfterEncrypt ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Security", L"AutoDecryptOnOpen", cfg.autoDecryptOnOpen ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Security", L"ShowBackupWarning", cfg.showBackupWarning ? L"1" : L"0", ini.c_str());
    WritePrivateProfileStringW(L"Security", L"ShowSaveEncryptNotice", cfg.showSaveEncryptNotice ? L"1" : L"0", ini.c_str());
    wsprintfW(buf, L"%u", static_cast<unsigned>(cfg.autoLockMinutes));
    WritePrivateProfileStringW(L"Security", L"AutoLockMinutes", buf, ini.c_str());
    WritePrivateProfileStringW(L"Generator", L"CustomWordlist", cfg.customWordlistPath.c_str(), ini.c_str());
}

} // namespace aegis
