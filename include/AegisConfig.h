#pragma once

#include "AegisCrypto.h"
#include "AegisLang.h"

#include <string>

namespace aegis {

struct AegisConfig {
    Language language = Language::Spanish;
    ArgonProfile argonProfile = ArgonProfile::Standard;
    bool compressLongText = false;
    bool purgeUndoAfterEncrypt = true;
    bool autoDecryptOnOpen = true;
    bool showBackupWarning = true;
    bool showSaveEncryptNotice = true;
    uint32_t autoLockMinutes = 15; // 0 = disabled, 5, 15, 30
    std::wstring customWordlistPath;
};

void loadConfig(const std::wstring &configDir, AegisConfig &cfg);
void saveConfig(const std::wstring &configDir, const AegisConfig &cfg);

} // namespace aegis
