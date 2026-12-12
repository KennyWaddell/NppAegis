#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace aegis {

enum class WordlistSource : uint8_t {
    Spanish = 0,
    English = 1,
    CustomFile = 2
};

struct PasswordGenOptions {
    uint32_t length = 20;
    bool useLower = true;
    bool useUpper = true;
    bool useDigits = true;
    bool useSymbols = true;
    bool excludeAmbiguous = false;
    bool requireEachClass = true;
};

struct PassphraseGenOptions {
    WordlistSource source = WordlistSource::Spanish;
    std::wstring customFilePath; // Used when source == CustomFile
    uint32_t wordCount = 8;
    std::string separator = "-";
    bool capitalize = false;
    bool appendDigit = false;
};

// Unbiased uniform integer in [0, bound) using BCryptGenRandom + rejection sampling.
bool randomUniform(uint32_t bound, uint32_t &outVal);

// Generates a high-entropy random password. Returns false if no charset enabled or RNG error.
bool generateRandomPassword(const PasswordGenOptions &opts, std::string &outPassword);

// Loads words from a user .txt file (supports "word" per line or "12345\tword" Diceware format).
bool loadCustomWordlist(const std::wstring &filePath, std::vector<std::string> &outWords);

// Generates a Diceware-style passphrase.
bool generatePassphrase(const PassphraseGenOptions &opts, std::string &outPassphrase);

} // namespace aegis
