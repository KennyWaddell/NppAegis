#include "AegisRandom.h"
#include "AegisCrypto.h"
#include "AegisWordlists.h"

#ifdef _WIN32
#include <windows.h>
#endif

#include <algorithm>
#include <cctype>
#include <fstream>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace aegis {
namespace {

bool filterAmbiguous(char c) {
    return c == '0' || c == 'O' || c == 'o' || c == '1' || c == 'I' || c == 'l';
}

std::string buildCharset(const char *raw, bool excludeAmbiguous) {
    std::string out;
    for (size_t i = 0; raw[i] != '\0'; ++i) {
        if (!excludeAmbiguous || !filterAmbiguous(raw[i])) {
            out.push_back(raw[i]);
        }
    }
    return out;
}

std::string trimCopy(const std::string &s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        start++;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        end--;
    }
    return s.substr(start, end - start);
}

} // namespace

bool randomUniform(uint32_t bound, uint32_t &outVal) {
    if (bound == 0) {
        return false;
    }
    if (bound == 1) {
        outVal = 0;
        return true;
    }

    // Rejection sampling to avoid modulo bias: threshold = (2^32) % bound
    uint32_t threshold = (0u - bound) % bound;
    uint32_t r = 0;
    for (;;) {
        if (!randomBytes(reinterpret_cast<uint8_t *>(&r), sizeof(r))) {
            secureWipe(&r, sizeof(r));
            return false;
        }
        if (r >= threshold) {
            outVal = r % bound;
            secureWipe(&r, sizeof(r));
            return true;
        }
    }
}

bool generateRandomPassword(const PasswordGenOptions &opts, std::string &outPassword) {
    outPassword.clear();
    uint32_t len = std::clamp<uint32_t>(opts.length, 8, 256);

    std::vector<std::string> classes;
    if (opts.useLower)   classes.push_back(buildCharset("abcdefghijklmnopqrstuvwxyz", opts.excludeAmbiguous));
    if (opts.useUpper)   classes.push_back(buildCharset("ABCDEFGHIJKLMNOPQRSTUVWXYZ", opts.excludeAmbiguous));
    if (opts.useDigits)  classes.push_back(buildCharset("0123456789", opts.excludeAmbiguous));
    if (opts.useSymbols) classes.push_back("!@#$%^&*()-_=+[]{};:,.<>?/");

    std::string pool;
    for (const auto &c : classes) {
        pool += c;
    }
    if (pool.empty()) {
        return false;
    }

    std::string pwd;
    pwd.reserve(len);

    if (opts.requireEachClass && len >= classes.size()) {
        for (const auto &c : classes) {
            uint32_t idx = 0;
            if (!randomUniform(static_cast<uint32_t>(c.size()), idx)) {
                secureWipeString(pwd);
                return false;
            }
            pwd.push_back(c[idx]);
        }
    }

    while (pwd.size() < len) {
        uint32_t idx = 0;
        if (!randomUniform(static_cast<uint32_t>(pool.size()), idx)) {
            secureWipeString(pwd);
            return false;
        }
        pwd.push_back(pool[idx]);
    }

    // Fisher-Yates shuffle
    for (size_t i = pwd.size(); i > 1; --i) {
        uint32_t j = 0;
        if (!randomUniform(static_cast<uint32_t>(i), j)) {
            secureWipeString(pwd);
            return false;
        }
        std::swap(pwd[i - 1], pwd[j]);
    }

    outPassword = std::move(pwd);
    return true;
}

bool loadCustomWordlist(const std::wstring &filePath, std::vector<std::string> &outWords) {
    outWords.clear();
    if (filePath.empty()) {
        return false;
    }

#ifdef _WIN32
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
        return false;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart <= 0 || fileSize.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(hFile);
        return false;
    }

    std::string content(static_cast<size_t>(fileSize.QuadPart), '\0');
    DWORD bytesRead = 0;
    BOOL ok = ReadFile(hFile, &content[0], static_cast<DWORD>(content.size()), &bytesRead, nullptr);
    CloseHandle(hFile);
    if (!ok || bytesRead == 0) {
        return false;
    }
    content.resize(bytesRead);
#else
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

    std::ifstream ifs(utf8Path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        return false;
    }
    std::streamsize sz = ifs.tellg();
    if (sz <= 0 || sz > 16 * 1024 * 1024) {
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    std::string content(static_cast<size_t>(sz), '\0');
    if (!ifs.read(&content[0], sz)) {
        return false;
    }
#endif

    // Strip UTF-8 BOM if present
    if (content.size() >= 3 &&
        static_cast<unsigned char>(content[0]) == 0xEF &&
        static_cast<unsigned char>(content[1]) == 0xBB &&
        static_cast<unsigned char>(content[2]) == 0xBF) {
        content.erase(0, 3);
    }

    std::istringstream iss(content);
    std::string line;
    std::unordered_set<std::string> seenWords;
    constexpr size_t MAX_WORDS = 100000;
    constexpr size_t MAX_LINE_BYTES = 256;
    while (std::getline(iss, line) && outWords.size() < MAX_WORDS) {
        line = trimCopy(line);
        if (line.empty() || line[0] == '#') {
            continue;
        }
        if (line.size() > MAX_LINE_BYTES) {
            continue;
        }
        bool hasControl = false;
        for (unsigned char c : line) {
            if (c < 0x20 && c != '\t') {
                hasControl = true;
                break;
            }
        }
        if (hasControl) {
            continue;
        }
        auto isAllDigits = [](const std::string &s) {
            return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) {
                return std::isdigit(c) != 0;
            });
        };
        // Support Diceware format "12345\tword" or "12345 word":
        size_t firstSpace = line.find_first_of(" \t");
        if (firstSpace != std::string::npos) {
            std::string prefix = line.substr(0, firstSpace);
            if (isAllDigits(prefix)) {
                line = trimCopy(line.substr(firstSpace + 1));
            }
        } else if (isAllDigits(line)) {
            continue; // Orphan Diceware index with no word
        }
        if (!line.empty() && seenWords.insert(line).second) {
            outWords.push_back(std::move(line));
        }
    }

    return outWords.size() >= 2;
}

bool generatePassphrase(const PassphraseGenOptions &opts, std::string &outPassphrase) {
    outPassphrase.clear();
    uint32_t count = std::clamp<uint32_t>(opts.wordCount, 6, 24);

    std::vector<std::string> customWords;
    const char *const *builtinPtr = nullptr;
    size_t builtinCount = 0;

    if (opts.source == WordlistSource::CustomFile) {
        if (!loadCustomWordlist(opts.customFilePath, customWords)) {
            return false;
        }
    } else if (opts.source == WordlistSource::English) {
        builtinPtr = BUILTIN_EN;
        builtinCount = sizeof(BUILTIN_EN) / sizeof(BUILTIN_EN[0]);
    } else {
        builtinPtr = BUILTIN_ES;
        builtinCount = sizeof(BUILTIN_ES) / sizeof(BUILTIN_ES[0]);
    }

    size_t totalWords = (opts.source == WordlistSource::CustomFile) ? customWords.size() : builtinCount;
    if (totalWords < 2) {
        return false;
    }

    std::string result;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t idx = 0;
        if (!randomUniform(static_cast<uint32_t>(totalWords), idx)) {
            secureWipeString(result);
            return false;
        }
        std::string w = (opts.source == WordlistSource::CustomFile) ? customWords[idx] : std::string(builtinPtr[idx]);
        if (opts.capitalize && !w.empty() && static_cast<unsigned char>(w[0]) < 0x80) {
            w[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(w[0])));
        }
        if (i > 0) {
            result += opts.separator;
        }
        result += w;
    }

    if (opts.appendDigit) {
        uint32_t num = 0;
        if (!randomUniform(100, num)) {
            secureWipeString(result);
            return false;
        }
        result += std::to_string(num);
    }

    outPassphrase = std::move(result);
    return true;
}

} // namespace aegis
