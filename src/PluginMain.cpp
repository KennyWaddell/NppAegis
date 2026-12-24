#include <windows.h>
#include <wtsapi32.h>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "PluginInterface.h"
#include "AegisConfig.h"
#include "AegisCrypto.h"
#include "AegisLang.h"
#include "AegisUi.h"

namespace {

const TCHAR PLUGIN_NAME[] = TEXT("NppAegis");

HINSTANCE g_hInst = nullptr;
NppData g_nppData{};
aegis::AegisConfig g_cfg{};
std::wstring g_configDir;
bool g_nppReady = false;
bool g_inAutoDecrypt = false;
bool g_inBeforeSave = false;
bool g_inAutoLock = false;
int g_modalDepth = 0;
HWND g_watcherHwnd = nullptr;

struct ModalScope {
    ModalScope() { ++g_modalDepth; }
    ~ModalScope() { --g_modalDepth; }
};
bool g_watcherClassRegistered = false;
const wchar_t WATCHER_CLASS_NAME[] = L"NppAegisSessionWatcherClass";
constexpr UINT_PTR TIMER_IDLE_LOCK_ID = 1;
constexpr UINT IDLE_POLL_INTERVAL_MS = 15000;
std::set<uptr_t> g_pendingAutoDecryptBuffers;
std::map<uptr_t, aegis::SessionCredentials> g_bufferCreds;

HWND getCurrentScintilla() {
    int which = -1;
    SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTSCINTILLA, 0, reinterpret_cast<LPARAM>(&which));
    if (which == 0) return g_nppData._scintillaMainHandle;
    if (which == 1) return g_nppData._scintillaSecondHandle;
    return g_nppData._scintillaMainHandle;
}

bool readFullDocument(HWND hSci, std::string &outText) {
    outText.clear();
    Sci_Position docLen = static_cast<Sci_Position>(SendMessageW(hSci, SCI_GETLENGTH, 0, 0));
    if (docLen <= 0 || static_cast<size_t>(docLen) > 128u * 1024u * 1024u) {
        return false;
    }
    std::vector<char> buf(static_cast<size_t>(docLen) + 1, '\0');
    SendMessageW(hSci, SCI_GETTEXT, static_cast<WPARAM>(docLen + 1), reinterpret_cast<LPARAM>(buf.data()));
    outText.assign(buf.data(), static_cast<size_t>(docLen));
    aegis::secureWipe(buf.data(), buf.size());
    return true;
}

bool getTargetText(HWND hSci, bool &outHasSelection, std::string &outText) {
    outText.clear();
    Sci_Position selStart = static_cast<Sci_Position>(SendMessageW(hSci, SCI_GETSELECTIONSTART, 0, 0));
    Sci_Position selEnd   = static_cast<Sci_Position>(SendMessageW(hSci, SCI_GETSELECTIONEND, 0, 0));

    if (selEnd > selStart) {
        outHasSelection = true;
        Sci_Position len = static_cast<Sci_Position>(SendMessageW(hSci, SCI_GETSELTEXT, 0, 0));
        if (len <= 0 || static_cast<size_t>(len) > 128u * 1024u * 1024u) {
            return false;
        }
        std::vector<char> buf(static_cast<size_t>(len) + 2, '\0');
        SendMessageW(hSci, SCI_GETSELTEXT, 0, reinterpret_cast<LPARAM>(buf.data()));
        outText.assign(buf.data(), std::strlen(buf.data()));
        aegis::secureWipe(buf.data(), buf.size());
        return !outText.empty();
    }

    outHasSelection = false;
    return readFullDocument(hSci, outText);
}

void setSciReadOnly(HWND hSci, bool ro) {
    SendMessageW(hSci, SCI_SETREADONLY, ro ? 1 : 0, 0);
}

void replaceTargetText(HWND hSci, bool hasSelection, const std::string &newText, bool purgeUndo) {
    if (SendMessageW(hSci, SCI_GETREADONLY, 0, 0) != 0) {
        setSciReadOnly(hSci, false);
    }
    SendMessageW(hSci, SCI_BEGINUNDOACTION, 0, 0);
    if (hasSelection) {
        SendMessageW(hSci, SCI_REPLACESEL, 0, reinterpret_cast<LPARAM>(newText.c_str()));
    } else {
        SendMessageW(hSci, SCI_SETTEXT, 0, reinterpret_cast<LPARAM>(newText.c_str()));
    }
    SendMessageW(hSci, SCI_ENDUNDOACTION, 0, 0);

    if (purgeUndo) {
        SendMessageW(hSci, SCI_EMPTYUNDOBUFFER, 0, 0);
    }
}

void insertAtCursor(HWND hSci, const std::string &text) {
    SendMessageW(hSci, SCI_BEGINUNDOACTION, 0, 0);
    SendMessageW(hSci, SCI_REPLACESEL, 0, reinterpret_cast<LPARAM>(text.c_str()));
    SendMessageW(hSci, SCI_ENDUNDOACTION, 0, 0);
}

bool checkBackupActionInXml(const std::wstring &xmlPath, bool &outActive) {
    HANDLE hf = CreateFileW(xmlPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 2 * 1024 * 1024) {
        CloseHandle(hf);
        return false;
    }
    std::string xml(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD read = 0;
    BOOL ok = ReadFile(hf, &xml[0], static_cast<DWORD>(xml.size()), &read, nullptr);
    CloseHandle(hf);
    if (!ok || read == 0) return false;
    xml.resize(read);

    size_t pos = xml.find("name=\"Backup\"");
    if (pos == std::string::npos) return false;
    size_t lineEnd = xml.find('>', pos);
    if (lineEnd == std::string::npos) return false;
    std::string tag = xml.substr(pos, lineEnd - pos);
    if (tag.find("action=\"0\"") != std::string::npos) {
        outActive = false;
        return true;
    }
    if (tag.find("action=\"1\"") != std::string::npos || tag.find("action=\"2\"") != std::string::npos) {
        outActive = true;
        return true;
    }
    return false;
}

bool isNppSnapshotBackupEnabled() {
    bool active = true;
    // Check configDir\..\..\config.xml (AppData\Notepad++\config.xml)
    if (!g_configDir.empty()) {
        std::wstring p1 = g_configDir + L"\\..\\..\\config.xml";
        if (checkBackupActionInXml(p1, active)) return active;
        std::wstring p2 = g_configDir + L"\\..\\config.xml";
        if (checkBackupActionInXml(p2, active)) return active;
    }
    // Check portable mode next to notepad++.exe
    wchar_t exePath[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) > 0) {
        std::wstring dir(exePath);
        size_t slash = dir.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            std::wstring p3 = dir.substr(0, slash + 1) + L"config.xml";
            if (checkBackupActionInXml(p3, active)) return active;
        }
    }
    return true;
}

aegis::CryptoStatus encryptWithSessionCreds(
    const std::string &docText,
    const aegis::SessionCredentials &creds,
    std::string &outArmor
) {
    if (creds.mode == aegis::EnvelopeMode::Password) {
        return aegis::encryptPasswordWithDigest(
            docText,
            creds.passwordUtf8,
            creds.keyfile.present ? &creds.keyfile : nullptr,
            creds.profile,
            g_cfg.compressLongText,
            outArmor
        );
    }
    if (creds.mode == aegis::EnvelopeMode::HybridPQ) {
        return aegis::encryptHybrid(
            docText,
            creds.hybridPub,
            g_cfg.compressLongText,
            outArmor
        );
    }
    return aegis::CryptoStatus::InvalidFormat;
}

void saveCurrentIfExistsOnDisk() {
    wchar_t fullPath[1024]{};
    SendMessageW(g_nppData._nppHandle, NPPM_GETFULLCURRENTPATH, 1024, reinterpret_cast<LPARAM>(fullPath));
    if (fullPath[0] != L'\0' && GetFileAttributesW(fullPath) != INVALID_FILE_ATTRIBUTES) {
        SendMessageW(g_nppData._nppHandle, NPPM_SAVECURRENTFILE, 0, 0);
    }
}

void cmdEncrypt() {
    ModalScope modalGuard;
    HWND hSci = getCurrentScintilla();
    bool hasSel = false;
    std::string plain;
    if (!getTargetText(hSci, hasSel, plain)) {
        MessageBoxW(g_nppData._nppHandle, aegis::tr(g_cfg.language, aegis::StrId::ErrNoText), L"NppAegis", MB_OK | MB_ICONINFORMATION);
        return;
    }

    if (g_cfg.showBackupWarning) {
        if (isNppSnapshotBackupEnabled()) {
            MessageBoxW(g_nppData._nppHandle, aegis::tr(g_cfg.language, aegis::StrId::MsgBackupWarning), L"NppAegis", MB_OK | MB_ICONINFORMATION);
        }
        g_cfg.showBackupWarning = false;
        aegis::saveConfig(g_configDir, g_cfg);
    }

    std::string armor;
    bool purgeUndo = g_cfg.purgeUndoAfterEncrypt;
    if (aegis::showEncryptDialog(g_hInst, g_nppData._nppHandle, g_cfg, g_configDir, plain, armor, purgeUndo, nullptr)) {
        replaceTargetText(hSci, hasSel, armor, purgeUndo);
        aegis::secureWipeString(armor);
        if (!hasSel) {
            uptr_t curBuf = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
            auto prevIt = g_bufferCreds.find(curBuf);
            if (prevIt != g_bufferCreds.end()) {
                prevIt->second.wipe();
                g_bufferCreds.erase(prevIt);
            }
            setSciReadOnly(hSci, true);
            saveCurrentIfExistsOnDisk();
        }
    }
    aegis::secureWipeString(plain);
}

// Encrypts doc content with cached session creds and saves if backed by a file.
bool lockCurrentSciBuffer(HWND hSci, const aegis::SessionCredentials &creds, bool interactive) {
    std::string docText;
    readFullDocument(hSci, docText);
    bool lockedOk = true;
    if (!docText.empty() && !aegis::inspectArmored(docText).valid) {
        HCURSOR oldCur = SetCursor(LoadCursor(nullptr, IDC_WAIT));
        std::string armor;
        aegis::CryptoStatus cst = encryptWithSessionCreds(docText, creds, armor);
        SetCursor(oldCur);
        aegis::secureWipeString(docText);
        if (cst != aegis::CryptoStatus::Ok) {
            lockedOk = false;
            if (interactive) {
                MessageBoxW(g_nppData._nppHandle, aegis::tr(g_cfg.language, aegis::StrId::ErrGeneric), L"NppAegis", MB_OK | MB_ICONERROR);
            }
        } else {
            replaceTargetText(hSci, false, armor, g_cfg.purgeUndoAfterEncrypt);
            aegis::secureWipeString(armor);
            setSciReadOnly(hSci, true);
            saveCurrentIfExistsOnDisk();
        }
    } else {
        aegis::secureWipeString(docText);
    }
    return lockedOk;
}

void cmdLockNow() {
    ModalScope modalGuard;
    uptr_t curBuf = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
    auto credIt = g_bufferCreds.find(curBuf);
    if (credIt == g_bufferCreds.end()) {
        MessageBoxW(g_nppData._nppHandle, aegis::tr(g_cfg.language, aegis::StrId::ErrNotUnlocked), L"NppAegis", MB_OK | MB_ICONINFORMATION);
        return;
    }

    if (!lockCurrentSciBuffer(getCurrentScintilla(), credIt->second, true)) {
        return;
    }
    credIt->second.wipe();
    g_bufferCreds.erase(credIt);
}

void lockAllUnlockedTabs() {
    if (g_bufferCreds.empty() || g_inAutoDecrypt || g_inBeforeSave || g_inAutoLock) {
        return;
    }
    g_inAutoLock = true;

    std::vector<uptr_t> bufs;
    bufs.reserve(g_bufferCreds.size());
    for (const auto &kv : g_bufferCreds) {
        bufs.push_back(kv.first);
    }

    uptr_t origBuf = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
    LRESULT origPos = SendMessageW(g_nppData._nppHandle, NPPM_GETPOSFROMBUFFERID, static_cast<WPARAM>(origBuf), 0);
    bool switched = false;

    for (uptr_t bufId : bufs) {
        auto credIt = g_bufferCreds.find(bufId);
        if (credIt == g_bufferCreds.end()) continue;

        uptr_t activeNow = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
        if (activeNow != bufId) {
            LRESULT targetPos = SendMessageW(g_nppData._nppHandle, NPPM_GETPOSFROMBUFFERID, static_cast<WPARAM>(bufId), 0);
            if (targetPos == -1) {
                credIt->second.wipe();
                g_bufferCreds.erase(credIt);
                continue;
            }
            int tView = static_cast<int>((static_cast<uint32_t>(targetPos) >> 30) & 0x3u);
            int tIdx  = static_cast<int>(static_cast<uint32_t>(targetPos) & 0x3FFFFFFFu);
            SendMessageW(g_nppData._nppHandle, NPPM_ACTIVATEDOC, static_cast<WPARAM>(tView), static_cast<LPARAM>(tIdx));
            switched = true;
        }

        lockCurrentSciBuffer(getCurrentScintilla(), credIt->second, false);
        credIt->second.wipe();
        g_bufferCreds.erase(credIt);
    }

    if (switched && origPos != -1) {
        int oView = static_cast<int>((static_cast<uint32_t>(origPos) >> 30) & 0x3u);
        int oIdx  = static_cast<int>(static_cast<uint32_t>(origPos) & 0x3FFFFFFFu);
        SendMessageW(g_nppData._nppHandle, NPPM_ACTIVATEDOC, static_cast<WPARAM>(oView), static_cast<LPARAM>(oIdx));
    }
    g_inAutoLock = false;
}

LRESULT CALLBACK WatcherWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_WTSSESSION_CHANGE:
        if (wParam == WTS_SESSION_LOCK) {
            lockAllUnlockedTabs();
        }
        return 0;
    case WM_POWERBROADCAST:
        if (wParam == PBT_APMSUSPEND) {
            lockAllUnlockedTabs();
        }
        return TRUE;
    case WM_TIMER:
        if (wParam == TIMER_IDLE_LOCK_ID && g_modalDepth == 0 && g_cfg.autoLockMinutes > 0 && !g_bufferCreds.empty()) {
            LASTINPUTINFO lii{};
            lii.cbSize = sizeof(lii);
            if (GetLastInputInfo(&lii)) {
                DWORD elapsedMs = GetTickCount() - lii.dwTime;
                if (static_cast<uint64_t>(elapsedMs) >= static_cast<uint64_t>(g_cfg.autoLockMinutes) * 60000ULL) {
                    lockAllUnlockedTabs();
                }
            }
        }
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_IDLE_LOCK_ID);
        WTSUnRegisterSessionNotification(hwnd);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

void initSessionWatcher() {
    if (g_watcherHwnd) return;
    if (!g_watcherClassRegistered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = WatcherWndProc;
        wc.hInstance = g_hInst;
        wc.lpszClassName = WATCHER_CLASS_NAME;
        if (RegisterClassExW(&wc) != 0 || GetLastError() == ERROR_CLASS_ALREADY_EXISTS) {
            g_watcherClassRegistered = true;
        }
    }
    if (!g_watcherClassRegistered) return;
    g_watcherHwnd = CreateWindowExW(
        0, WATCHER_CLASS_NAME, L"", 0, 0, 0, 0, 0,
        HWND_MESSAGE, nullptr, g_hInst, nullptr
    );
    if (g_watcherHwnd) {
        WTSRegisterSessionNotification(g_watcherHwnd, NOTIFY_FOR_THIS_SESSION);
        SetTimer(g_watcherHwnd, TIMER_IDLE_LOCK_ID, IDLE_POLL_INTERVAL_MS, nullptr);
    }
}

void destroySessionWatcher() {
    if (g_watcherHwnd) {
        DestroyWindow(g_watcherHwnd);
        g_watcherHwnd = nullptr;
    }
    if (g_watcherClassRegistered) {
        UnregisterClassW(WATCHER_CLASS_NAME, g_hInst);
        g_watcherClassRegistered = false;
    }
}

bool isDocumentArmored(HWND hSci) {
    std::string cur;
    if (!readFullDocument(hSci, cur)) {
        return false;
    }
    bool valid = aegis::inspectArmored(cur).valid;
    aegis::secureWipeString(cur);
    return valid;
}

void cmdDecrypt() {
    ModalScope modalGuard;
    HWND hSci = getCurrentScintilla();
    bool hasSel = false;
    std::string cipher;
    if (!getTargetText(hSci, hasSel, cipher)) {
        MessageBoxW(g_nppData._nppHandle, aegis::tr(g_cfg.language, aegis::StrId::ErrNoText), L"NppAegis", MB_OK | MB_ICONINFORMATION);
        return;
    }

    std::string plain;
    aegis::SessionCredentials creds;
    if (aegis::showDecryptDialog(g_hInst, g_nppData._nppHandle, g_cfg, g_configDir, cipher, plain, &creds)) {
        replaceTargetText(hSci, hasSel, plain, false);
        aegis::secureWipeString(plain);
        if (!hasSel) {
            setSciReadOnly(hSci, false);
            uptr_t curBuf = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
            g_bufferCreds[curBuf] = std::move(creds);
        }
        creds.wipe();
    }
}

void cmdGenerator() {
    ModalScope modalGuard;
    HWND hSci = getCurrentScintilla();
    uptr_t curBuf = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
    bool wasUnlocked = (g_bufferCreds.find(curBuf) != g_bufferCreds.end());
    aegis::showGeneratorDialog(g_hInst, g_nppData._nppHandle, g_cfg, g_configDir, [hSci, wasUnlocked](const std::string &s) {
        if (wasUnlocked && isDocumentArmored(hSci)) {
            return; // Document was auto-locked (e.g. Win+L) while dialog was open; avoid corrupting ciphertext.
        }
        insertAtCursor(hSci, s);
    });
}

void cmdKeyManager() {
    ModalScope modalGuard;
    aegis::showKeyManagerDialog(g_hInst, g_nppData._nppHandle, g_cfg, g_configDir);
}

void cmdHash() {
    ModalScope modalGuard;
    HWND hSci = getCurrentScintilla();
    uptr_t curBuf = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
    bool wasUnlocked = (g_bufferCreds.find(curBuf) != g_bufferCreds.end());
    bool hasSel = false;
    std::string target;
    if (!getTargetText(hSci, hasSel, target)) {
        MessageBoxW(g_nppData._nppHandle, aegis::tr(g_cfg.language, aegis::StrId::ErrNoText), L"NppAegis", MB_OK | MB_ICONINFORMATION);
        return;
    }
    aegis::showHashDialog(g_hInst, g_nppData._nppHandle, g_cfg, target, [hSci, wasUnlocked](const std::string &hex) {
        if (wasUnlocked && isDocumentArmored(hSci)) {
            return;
        }
        insertAtCursor(hSci, hex);
    });
    aegis::secureWipeString(target);
}

void refreshMenuLabels();

void cmdPreferences() {
    ModalScope modalGuard;
    aegis::Language prevLang = g_cfg.language;
    if (aegis::showPreferencesDialog(g_hInst, g_nppData._nppHandle, g_cfg, g_configDir)) {
        if (g_cfg.language != prevLang) {
            refreshMenuLabels();
        }
    }
}

void cmdAbout() {
    ModalScope modalGuard;
    MessageBoxW(
        g_nppData._nppHandle,
        aegis::tr(g_cfg.language, aegis::StrId::AboutBody),
        aegis::tr(g_cfg.language, aegis::StrId::TitleAbout),
        MB_OK | MB_ICONINFORMATION
    );
}

FuncItem g_funcItems[] = {
    { TEXT("Encrypt..."),           cmdEncrypt,     0, false, nullptr },
    { TEXT("Decrypt..."),           cmdDecrypt,     0, false, nullptr },
    { TEXT("Lock now"),             cmdLockNow,     0, false, nullptr },
    { TEXT("Random generator..."),  cmdGenerator,   0, false, nullptr },
    { TEXT("Post-quantum keys..."), cmdKeyManager,  0, false, nullptr },
    { TEXT("Hash..."),              cmdHash,        0, false, nullptr },
    { TEXT(""),                     nullptr,        0, false, nullptr },
    { TEXT("Preferences..."),       cmdPreferences, 0, false, nullptr },
    { TEXT("About NppAegis..."),    cmdAbout,       0, false, nullptr }
};

void setMenuItemText(HMENU hPluginMenu, int idx, aegis::StrId sid) {
    constexpr size_t maxChars = sizeof(g_funcItems[idx]._itemName) / sizeof(g_funcItems[idx]._itemName[0]);
    wcsncpy(g_funcItems[idx]._itemName, aegis::tr(g_cfg.language, sid), maxChars - 1);
    g_funcItems[idx]._itemName[maxChars - 1] = L'\0';
    if (hPluginMenu && g_funcItems[idx]._cmdID != 0) {
        ModifyMenuW(
            hPluginMenu,
            static_cast<UINT>(g_funcItems[idx]._cmdID),
            MF_BYCOMMAND | MF_STRING,
            static_cast<UINT_PTR>(g_funcItems[idx]._cmdID),
            g_funcItems[idx]._itemName
        );
    }
}

void refreshMenuLabels() {
    HMENU hPluginMenu = nullptr;
    if (g_nppData._nppHandle) {
        hPluginMenu = reinterpret_cast<HMENU>(SendMessageW(g_nppData._nppHandle, NPPM_GETMENUHANDLE, NPPPLUGINMENU, 0));
    }
    setMenuItemText(hPluginMenu, 0, aegis::StrId::MenuEncrypt);
    setMenuItemText(hPluginMenu, 1, aegis::StrId::MenuDecrypt);
    setMenuItemText(hPluginMenu, 2, aegis::StrId::MenuLockNow);
    setMenuItemText(hPluginMenu, 3, aegis::StrId::MenuGenerator);
    setMenuItemText(hPluginMenu, 4, aegis::StrId::MenuKeyManager);
    setMenuItemText(hPluginMenu, 5, aegis::StrId::MenuHash);
    setMenuItemText(hPluginMenu, 7, aegis::StrId::MenuPreferences);
    setMenuItemText(hPluginMenu, 8, aegis::StrId::MenuAbout);
    if (g_nppData._nppHandle) {
        DrawMenuBar(g_nppData._nppHandle);
    }
}

void tryAutoDecryptActiveBuffer(uptr_t bufferId) {
    if (!g_nppReady || g_inAutoDecrypt) {
        return;
    }
    HWND hSci = getCurrentScintilla();
    auto it = g_pendingAutoDecryptBuffers.find(bufferId);
    if (it == g_pendingAutoDecryptBuffers.end()) {
        if (isDocumentArmored(hSci)) {
            setSciReadOnly(hSci, true);
        }
        return;
    }
    g_pendingAutoDecryptBuffers.erase(it);

    g_inAutoDecrypt = true;
    std::string docText;
    // A 64 MiB encrypted binary envelope expands to ~88 MiB in Base64 + CRLF armor
    if (readFullDocument(hSci, docText) && docText.size() >= 64 && docText.size() <= 96u * 1024u * 1024u) {
        if (aegis::inspectArmored(docText).valid) {
            bool unlocked = false;
            if (g_cfg.autoDecryptOnOpen) {
                std::string plain;
                aegis::SessionCredentials creds;
                if (aegis::showDecryptDialog(g_hInst, g_nppData._nppHandle, g_cfg, g_configDir, docText, plain, &creds)) {
                    replaceTargetText(hSci, false, plain, false);
                    aegis::secureWipeString(plain);
                    setSciReadOnly(hSci, false);
                    g_bufferCreds[bufferId] = std::move(creds);
                    creds.wipe();
                    unlocked = true;
                }
            }
            if (!unlocked) {
                setSciReadOnly(hSci, true);
            }
        }
    }
    aegis::secureWipeString(docText);
    g_inAutoDecrypt = false;
}

} // namespace

extern "C" BOOL APIENTRY DllMain(HANDLE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hInst = static_cast<HINSTANCE>(hModule);
    } else if (reason == DLL_PROCESS_DETACH) {
        g_bufferCreds.clear();
    }
    return TRUE;
}

extern "C" __declspec(dllexport) void setInfo(NppData notpadPlusData) {
    g_nppData = notpadPlusData;
    wchar_t cfgBuf[1024]{};
    SendMessageW(g_nppData._nppHandle, NPPM_GETPLUGINSCONFIGDIR, 1024, reinterpret_cast<LPARAM>(cfgBuf));
    g_configDir = cfgBuf;
    aegis::loadConfig(g_configDir, g_cfg);
    refreshMenuLabels();
}

extern "C" __declspec(dllexport) const TCHAR *getName() {
    return PLUGIN_NAME;
}

extern "C" __declspec(dllexport) FuncItem *getFuncsArray(int *nbF) {
    *nbF = static_cast<int>(sizeof(g_funcItems) / sizeof(g_funcItems[0]));
    return g_funcItems;
}

extern "C" __declspec(dllexport) void beNotified(SCNotification *notifyCode) {
    if (!notifyCode) return;

    if (notifyCode->nmhdr.code == NPPN_FILEOPENED) {
        g_pendingAutoDecryptBuffers.insert(notifyCode->nmhdr.idFrom);
        return;
    }

    if (notifyCode->nmhdr.code == NPPN_BUFFERACTIVATED) {
        tryAutoDecryptActiveBuffer(notifyCode->nmhdr.idFrom);
        return;
    }

    if (notifyCode->nmhdr.code == NPPN_FILECLOSED) {
        g_pendingAutoDecryptBuffers.erase(notifyCode->nmhdr.idFrom);
        auto it = g_bufferCreds.find(notifyCode->nmhdr.idFrom);
        if (it != g_bufferCreds.end()) {
            it->second.wipe();
            g_bufferCreds.erase(it);
        }
        return;
    }

    if (notifyCode->nmhdr.code == NPPN_FILEBEFORESAVE && !g_inBeforeSave && !g_inAutoLock) {
        uptr_t bufId = notifyCode->nmhdr.idFrom;
        auto credIt = g_bufferCreds.find(bufId);
        if (credIt == g_bufferCreds.end()) {
            return;
        }

        g_inBeforeSave = true;
        uptr_t origBuf = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
        LRESULT origPos = -1;
        bool switched = false;
        if (origBuf != bufId) {
            origPos = SendMessageW(g_nppData._nppHandle, NPPM_GETPOSFROMBUFFERID, static_cast<WPARAM>(origBuf), 0);
            LRESULT targetPos = SendMessageW(g_nppData._nppHandle, NPPM_GETPOSFROMBUFFERID, static_cast<WPARAM>(bufId), 0);
            if (targetPos == -1) {
                g_inBeforeSave = false;
                return;
            }
            int tView = static_cast<int>((static_cast<uint32_t>(targetPos) >> 30) & 0x3u);
            int tIdx  = static_cast<int>(static_cast<uint32_t>(targetPos) & 0x3FFFFFFFu);
            SendMessageW(g_nppData._nppHandle, NPPM_ACTIVATEDOC, static_cast<WPARAM>(tView), static_cast<LPARAM>(tIdx));
            switched = true;
        }

        HWND hSci = getCurrentScintilla();
        std::string docText;
        readFullDocument(hSci, docText);

        if (!docText.empty() && !aegis::inspectArmored(docText).valid) {
            ModalScope modalGuard;
            bool shouldEncrypt = true;
            if (g_cfg.showSaveEncryptNotice) {
                int ans = MessageBoxW(
                    g_nppData._nppHandle,
                    aegis::tr(g_cfg.language, aegis::StrId::MsgSaveEncryptNotice),
                    L"NppAegis",
                    MB_YESNO | MB_ICONQUESTION
                );
                g_cfg.showSaveEncryptNotice = false;
                aegis::saveConfig(g_configDir, g_cfg);
                if (ans != IDYES) {
                    shouldEncrypt = false;
                    credIt->second.wipe();
                    g_bufferCreds.erase(credIt);
                }
            }

            if (shouldEncrypt) {
                HCURSOR oldCur = SetCursor(LoadCursor(nullptr, IDC_WAIT));
                std::string armor;
                aegis::CryptoStatus cst = encryptWithSessionCreds(docText, credIt->second, armor);
                SetCursor(oldCur);

                if (cst == aegis::CryptoStatus::Ok) {
                    replaceTargetText(hSci, false, armor, g_cfg.purgeUndoAfterEncrypt);
                    aegis::secureWipeString(armor);
                    setSciReadOnly(hSci, true);
                    credIt->second.wipe();
                    g_bufferCreds.erase(credIt);
                } else {
                    MessageBoxW(
                        g_nppData._nppHandle,
                        aegis::tr(g_cfg.language, aegis::StrId::ErrGeneric),
                        L"NppAegis",
                        MB_OK | MB_ICONERROR
                    );
                }
            }
        }
        aegis::secureWipeString(docText);
        if (switched && origPos != -1) {
            int oView = static_cast<int>((static_cast<uint32_t>(origPos) >> 30) & 0x3u);
            int oIdx  = static_cast<int>(static_cast<uint32_t>(origPos) & 0x3FFFFFFFu);
            SendMessageW(g_nppData._nppHandle, NPPM_ACTIVATEDOC, static_cast<WPARAM>(oView), static_cast<LPARAM>(oIdx));
        }
        g_inBeforeSave = false;
        return;
    }

    if (notifyCode->nmhdr.code == NPPN_SHUTDOWN) {
        aegis::clearClipboardTimer();
        destroySessionWatcher();
        for (auto &kv : g_bufferCreds) {
            kv.second.wipe();
        }
        g_bufferCreds.clear();
        g_pendingAutoDecryptBuffers.clear();
        return;
    }

    if (notifyCode->nmhdr.code == NPPN_READY) {
        g_nppReady = true;
        initSessionWatcher();
        uptr_t curBuf = static_cast<uptr_t>(SendMessageW(g_nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0));
        tryAutoDecryptActiveBuffer(curBuf);
        return;
    }
}

extern "C" __declspec(dllexport) LRESULT messageProc(UINT, WPARAM, LPARAM) {
    return TRUE;
}

extern "C" __declspec(dllexport) BOOL isUnicode() {
    return TRUE;
}
