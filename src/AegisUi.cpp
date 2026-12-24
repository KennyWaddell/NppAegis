#include "AegisUi.h"
#include "AegisLang.h"
#include "AegisRandom.h"
#include "Resource.h"

#include <commdlg.h>
#include <shellapi.h>
#include <algorithm>
#include <cstring>
#include <vector>

namespace aegis {

std::wstring utf8ToWide(const std::string &utf8) {
    if (utf8.empty()) return L"";
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return L"";
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), &out[0], needed);
    return out;
}

std::string wideToUtf8(const std::wstring &wide) {
    if (wide.empty()) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "";
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), &out[0], needed, nullptr, nullptr);
    return out;
}

namespace {

void wipeWide(std::wstring &w) {
    if (!w.empty()) {
        secureWipe(&w[0], w.size() * sizeof(wchar_t));
    }
}

void wipeEditControl(HWND hDlg, int ctrlId) {
    if (GetDlgItem(hDlg, ctrlId)) {
        SetDlgItemTextW(hDlg, ctrlId, L"00000000000000000000000000000000");
        SetDlgItemTextW(hDlg, ctrlId, L"");
    }
}

std::wstring getDlgTextW(HWND hDlg, int ctrlId) {
    HWND hCtrl = GetDlgItem(hDlg, ctrlId);
    if (!hCtrl) return L"";
    int len = GetWindowTextLengthW(hCtrl);
    if (len <= 0) return L"";
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(hCtrl, &buf[0], len + 1);
    buf.resize(static_cast<size_t>(len));
    return buf;
}

std::string getDlgTextUtf8(HWND hDlg, int ctrlId) {
    std::wstring w = getDlgTextW(hDlg, ctrlId);
    std::string u = wideToUtf8(w);
    wipeWide(w);
    return u;
}

bool browseOpenFile(HWND hParent, const wchar_t *filter, std::wstring &outPath) {
    wchar_t buf[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hParent;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    if (GetOpenFileNameW(&ofn)) {
        outPath = buf;
        return true;
    }
    return false;
}

bool browseSaveFile(HWND hParent, const wchar_t *filter, const wchar_t *defaultExt, std::wstring &outPath) {
    wchar_t buf[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hParent;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = defaultExt;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (GetSaveFileNameW(&ofn)) {
        outPath = buf;
        return true;
    }
    return false;
}

bool readFileBytes(const std::wstring &path, std::vector<uint8_t> &outBytes, uint64_t maxBytes = 64ULL * 1024ULL * 1024ULL) {
    outBytes.clear();
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(hFile, &sz) || sz.QuadPart <= 0 || static_cast<uint64_t>(sz.QuadPart) > maxBytes) {
        CloseHandle(hFile);
        return false;
    }
    outBytes.resize(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    BOOL ok = ReadFile(hFile, outBytes.data(), static_cast<DWORD>(outBytes.size()), &read, nullptr);
    CloseHandle(hFile);
    if (!ok || read != outBytes.size()) {
        secureWipeBytes(outBytes);
        outBytes.clear();
        return false;
    }
    return true;
}

bool writeFileUtf8(const std::wstring &path, const std::string &content) {
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(hFile, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
    CloseHandle(hFile);
    return ok && written == content.size();
}

void setClipboardDwordFormat(const wchar_t *fmtName, DWORD val) {
    UINT fmt = RegisterClipboardFormatW(fmtName);
    if (!fmt) return;
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
    if (!hMem) return;
    void *ptr = GlobalLock(hMem);
    if (ptr) {
        std::memcpy(ptr, &val, sizeof(DWORD));
        GlobalUnlock(hMem);
        if (!SetClipboardData(fmt, hMem)) {
            GlobalFree(hMem);
        }
    } else {
        GlobalFree(hMem);
    }
}

UINT_PTR g_clipTimerId = 0;
DWORD g_clipSeqToClear = 0;

VOID CALLBACK ClipboardClearTimerProc(HWND, UINT, UINT_PTR idEvent, DWORD) {
    KillTimer(nullptr, idEvent);
    if (g_clipTimerId == idEvent) {
        g_clipTimerId = 0;
    }
    if (GetClipboardSequenceNumber() == g_clipSeqToClear) {
        if (OpenClipboard(nullptr)) {
            EmptyClipboard();
            CloseClipboard();
        }
    }
}

void copyTextToClipboard(HWND hOwner, const std::string &utf8, bool sensitive = false) {
    std::wstring w = utf8ToWide(utf8);
    if (!OpenClipboard(hOwner)) {
        wipeWide(w);
        return;
    }
    EmptyClipboard();
    size_t bytes = (w.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem) {
        void *ptr = GlobalLock(hMem);
        if (ptr) {
            std::memcpy(ptr, w.c_str(), bytes);
            GlobalUnlock(hMem);
            if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
                GlobalFree(hMem);
            }
        } else {
            GlobalFree(hMem);
        }
    }
    if (sensitive) {
        setClipboardDwordFormat(L"CanIncludeInClipboardHistory", 0);
        setClipboardDwordFormat(L"ExcludeClipboardContentFromMonitorProcessing", 1);
        setClipboardDwordFormat(L"CanUploadToCloudClipboard", 0);
    }
    CloseClipboard();
    wipeWide(w);

    if (sensitive) {
        g_clipSeqToClear = GetClipboardSequenceNumber();
        if (g_clipTimerId != 0) {
            KillTimer(nullptr, g_clipTimerId);
            g_clipTimerId = 0;
        }
        g_clipTimerId = SetTimer(nullptr, 0, 30000, ClipboardClearTimerProc);
    }
}

void clearClipboardIfMatches(HWND hOwner, const std::string &secretUtf8) {
    if (secretUtf8.empty() || !IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        return;
    }
    if (!OpenClipboard(hOwner)) {
        return;
    }
    HANDLE hData = GetClipboardData(CF_UNICODETEXT);
    bool match = false;
    if (hData) {
        const wchar_t *clipW = static_cast<const wchar_t *>(GlobalLock(hData));
        if (clipW) {
            std::wstring w(clipW);
            GlobalUnlock(hData);
            std::string clipUtf8 = wideToUtf8(w);
            wipeWide(w);
            while (!clipUtf8.empty() && (clipUtf8.back() == '\r' || clipUtf8.back() == '\n')) {
                clipUtf8.pop_back();
            }
            match = (clipUtf8 == secretUtf8);
            secureWipeString(clipUtf8);
        }
    }
    if (match) {
        EmptyClipboard();
    }
    CloseClipboard();
}

void togglePasswordMask(HWND hDlg, int edtId, int chkId, wchar_t origMaskChar) {
    bool show = (IsDlgButtonChecked(hDlg, chkId) == BST_CHECKED);
    HWND hEdt = GetDlgItem(hDlg, edtId);
    SendMessageW(hEdt, EM_SETPASSWORDCHAR, show ? 0 : origMaskChar, 0);
    InvalidateRect(hEdt, nullptr, TRUE);
}

void drawStrengthBar(const DRAWITEMSTRUCT *dis, const PasswordStrength &st) {
    HDC hdc = dis->hDC;
    RECT rc = dis->rcItem;

    HBRUSH bgBrush = CreateSolidBrush(RGB(225, 225, 225));
    FillRect(hdc, &rc, bgBrush);
    DeleteObject(bgBrush);

    if (st.score > 0) {
        COLORREF color = RGB(210, 45, 45); // Red
        if (st.level == PasswordStrengthLevel::Medium) {
            color = RGB(230, 170, 20);     // Yellow/Amber
        } else if (st.level == PasswordStrengthLevel::Strong) {
            color = RGB(40, 165, 70);      // Green
        }
        RECT fillRc = rc;
        int width = rc.right - rc.left;
        fillRc.right = rc.left + std::max<int>(4, (width * st.score) / 100);
        HBRUSH fgBrush = CreateSolidBrush(color);
        FillRect(hdc, &fillRc, fgBrush);
        DeleteObject(fgBrush);
    }

    FrameRect(hdc, &rc, static_cast<HBRUSH>(GetStockObject(GRAY_BRUSH)));
}

void updateStrengthUI(HWND hDlg, Language lang, int edtId, PasswordStrength &outSt) {
    std::string pwd = getDlgTextUtf8(hDlg, edtId);
    outSt = estimatePasswordStrength(pwd);
    secureWipeString(pwd);

    if (GetDlgItem(hDlg, IDC_LBL_STRENGTH_VAL)) {
        if (outSt.score == 0) {
            SetDlgItemTextW(hDlg, IDC_LBL_STRENGTH_VAL, L"");
        } else {
            StrId sid = StrId::StrengthWeak;
            if (outSt.level == PasswordStrengthLevel::Medium) sid = StrId::StrengthMedium;
            else if (outSt.level == PasswordStrengthLevel::Strong) sid = StrId::StrengthStrong;
            SetDlgItemTextW(hDlg, IDC_LBL_STRENGTH_VAL, tr(lang, sid));
        }
    }
    InvalidateRect(GetDlgItem(hDlg, IDC_BAR_STRENGTH), nullptr, FALSE);
}

const wchar_t *statusToErrorMsg(Language lang, CryptoStatus st) {
    switch (st) {
    case CryptoStatus::AuthFailed:    return tr(lang, StrId::ErrAuthFailed);
    case CryptoStatus::InvalidFormat: return tr(lang, StrId::ErrInvalidFormat);
    case CryptoStatus::InvalidKey:    return tr(lang, StrId::ErrInvalidKey);
    case CryptoStatus::KeyfileReadError: return tr(lang, StrId::ErrKeyfileRead);
    default:                          return tr(lang, StrId::ErrGeneric);
    }
}

// ---------------- Encrypt / Decrypt Dialog State ----------------
struct EncDecState {
    bool isEncrypt = true;
    HINSTANCE hInst = nullptr;
    AegisConfig *cfg = nullptr;
    const std::wstring *configDir = nullptr;
    std::string inputText;
    std::string outputText;
    bool purgeUndo = true;
    wchar_t pwdMaskChar = L'*';
    PasswordStrength strength{};
    EnvelopeInfo envInfo{};
    SessionCredentials *outCreds = nullptr;
};

void moveCtrlDluY(HWND hDlg, int id, int dluY) {
    HWND hCtrl = GetDlgItem(hDlg, id);
    if (!hCtrl) return;
    RECT dluRc{ 0, dluY, 0, 0 };
    MapDialogRect(hDlg, &dluRc);
    RECT wndRc{};
    GetWindowRect(hCtrl, &wndRc);
    POINT pt{ wndRc.left, wndRc.top };
    ScreenToClient(hDlg, &pt);
    SetWindowPos(hCtrl, nullptr, pt.x, dluRc.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

void resizeDialogClientDluH(HWND hDlg, int dluH) {
    RECT dluRc{ 0, 0, 0, dluH };
    MapDialogRect(hDlg, &dluRc);
    RECT wndRc{}, cliRc{};
    GetWindowRect(hDlg, &wndRc);
    GetClientRect(hDlg, &cliRc);
    int nonClientH = (wndRc.bottom - wndRc.top) - (cliRc.bottom - cliRc.top);
    SetWindowPos(hDlg, nullptr, 0, 0, wndRc.right - wndRc.left, dluRc.bottom + nonClientH,
                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
}

void refreshEncDecVisibility(HWND hDlg, EncDecState *st) {
    int modeSel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_MODE, CB_GETCURSEL, 0, 0));
    bool isHybrid = (modeSel == 1);

    // Password / Keyfile controls:
    // - In Encrypt: needed for Password mode, hidden for Hybrid mode (recipient pubkey doesn't need password).
    // - In Decrypt: needed for BOTH (Password mode OR unlocking Encrypted Private Key in Hybrid mode!).
    bool showPwdAndKf = st->isEncrypt ? !isHybrid : true;
    for (int id : { IDC_LBL_PASSWORD, IDC_EDT_PASSWORD, IDC_CHK_SHOW_PWD,
                    IDC_LBL_KEYFILE, IDC_EDT_KEYFILE, IDC_BTN_BROWSE_KF, IDC_BTN_CLEAR_KF }) {
        ShowWindow(GetDlgItem(hDlg, id), showPwdAndKf ? SW_SHOW : SW_HIDE);
    }

    bool showStrength = (st->isEncrypt && !isHybrid);
    ShowWindow(GetDlgItem(hDlg, IDC_BTN_GEN_PWD), showStrength ? SW_SHOW : SW_HIDE);
    for (int id : { IDC_LBL_STRENGTH, IDC_BAR_STRENGTH, IDC_LBL_STRENGTH_VAL }) {
        ShowWindow(GetDlgItem(hDlg, id), showStrength ? SW_SHOW : SW_HIDE);
    }

    bool showArgon = (st->isEncrypt && !isHybrid);
    ShowWindow(GetDlgItem(hDlg, IDC_LBL_ARGON), showArgon ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(hDlg, IDC_CBO_ARGON), showArgon ? SW_SHOW : SW_HIDE);

    ShowWindow(GetDlgItem(hDlg, IDC_LBL_PQ_KEY), isHybrid ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(hDlg, IDC_BTN_BROWSE_PQ), isHybrid ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(hDlg, IDC_EDT_PQ_KEY), isHybrid ? SW_SHOW : SW_HIDE);

    ShowWindow(GetDlgItem(hDlg, IDC_CHK_COMPRESS), st->isEncrypt ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(hDlg, IDC_CHK_PURGE_UNDO), st->isEncrypt ? SW_SHOW : SW_HIDE);

    // Dynamically compact layout so there is no wasted empty space
    int okY = 108;
    int dlgH = 132;
    if (!st->isEncrypt && !isHybrid) {
        okY = 108;
        dlgH = 132;
    } else if (st->isEncrypt && !isHybrid) {
        moveCtrlDluY(hDlg, IDC_CHK_COMPRESS, 126);
        moveCtrlDluY(hDlg, IDC_CHK_PURGE_UNDO, 140);
        okY = 158;
        dlgH = 182;
    } else if (st->isEncrypt && isHybrid) {
        moveCtrlDluY(hDlg, IDC_LBL_PQ_KEY, 36);
        moveCtrlDluY(hDlg, IDC_BTN_BROWSE_PQ, 33);
        moveCtrlDluY(hDlg, IDC_EDT_PQ_KEY, 50);
        moveCtrlDluY(hDlg, IDC_CHK_COMPRESS, 132);
        moveCtrlDluY(hDlg, IDC_CHK_PURGE_UNDO, 146);
        okY = 164;
        dlgH = 188;
    } else { // !st->isEncrypt && isHybrid
        moveCtrlDluY(hDlg, IDC_LBL_PQ_KEY, 108);
        moveCtrlDluY(hDlg, IDC_BTN_BROWSE_PQ, 105);
        moveCtrlDluY(hDlg, IDC_EDT_PQ_KEY, 122);
        okY = 204;
        dlgH = 228;
    }
    moveCtrlDluY(hDlg, IDOK, okY);
    moveCtrlDluY(hDlg, IDCANCEL, okY);
    resizeDialogClientDluH(hDlg, dlgH);
}

INT_PTR CALLBACK EncDecDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<EncDecState *>(GetWindowLongPtrW(hDlg, GWLP_USERDATA));

    switch (msg) {
    case WM_INITDIALOG: {
        st = reinterpret_cast<EncDecState *>(lParam);
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        Language lang = st->cfg->language;

        SetWindowTextW(hDlg, tr(lang, st->isEncrypt ? StrId::TitleEncrypt : StrId::TitleDecrypt));
        SetDlgItemTextW(hDlg, IDC_LBL_MODE, tr(lang, StrId::LblMode));
        SetDlgItemTextW(hDlg, IDC_LBL_PASSWORD, tr(lang, StrId::LblPassword));
        SetDlgItemTextW(hDlg, IDC_CHK_SHOW_PWD, tr(lang, StrId::ChkShowPassword));
        SetDlgItemTextW(hDlg, IDC_BTN_GEN_PWD, tr(lang, StrId::BtnGenInline));
        SetDlgItemTextW(hDlg, IDC_LBL_STRENGTH, tr(lang, StrId::LblStrength));
        SetDlgItemTextW(hDlg, IDC_BTN_BROWSE_KF, tr(lang, StrId::BtnBrowse));
        SetDlgItemTextW(hDlg, IDC_BTN_CLEAR_KF, tr(lang, StrId::BtnClear));
        SetDlgItemTextW(hDlg, IDC_LBL_ARGON, tr(lang, StrId::LblArgonProfile));
        SetDlgItemTextW(hDlg, IDC_CHK_COMPRESS, tr(lang, StrId::ChkCompressLong));
        SetDlgItemTextW(hDlg, IDC_CHK_PURGE_UNDO, tr(lang, StrId::ChkPurgeUndo));
        SetDlgItemTextW(hDlg, IDC_BTN_BROWSE_PQ, tr(lang, StrId::BtnBrowse));
        SetDlgItemTextW(hDlg, IDOK, tr(lang, StrId::BtnOk));
        SetDlgItemTextW(hDlg, IDCANCEL, tr(lang, StrId::BtnCancel));

        SetDlgItemTextW(hDlg, IDC_LBL_PQ_KEY,
                        tr(lang, st->isEncrypt ? StrId::LblRecipientPubKey : StrId::LblPrivateKey));

        bool keyfileReq = (!st->isEncrypt && st->envInfo.valid && st->envInfo.keyfileRequired);
        SetDlgItemTextW(hDlg, IDC_LBL_KEYFILE,
                        tr(lang, keyfileReq ? StrId::LblKeyfileRequired : StrId::LblKeyfileOptional));

        HWND hMode = GetDlgItem(hDlg, IDC_CBO_MODE);
        SendMessageW(hMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ModePassword)));
        SendMessageW(hMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ModeHybridPQ)));

        int defaultMode = 0;
        if (!st->isEncrypt && st->envInfo.valid) {
            defaultMode = (st->envInfo.mode == EnvelopeMode::HybridPQ) ? 1 : 0;
            EnableWindow(hMode, FALSE);
        }
        SendMessageW(hMode, CB_SETCURSEL, defaultMode, 0);

        HWND hArgon = GetDlgItem(hDlg, IDC_CBO_ARGON);
        SendMessageW(hArgon, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ProfileFast)));
        SendMessageW(hArgon, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ProfileStandard)));
        SendMessageW(hArgon, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ProfileParanoid)));
        SendMessageW(hArgon, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ProfileUltra)));
        SendMessageW(hArgon, CB_SETCURSEL, static_cast<int>(st->cfg->argonProfile), 0);

        CheckDlgButton(hDlg, IDC_CHK_COMPRESS, st->cfg->compressLongText ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDC_CHK_PURGE_UNDO, st->cfg->purgeUndoAfterEncrypt ? BST_CHECKED : BST_UNCHECKED);

        refreshEncDecVisibility(hDlg, st);
        st->pwdMaskChar = static_cast<wchar_t>(SendDlgItemMessageW(hDlg, IDC_EDT_PASSWORD, EM_GETPASSWORDCHAR, 0, 0));
        if (st->pwdMaskChar == 0) st->pwdMaskChar = L'*';
        SendDlgItemMessageW(hDlg, IDC_EDT_PQ_KEY, EM_SETLIMITTEXT, 0, 0);
        SetFocus(GetDlgItem(hDlg, IDC_EDT_PASSWORD));
        return FALSE;
    }

    case WM_DRAWITEM: {
        auto *dis = reinterpret_cast<DRAWITEMSTRUCT *>(lParam);
        if (dis && dis->CtlID == IDC_BAR_STRENGTH && st) {
            drawStrengthBar(dis, st->strength);
            return TRUE;
        }
        break;
    }

    case WM_COMMAND: {
        if (!st) break;
        Language lang = st->cfg->language;
        WORD id = LOWORD(wParam);
        WORD code = HIWORD(wParam);

        if (id == IDC_CBO_MODE && code == CBN_SELCHANGE) {
            refreshEncDecVisibility(hDlg, st);
            return TRUE;
        }
        if (id == IDC_CHK_SHOW_PWD) {
            togglePasswordMask(hDlg, IDC_EDT_PASSWORD, IDC_CHK_SHOW_PWD, st->pwdMaskChar);
            return TRUE;
        }
        if (id == IDC_BTN_GEN_PWD && st->isEncrypt) {
            showGeneratorDialog(st->hInst, hDlg, *st->cfg, *st->configDir, [hDlg, st, lang](const std::string &genPwd) {
                std::wstring w = utf8ToWide(genPwd);
                SetDlgItemTextW(hDlg, IDC_EDT_PASSWORD, w.c_str());
                wipeWide(w);
                updateStrengthUI(hDlg, lang, IDC_EDT_PASSWORD, st->strength);
            }, true);
            return TRUE;
        }
        if (id == IDC_EDT_PASSWORD && code == EN_CHANGE && st->isEncrypt) {
            updateStrengthUI(hDlg, lang, IDC_EDT_PASSWORD, st->strength);
            return TRUE;
        }
        if (id == IDC_BTN_BROWSE_KF) {
            std::wstring kfPath;
            if (browseOpenFile(hDlg, L"All Files (*.*)\0*.*\0", kfPath)) {
                SetDlgItemTextW(hDlg, IDC_EDT_KEYFILE, kfPath.c_str());
            }
            return TRUE;
        }
        if (id == IDC_BTN_CLEAR_KF) {
            SetDlgItemTextW(hDlg, IDC_EDT_KEYFILE, L"");
            return TRUE;
        }
        if (id == IDC_BTN_BROWSE_PQ) {
            std::wstring keyPath;
            if (browseOpenFile(hDlg, L"Aegis Keys (*.pub;*.key;*.txt)\0*.pub;*.key;*.txt\0All Files (*.*)\0*.*\0", keyPath)) {
                std::vector<uint8_t> bytes;
                if (readFileBytes(keyPath, bytes, 128u * 1024u)) {
                    std::string s(reinterpret_cast<const char *>(bytes.data()), bytes.size());
                    std::wstring wKey = utf8ToWide(s);
                    SetDlgItemTextW(hDlg, IDC_EDT_PQ_KEY, wKey.c_str());
                    wipeWide(wKey);
                    secureWipeString(s);
                    secureWipeBytes(bytes);
                }
            }
            return TRUE;
        }
        if (id == IDOK) {
            int modeSel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_MODE, CB_GETCURSEL, 0, 0));
            bool isHybrid = (modeSel == 1);

            std::string pwd = getDlgTextUtf8(hDlg, IDC_EDT_PASSWORD);
            std::wstring kfPath = getDlgTextW(hDlg, IDC_EDT_KEYFILE);
            KeyfileDigest kfDigest;
            const KeyfileDigest *kfPtr = nullptr;

            if (!kfPath.empty()) {
                if (!computeKeyfileDigestFromFile(kfPath, kfDigest)) {
                    secureWipeString(pwd);
                    MessageBoxW(hDlg, tr(lang, StrId::ErrKeyfileRead), L"NppAegis", MB_OK | MB_ICONERROR);
                    return TRUE;
                }
                kfPtr = &kfDigest;
            }

            HCURSOR oldCur = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            CryptoStatus cst = CryptoStatus::Ok;

            if (st->isEncrypt) {
                bool comp = (IsDlgButtonChecked(hDlg, IDC_CHK_COMPRESS) == BST_CHECKED);
                st->purgeUndo = (IsDlgButtonChecked(hDlg, IDC_CHK_PURGE_UNDO) == BST_CHECKED);
                if (!isHybrid) {
                    if (pwd.empty()) {
                        SetCursor(oldCur);
                        kfDigest.wipe();
                        MessageBoxW(hDlg, tr(lang, StrId::ErrEmptyPassword), L"NppAegis", MB_OK | MB_ICONWARNING);
                        return TRUE;
                    }
                    if (estimatePasswordStrength(pwd).level == PasswordStrengthLevel::Weak) {
                        SetCursor(oldCur);
                        if (MessageBoxW(hDlg, tr(lang, StrId::WarnWeakPassword), L"NppAegis", MB_YESNO | MB_ICONWARNING) != IDYES) {
                            secureWipeString(pwd);
                            kfDigest.wipe();
                            return TRUE;
                        }
                        oldCur = SetCursor(LoadCursor(nullptr, IDC_WAIT));
                    }
                    int profIdx = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_ARGON, CB_GETCURSEL, 0, 0));
                    ArgonProfile prof = (profIdx >= 0 && profIdx <= 3) ? static_cast<ArgonProfile>(profIdx) : ArgonProfile::Standard;
                    cst = encryptPasswordWithDigest(st->inputText, pwd, kfPtr, prof, comp, st->outputText);
                    if (cst == CryptoStatus::Ok && st->outCreds) {
                        st->outCreds->wipe();
                        st->outCreds->mode = EnvelopeMode::Password;
                        st->outCreds->passwordUtf8 = pwd;
                        if (kfPtr && kfPtr->present) {
                            st->outCreds->keyfile.present = true;
                            std::memcpy(st->outCreds->keyfile.hash64, kfPtr->hash64, sizeof(kfPtr->hash64));
                        }
                        st->outCreds->profile = prof;
                    }
                } else {
                    std::string pubArmor = getDlgTextUtf8(hDlg, IDC_EDT_PQ_KEY);
                    HybridPublicKey pub;
                    bool pkOk = importPublicKeyArmor(pubArmor, pub);
                    secureWipeString(pubArmor);
                    if (!pkOk) {
                        SetCursor(oldCur);
                        secureWipeString(pwd);
                        kfDigest.wipe();
                        MessageBoxW(hDlg, tr(lang, StrId::ErrInvalidKey), L"NppAegis", MB_OK | MB_ICONERROR);
                        return TRUE;
                    }
                    cst = encryptHybrid(st->inputText, pub, comp, st->outputText);
                    if (cst == CryptoStatus::Ok && st->outCreds) {
                        st->outCreds->wipe();
                        st->outCreds->mode = EnvelopeMode::HybridPQ;
                        st->outCreds->hybridPub = pub;
                    }
                }
            } else {
                if (!isHybrid) {
                    if (pwd.empty()) {
                        SetCursor(oldCur);
                        kfDigest.wipe();
                        MessageBoxW(hDlg, tr(lang, StrId::ErrEmptyPassword), L"NppAegis", MB_OK | MB_ICONWARNING);
                        return TRUE;
                    }
                    cst = decryptPasswordWithDigest(st->inputText, pwd, kfPtr, st->outputText);
                    if (cst == CryptoStatus::Ok && st->outCreds) {
                        st->outCreds->wipe();
                        st->outCreds->mode = EnvelopeMode::Password;
                        st->outCreds->passwordUtf8 = pwd;
                        if (kfPtr && kfPtr->present) {
                            st->outCreds->keyfile.present = true;
                            std::memcpy(st->outCreds->keyfile.hash64, kfPtr->hash64, sizeof(kfPtr->hash64));
                        }
                        st->outCreds->profile = (st->envInfo.argonMemKiB <= 16384) ? ArgonProfile::Fast
                                              : (st->envInfo.argonMemKiB >= 262144) ? ArgonProfile::Ultra
                                              : (st->envInfo.argonMemKiB >= 131072) ? ArgonProfile::Paranoid
                                                                                    : ArgonProfile::Standard;
                    }
                } else {
                    std::string privArmor = getDlgTextUtf8(hDlg, IDC_EDT_PQ_KEY);
                    HybridKeypair pair;
                    cst = importPrivateKeyArmorWithDigest(privArmor, pwd, kfPtr, pair);
                    secureWipeString(privArmor);
                    if (cst == CryptoStatus::Ok) {
                        cst = decryptHybrid(st->inputText, pair, st->outputText);
                        if (cst == CryptoStatus::Ok && st->outCreds) {
                            st->outCreds->wipe();
                            st->outCreds->mode = EnvelopeMode::HybridPQ;
                            st->outCreds->hybridPub = pair.pub;
                        }
                    }
                }
            }

            SetCursor(oldCur);
            if (cst == CryptoStatus::Ok) {
                clearClipboardIfMatches(hDlg, pwd);
            }
            secureWipeString(pwd);
            kfDigest.wipe();

            if (cst != CryptoStatus::Ok) {
                MessageBoxW(hDlg, statusToErrorMsg(lang, cst), L"NppAegis", MB_OK | MB_ICONERROR);
                return TRUE;
            }
            wipeEditControl(hDlg, IDC_EDT_PASSWORD);
            wipeEditControl(hDlg, IDC_EDT_PQ_KEY);
            EndDialog(hDlg, IDOK);
            return TRUE;
        }
        if (id == IDCANCEL) {
            wipeEditControl(hDlg, IDC_EDT_PASSWORD);
            wipeEditControl(hDlg, IDC_EDT_PQ_KEY);
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    case WM_DROPFILES: {
        if (!st) break;
        HDROP hDrop = reinterpret_cast<HDROP>(wParam);
        wchar_t pathBuf[MAX_PATH]{};
        if (DragQueryFileW(hDrop, 0, pathBuf, MAX_PATH) > 0) {
            DWORD attrs = GetFileAttributesW(pathBuf);
            if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                std::wstring dropped(pathBuf);
                int modeSel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_MODE, CB_GETCURSEL, 0, 0));
                bool isHybrid = (modeSel == 1);
                bool handledAsPqKey = false;
                if (isHybrid) {
                    const char *expectedHeader = st->isEncrypt
                        ? "-----BEGIN NPPAEGIS PUBLIC KEY-----"
                        : "-----BEGIN NPPAEGIS PRIVATE KEY-----";
                    std::vector<uint8_t> bytes;
                    if (readFileBytes(dropped, bytes, 128u * 1024u)) {
                        std::string s(reinterpret_cast<const char *>(bytes.data()), bytes.size());
                        if (s.find(expectedHeader) != std::string::npos) {
                            std::wstring wKey = utf8ToWide(s);
                            SetDlgItemTextW(hDlg, IDC_EDT_PQ_KEY, wKey.c_str());
                            wipeWide(wKey);
                            handledAsPqKey = true;
                        }
                        secureWipeString(s);
                        secureWipeBytes(bytes);
                    }
                }
                if (!handledAsPqKey) {
                    SetDlgItemTextW(hDlg, IDC_EDT_KEYFILE, dropped.c_str());
                }
            }
        }
        DragFinish(hDrop);
        return TRUE;
    }
    }
    return FALSE;
}

// ---------------- Generator Dialog State ----------------
struct GenState {
    AegisConfig *cfg = nullptr;
    const std::wstring *configDir = nullptr;
    const std::function<void(const std::string &)> *insertCb = nullptr;
    bool isPasswordPicker = false;
    PasswordStrength strength{};
};

void refreshGenMode(HWND hDlg) {
    bool isPwd = (IsDlgButtonChecked(hDlg, IDC_RAD_GEN_PWD) == BST_CHECKED);
    for (int id : { IDC_LBL_LEN, IDC_EDT_LEN, IDC_CHK_LOWER, IDC_CHK_UPPER, IDC_CHK_DIGITS, IDC_CHK_SYMBOLS, IDC_CHK_NO_AMBIG }) {
        EnableWindow(GetDlgItem(hDlg, id), isPwd ? TRUE : FALSE);
    }
    for (int id : { IDC_LBL_WORDS, IDC_EDT_WORDS, IDC_LBL_SEP, IDC_EDT_SEP, IDC_LBL_WORDLIST, IDC_CBO_WORDLIST, IDC_CHK_CAPITALIZE, IDC_CHK_APPEND_NUM }) {
        EnableWindow(GetDlgItem(hDlg, id), isPwd ? FALSE : TRUE);
    }
    int wlSel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_WORDLIST, CB_GETCURSEL, 0, 0));
    bool customWl = (!isPwd && wlSel == 2);
    EnableWindow(GetDlgItem(hDlg, IDC_EDT_CUSTOM_WL), customWl ? TRUE : FALSE);
    EnableWindow(GetDlgItem(hDlg, IDC_BTN_BROWSE_WL), customWl ? TRUE : FALSE);
}

INT_PTR CALLBACK GeneratorDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<GenState *>(GetWindowLongPtrW(hDlg, GWLP_USERDATA));
    switch (msg) {
    case WM_INITDIALOG: {
        st = reinterpret_cast<GenState *>(lParam);
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        Language lang = st->cfg->language;

        SetWindowTextW(hDlg, tr(lang, StrId::TitleGenerator));
        SetDlgItemTextW(hDlg, IDC_RAD_GEN_PWD, tr(lang, StrId::TabPassword));
        SetDlgItemTextW(hDlg, IDC_RAD_GEN_PHRASE, tr(lang, StrId::TabPassphrase));
        SetDlgItemTextW(hDlg, IDC_LBL_LEN, tr(lang, StrId::LblLength));
        SetDlgItemTextW(hDlg, IDC_CHK_LOWER, tr(lang, StrId::ChkLower));
        SetDlgItemTextW(hDlg, IDC_CHK_UPPER, tr(lang, StrId::ChkUpper));
        SetDlgItemTextW(hDlg, IDC_CHK_DIGITS, tr(lang, StrId::ChkDigits));
        SetDlgItemTextW(hDlg, IDC_CHK_SYMBOLS, tr(lang, StrId::ChkSymbols));
        SetDlgItemTextW(hDlg, IDC_CHK_NO_AMBIG, tr(lang, StrId::ChkExcludeAmbiguous));
        SetDlgItemTextW(hDlg, IDC_LBL_WORDS, tr(lang, StrId::LblWordCount));
        SetDlgItemTextW(hDlg, IDC_LBL_SEP, tr(lang, StrId::LblSeparator));
        SetDlgItemTextW(hDlg, IDC_LBL_WORDLIST, tr(lang, StrId::LblWordlist));
        SetDlgItemTextW(hDlg, IDC_BTN_BROWSE_WL, tr(lang, StrId::BtnBrowse));
        SetDlgItemTextW(hDlg, IDC_CHK_CAPITALIZE, tr(lang, StrId::ChkCapitalize));
        SetDlgItemTextW(hDlg, IDC_CHK_APPEND_NUM, tr(lang, StrId::ChkAppendNumber));
        SetDlgItemTextW(hDlg, IDC_LBL_RESULT, tr(lang, StrId::LblResult));
        SetDlgItemTextW(hDlg, IDC_LBL_STRENGTH, tr(lang, StrId::LblStrength));
        SetDlgItemTextW(hDlg, IDC_BTN_GENERATE, tr(lang, StrId::BtnGenerate));
        SetDlgItemTextW(hDlg, IDC_BTN_COPY, tr(lang, StrId::BtnCopy));
        SetDlgItemTextW(hDlg, IDC_BTN_INSERT, tr(lang, st->isPasswordPicker ? StrId::BtnOk : StrId::BtnInsert));
        SetDlgItemTextW(hDlg, IDCANCEL, tr(lang, StrId::BtnClose));
        if (st->isPasswordPicker) {
            ShowWindow(GetDlgItem(hDlg, IDC_BTN_COPY), SW_HIDE);
        }

        CheckRadioButton(hDlg, IDC_RAD_GEN_PWD, IDC_RAD_GEN_PHRASE, IDC_RAD_GEN_PWD);
        SetDlgItemInt(hDlg, IDC_EDT_LEN, 20, FALSE);
        CheckDlgButton(hDlg, IDC_CHK_LOWER, BST_CHECKED);
        CheckDlgButton(hDlg, IDC_CHK_UPPER, BST_CHECKED);
        CheckDlgButton(hDlg, IDC_CHK_DIGITS, BST_CHECKED);
        CheckDlgButton(hDlg, IDC_CHK_SYMBOLS, BST_CHECKED);

        SetDlgItemInt(hDlg, IDC_EDT_WORDS, 8, FALSE);
        SetDlgItemTextW(hDlg, IDC_EDT_SEP, L"-");

        HWND hWl = GetDlgItem(hDlg, IDC_CBO_WORDLIST);
        SendMessageW(hWl, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::WordlistES)));
        SendMessageW(hWl, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::WordlistEN)));
        SendMessageW(hWl, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::WordlistCustom)));
        SendMessageW(hWl, CB_SETCURSEL, (lang == Language::Spanish) ? 0 : 1, 0);

        if (!st->cfg->customWordlistPath.empty()) {
            SetDlgItemTextW(hDlg, IDC_EDT_CUSTOM_WL, st->cfg->customWordlistPath.c_str());
        }
        refreshGenMode(hDlg);
        return TRUE;
    }

    case WM_DRAWITEM: {
        auto *dis = reinterpret_cast<DRAWITEMSTRUCT *>(lParam);
        if (dis && dis->CtlID == IDC_BAR_STRENGTH && st) {
            drawStrengthBar(dis, st->strength);
            return TRUE;
        }
        break;
    }

    case WM_COMMAND: {
        if (!st) break;
        Language lang = st->cfg->language;
        WORD id = LOWORD(wParam);
        WORD code = HIWORD(wParam);

        if (id == IDC_RAD_GEN_PWD || id == IDC_RAD_GEN_PHRASE || (id == IDC_CBO_WORDLIST && code == CBN_SELCHANGE)) {
            refreshGenMode(hDlg);
            return TRUE;
        }
        if (id == IDC_EDT_RESULT && code == EN_CHANGE) {
            updateStrengthUI(hDlg, lang, IDC_EDT_RESULT, st->strength);
            return TRUE;
        }
        if (id == IDC_BTN_BROWSE_WL) {
            std::wstring wlPath;
            if (browseOpenFile(hDlg, L"Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0", wlPath)) {
                SetDlgItemTextW(hDlg, IDC_EDT_CUSTOM_WL, wlPath.c_str());
                st->cfg->customWordlistPath = wlPath;
                saveConfig(*st->configDir, *st->cfg);
            }
            return TRUE;
        }
        if (id == IDC_BTN_GENERATE) {
            bool isPwd = (IsDlgButtonChecked(hDlg, IDC_RAD_GEN_PWD) == BST_CHECKED);
            std::string res;
            bool ok = false;
            if (isPwd) {
                PasswordGenOptions opts;
                opts.length = std::clamp<uint32_t>(GetDlgItemInt(hDlg, IDC_EDT_LEN, nullptr, FALSE), 8, 256);
                SetDlgItemInt(hDlg, IDC_EDT_LEN, opts.length, FALSE);
                opts.useLower = (IsDlgButtonChecked(hDlg, IDC_CHK_LOWER) == BST_CHECKED);
                opts.useUpper = (IsDlgButtonChecked(hDlg, IDC_CHK_UPPER) == BST_CHECKED);
                opts.useDigits = (IsDlgButtonChecked(hDlg, IDC_CHK_DIGITS) == BST_CHECKED);
                opts.useSymbols = (IsDlgButtonChecked(hDlg, IDC_CHK_SYMBOLS) == BST_CHECKED);
                opts.excludeAmbiguous = (IsDlgButtonChecked(hDlg, IDC_CHK_NO_AMBIG) == BST_CHECKED);
                ok = generateRandomPassword(opts, res);
                if (!ok) {
                    MessageBoxW(hDlg, tr(lang, StrId::ErrNoCharset), L"NppAegis", MB_OK | MB_ICONWARNING);
                    return TRUE;
                }
            } else {
                PassphraseGenOptions opts;
                opts.wordCount = std::clamp<uint32_t>(GetDlgItemInt(hDlg, IDC_EDT_WORDS, nullptr, FALSE), 6, 24);
                SetDlgItemInt(hDlg, IDC_EDT_WORDS, opts.wordCount, FALSE);
                opts.separator = getDlgTextUtf8(hDlg, IDC_EDT_SEP);
                opts.capitalize = (IsDlgButtonChecked(hDlg, IDC_CHK_CAPITALIZE) == BST_CHECKED);
                opts.appendDigit = (IsDlgButtonChecked(hDlg, IDC_CHK_APPEND_NUM) == BST_CHECKED);
                int wlSel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_WORDLIST, CB_GETCURSEL, 0, 0));
                opts.source = (wlSel == 2) ? WordlistSource::CustomFile
                            : (wlSel == 1) ? WordlistSource::English
                                           : WordlistSource::Spanish;
                opts.customFilePath = getDlgTextW(hDlg, IDC_EDT_CUSTOM_WL);
                ok = generatePassphrase(opts, res);
                if (!ok && opts.source == WordlistSource::CustomFile) {
                    MessageBoxW(hDlg, tr(lang, StrId::ErrWordlistLoad), L"NppAegis", MB_OK | MB_ICONERROR);
                    return TRUE;
                }
            }
            if (ok) {
                std::wstring w = utf8ToWide(res);
                SetDlgItemTextW(hDlg, IDC_EDT_RESULT, w.c_str());
                wipeWide(w);
                secureWipeString(res);
                updateStrengthUI(hDlg, lang, IDC_EDT_RESULT, st->strength);
            }
            return TRUE;
        }
        if (id == IDC_BTN_COPY) {
            std::string res = getDlgTextUtf8(hDlg, IDC_EDT_RESULT);
            if (!res.empty()) {
                copyTextToClipboard(hDlg, res, true);
                secureWipeString(res);
                SetDlgItemTextW(hDlg, IDC_BTN_COPY, tr(lang, StrId::BtnCopied30s));
                SetTimer(hDlg, 99, 1500, nullptr);
            }
            return TRUE;
        }
        if (id == IDC_BTN_INSERT) {
            std::string res = getDlgTextUtf8(hDlg, IDC_EDT_RESULT);
            if (!res.empty() && st->insertCb && *st->insertCb) {
                KillTimer(hDlg, 99);
                (*st->insertCb)(res);
                secureWipeString(res);
                wipeEditControl(hDlg, IDC_EDT_RESULT);
                EndDialog(hDlg, IDOK);
            }
            return TRUE;
        }
        if (id == IDCANCEL) {
            KillTimer(hDlg, 99);
            wipeEditControl(hDlg, IDC_EDT_RESULT);
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    case WM_TIMER: {
        if (wParam == 99 && st) {
            KillTimer(hDlg, 99);
            SetDlgItemTextW(hDlg, IDC_BTN_COPY, tr(st->cfg->language, StrId::BtnCopy));
            return TRUE;
        }
        break;
    }
    }
    return FALSE;
}

// ---------------- Key Manager Dialog State ----------------
struct KeyMgrState {
    HINSTANCE hInst = nullptr;
    AegisConfig *cfg = nullptr;
    const std::wstring *configDir = nullptr;
    wchar_t pwdMaskChar = L'*';
    PasswordStrength strength{};
};

INT_PTR CALLBACK KeyMgrDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<KeyMgrState *>(GetWindowLongPtrW(hDlg, GWLP_USERDATA));
    switch (msg) {
    case WM_INITDIALOG: {
        st = reinterpret_cast<KeyMgrState *>(lParam);
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        Language lang = st->cfg->language;

        SetWindowTextW(hDlg, tr(lang, StrId::TitleKeyManager));
        SetDlgItemTextW(hDlg, IDC_LBL_PASSWORD, tr(lang, StrId::LblPassword));
        SetDlgItemTextW(hDlg, IDC_CHK_SHOW_PWD, tr(lang, StrId::ChkShowPassword));
        SetDlgItemTextW(hDlg, IDC_BTN_GEN_PWD, tr(lang, StrId::BtnGenInline));
        SetDlgItemTextW(hDlg, IDC_LBL_STRENGTH, tr(lang, StrId::LblStrength));
        SetDlgItemTextW(hDlg, IDC_LBL_KEYFILE, tr(lang, StrId::LblKeyfileOptional));
        SetDlgItemTextW(hDlg, IDC_BTN_BROWSE_KF, tr(lang, StrId::BtnBrowse));
        SetDlgItemTextW(hDlg, IDC_BTN_CLEAR_KF, tr(lang, StrId::BtnClear));
        SetDlgItemTextW(hDlg, IDC_BTN_NEW_KEYPAIR, tr(lang, StrId::BtnNewKeypair));
        SetDlgItemTextW(hDlg, IDC_LBL_PUBKEY, tr(lang, StrId::LblPublicKey));
        SetDlgItemTextW(hDlg, IDC_BTN_COPY_PUB, tr(lang, StrId::BtnCopy));
        SetDlgItemTextW(hDlg, IDC_BTN_SAVE_PUB, tr(lang, StrId::BtnSavePub));
        SetDlgItemTextW(hDlg, IDC_LBL_PRIVKEY, tr(lang, StrId::LblPrivateKeyEnc));
        SetDlgItemTextW(hDlg, IDC_BTN_COPY_PRIV, tr(lang, StrId::BtnCopy));
        SetDlgItemTextW(hDlg, IDC_BTN_SAVE_PRIV, tr(lang, StrId::BtnSavePriv));
        SetDlgItemTextW(hDlg, IDCANCEL, tr(lang, StrId::BtnClose));
        st->pwdMaskChar = static_cast<wchar_t>(SendDlgItemMessageW(hDlg, IDC_EDT_PASSWORD, EM_GETPASSWORDCHAR, 0, 0));
        if (st->pwdMaskChar == 0) st->pwdMaskChar = L'*';
        SendDlgItemMessageW(hDlg, IDC_EDT_PUBKEY, EM_SETLIMITTEXT, 0, 0);
        SendDlgItemMessageW(hDlg, IDC_EDT_PRIVKEY, EM_SETLIMITTEXT, 0, 0);
        return TRUE;
    }

    case WM_DRAWITEM: {
        auto *dis = reinterpret_cast<DRAWITEMSTRUCT *>(lParam);
        if (dis && dis->CtlID == IDC_BAR_STRENGTH && st) {
            drawStrengthBar(dis, st->strength);
            return TRUE;
        }
        break;
    }

    case WM_COMMAND: {
        if (!st) break;
        Language lang = st->cfg->language;
        WORD id = LOWORD(wParam);
        WORD code = HIWORD(wParam);

        if (id == IDC_CHK_SHOW_PWD) {
            togglePasswordMask(hDlg, IDC_EDT_PASSWORD, IDC_CHK_SHOW_PWD, st->pwdMaskChar);
            return TRUE;
        }
        if (id == IDC_BTN_GEN_PWD) {
            showGeneratorDialog(st->hInst, hDlg, *st->cfg, *st->configDir, [hDlg, st, lang](const std::string &genPwd) {
                std::wstring w = utf8ToWide(genPwd);
                SetDlgItemTextW(hDlg, IDC_EDT_PASSWORD, w.c_str());
                wipeWide(w);
                updateStrengthUI(hDlg, lang, IDC_EDT_PASSWORD, st->strength);
            }, true);
            return TRUE;
        }
        if (id == IDC_EDT_PASSWORD && code == EN_CHANGE) {
            updateStrengthUI(hDlg, lang, IDC_EDT_PASSWORD, st->strength);
            return TRUE;
        }
        if (id == IDC_BTN_BROWSE_KF) {
            std::wstring p;
            if (browseOpenFile(hDlg, L"All Files (*.*)\0*.*\0", p)) {
                SetDlgItemTextW(hDlg, IDC_EDT_KEYFILE, p.c_str());
            }
            return TRUE;
        }
        if (id == IDC_BTN_CLEAR_KF) {
            SetDlgItemTextW(hDlg, IDC_EDT_KEYFILE, L"");
            return TRUE;
        }
        if (id == IDC_BTN_NEW_KEYPAIR) {
            std::string pwd = getDlgTextUtf8(hDlg, IDC_EDT_PASSWORD);
            if (pwd.empty()) {
                MessageBoxW(hDlg, tr(lang, StrId::ErrEmptyPassword), L"NppAegis", MB_OK | MB_ICONWARNING);
                return TRUE;
            }
            if (estimatePasswordStrength(pwd).level == PasswordStrengthLevel::Weak) {
                if (MessageBoxW(hDlg, tr(lang, StrId::WarnWeakPassword), L"NppAegis", MB_YESNO | MB_ICONWARNING) != IDYES) {
                    secureWipeString(pwd);
                    return TRUE;
                }
            }
            std::wstring kfPath = getDlgTextW(hDlg, IDC_EDT_KEYFILE);
            KeyfileDigest kfDigest;
            const KeyfileDigest *kfPtr = nullptr;
            if (!kfPath.empty()) {
                if (!computeKeyfileDigestFromFile(kfPath, kfDigest)) {
                    secureWipeString(pwd);
                    MessageBoxW(hDlg, tr(lang, StrId::ErrKeyfileRead), L"NppAegis", MB_OK | MB_ICONERROR);
                    return TRUE;
                }
                kfPtr = &kfDigest;
            }

            HCURSOR oldCur = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            HybridKeypair pair;
            CryptoStatus cst = generateHybridKeypair(pair);
            std::string pubArmor, privArmor;
            if (cst == CryptoStatus::Ok) {
                pubArmor = exportPublicKeyArmor(pair.pub);
                cst = exportPrivateKeyArmorWithDigest(pair, pwd, kfPtr, st->cfg->argonProfile, privArmor);
            }
            SetCursor(oldCur);
            if (cst == CryptoStatus::Ok) {
                clearClipboardIfMatches(hDlg, pwd);
            }
            secureWipeString(pwd);
            kfDigest.wipe();

            if (cst != CryptoStatus::Ok) {
                MessageBoxW(hDlg, statusToErrorMsg(lang, cst), L"NppAegis", MB_OK | MB_ICONERROR);
                return TRUE;
            }
            SetDlgItemTextW(hDlg, IDC_EDT_PUBKEY, utf8ToWide(pubArmor).c_str());
            std::wstring wPriv = utf8ToWide(privArmor);
            SetDlgItemTextW(hDlg, IDC_EDT_PRIVKEY, wPriv.c_str());
            wipeWide(wPriv);
            secureWipeString(privArmor);
            return TRUE;
        }
        if (id == IDC_BTN_COPY_PUB) {
            std::string s = getDlgTextUtf8(hDlg, IDC_EDT_PUBKEY);
            if (!s.empty()) copyTextToClipboard(hDlg, s);
            return TRUE;
        }
        if (id == IDC_BTN_COPY_PRIV) {
            std::string s = getDlgTextUtf8(hDlg, IDC_EDT_PRIVKEY);
            if (!s.empty()) {
                copyTextToClipboard(hDlg, s, true);
                secureWipeString(s);
                SetDlgItemTextW(hDlg, IDC_BTN_COPY_PRIV, tr(lang, StrId::BtnCopied30s));
                SetTimer(hDlg, 99, 1500, nullptr);
            }
            return TRUE;
        }
        if (id == IDC_BTN_SAVE_PUB) {
            std::string s = getDlgTextUtf8(hDlg, IDC_EDT_PUBKEY);
            std::wstring path;
            if (!s.empty() && browseSaveFile(hDlg, L"Public Key (*.pub;*.txt)\0*.pub;*.txt\0", L"pub", path)) {
                if (!writeFileUtf8(path, s)) {
                    MessageBoxW(hDlg, tr(lang, StrId::ErrFileWrite), L"NppAegis", MB_OK | MB_ICONERROR);
                }
            }
            return TRUE;
        }
        if (id == IDC_BTN_SAVE_PRIV) {
            std::string s = getDlgTextUtf8(hDlg, IDC_EDT_PRIVKEY);
            std::wstring path;
            if (!s.empty() && browseSaveFile(hDlg, L"Private Key (*.key;*.txt)\0*.key;*.txt\0", L"key", path)) {
                if (!writeFileUtf8(path, s)) {
                    MessageBoxW(hDlg, tr(lang, StrId::ErrFileWrite), L"NppAegis", MB_OK | MB_ICONERROR);
                }
            }
            secureWipeString(s);
            return TRUE;
        }
        if (id == IDCANCEL) {
            KillTimer(hDlg, 99);
            wipeEditControl(hDlg, IDC_EDT_PASSWORD);
            wipeEditControl(hDlg, IDC_EDT_PRIVKEY);
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    case WM_TIMER: {
        if (wParam == 99 && st) {
            KillTimer(hDlg, 99);
            SetDlgItemTextW(hDlg, IDC_BTN_COPY_PRIV, tr(st->cfg->language, StrId::BtnCopy));
            return TRUE;
        }
        break;
    }
    case WM_DROPFILES: {
        HDROP hDrop = reinterpret_cast<HDROP>(wParam);
        wchar_t pathBuf[MAX_PATH]{};
        if (DragQueryFileW(hDrop, 0, pathBuf, MAX_PATH) > 0) {
            DWORD attrs = GetFileAttributesW(pathBuf);
            if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                SetDlgItemTextW(hDlg, IDC_EDT_KEYFILE, pathBuf);
            }
        }
        DragFinish(hDrop);
        return TRUE;
    }
    }
    return FALSE;
}

// ---------------- Hash Dialog State ----------------
struct HashState {
    const AegisConfig *cfg = nullptr;
    std::string targetText;
    const std::function<void(const std::string &)> *insertCb = nullptr;
};

void computeAndDisplayHash(HWND hDlg, HashState *st) {
    int sel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_HASH_ALGO, CB_GETCURSEL, 0, 0));
    HashAlgorithm algo = (sel >= 0 && sel <= 3) ? static_cast<HashAlgorithm>(sel) : HashAlgorithm::Blake2b_256;
    std::string hex = computeHashHex(reinterpret_cast<const uint8_t *>(st->targetText.data()), st->targetText.size(), algo);
    SetDlgItemTextW(hDlg, IDC_EDT_HASH_OUT, utf8ToWide(hex).c_str());
}

INT_PTR CALLBACK HashDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<HashState *>(GetWindowLongPtrW(hDlg, GWLP_USERDATA));
    switch (msg) {
    case WM_INITDIALOG: {
        st = reinterpret_cast<HashState *>(lParam);
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        Language lang = st->cfg->language;

        SetWindowTextW(hDlg, tr(lang, StrId::TitleHash));
        SetDlgItemTextW(hDlg, IDC_LBL_HASH_ALGO, tr(lang, StrId::LblAlgorithm));
        SetDlgItemTextW(hDlg, IDC_BTN_COMPUTE_HASH, tr(lang, StrId::BtnComputeHash));
        SetDlgItemTextW(hDlg, IDC_LBL_RESULT, tr(lang, StrId::LblResult));
        SetDlgItemTextW(hDlg, IDC_BTN_COPY, tr(lang, StrId::BtnCopy));
        SetDlgItemTextW(hDlg, IDC_BTN_INSERT, tr(lang, StrId::BtnInsert));
        SetDlgItemTextW(hDlg, IDCANCEL, tr(lang, StrId::BtnClose));

        HWND hAlgo = GetDlgItem(hDlg, IDC_CBO_HASH_ALGO);
        SendMessageW(hAlgo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"BLAKE2b-256"));
        SendMessageW(hAlgo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"BLAKE2b-512"));
        SendMessageW(hAlgo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"SHA3-256"));
        SendMessageW(hAlgo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"SHA3-512"));
        SendMessageW(hAlgo, CB_SETCURSEL, 0, 0);

        computeAndDisplayHash(hDlg, st);
        return TRUE;
    }
    case WM_COMMAND: {
        if (!st) break;
        WORD id = LOWORD(wParam);
        WORD code = HIWORD(wParam);
        if (id == IDC_BTN_COMPUTE_HASH || (id == IDC_CBO_HASH_ALGO && code == CBN_SELCHANGE)) {
            computeAndDisplayHash(hDlg, st);
            return TRUE;
        }
        if (id == IDC_BTN_COPY) {
            std::string s = getDlgTextUtf8(hDlg, IDC_EDT_HASH_OUT);
            if (!s.empty()) copyTextToClipboard(hDlg, s);
            return TRUE;
        }
        if (id == IDC_BTN_INSERT) {
            std::string s = getDlgTextUtf8(hDlg, IDC_EDT_HASH_OUT);
            if (!s.empty() && st->insertCb && *st->insertCb) {
                (*st->insertCb)(s);
                EndDialog(hDlg, IDOK);
            }
            return TRUE;
        }
        if (id == IDCANCEL) {
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    }
    return FALSE;
}

// ---------------- Preferences Dialog State ----------------
struct PrefState {
    AegisConfig *cfg = nullptr;
    const std::wstring *configDir = nullptr;
};

INT_PTR CALLBACK PrefDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<PrefState *>(GetWindowLongPtrW(hDlg, GWLP_USERDATA));
    switch (msg) {
    case WM_INITDIALOG: {
        st = reinterpret_cast<PrefState *>(lParam);
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        Language lang = st->cfg->language;

        SetWindowTextW(hDlg, tr(lang, StrId::TitlePreferences));
        SetDlgItemTextW(hDlg, IDC_LBL_LANG, tr(lang, StrId::LblLanguage));
        SetDlgItemTextW(hDlg, IDC_LBL_ARGON, tr(lang, StrId::LblArgonProfile));
        SetDlgItemTextW(hDlg, IDC_LBL_AUTOLOCK, tr(lang, StrId::LblAutoLock));
        SetDlgItemTextW(hDlg, IDC_CHK_COMPRESS, tr(lang, StrId::ChkCompressLong));
        SetDlgItemTextW(hDlg, IDC_CHK_PURGE_UNDO, tr(lang, StrId::ChkPurgeUndo));
        SetDlgItemTextW(hDlg, IDC_CHK_AUTO_DECRYPT, tr(lang, StrId::ChkAutoDecryptOnOpen));
        SetDlgItemTextW(hDlg, IDC_CHK_BACKUP_WARN, tr(lang, StrId::ChkShowBackupWarn));
        wchar_t hwBuf[128]{};
        wsprintfW(hwBuf, tr(lang, StrId::LblHwLanesFmt), static_cast<unsigned>(detectOptimalArgonLanes()));
        SetDlgItemTextW(hDlg, IDC_LBL_HW_LANES, hwBuf);
        SetDlgItemTextW(hDlg, IDC_LBL_BACKUP_TIP, tr(lang, StrId::LblBackupTip));
        SetDlgItemTextW(hDlg, IDOK, tr(lang, StrId::BtnOk));
        SetDlgItemTextW(hDlg, IDCANCEL, tr(lang, StrId::BtnCancel));

        HWND hLang = GetDlgItem(hDlg, IDC_CBO_LANG);
        SendMessageW(hLang, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Espa\u00f1ol"));
        SendMessageW(hLang, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"English"));
        SendMessageW(hLang, CB_SETCURSEL, (lang == Language::Spanish) ? 0 : 1, 0);

        HWND hArgon = GetDlgItem(hDlg, IDC_CBO_ARGON);
        SendMessageW(hArgon, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ProfileFast)));
        SendMessageW(hArgon, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ProfileStandard)));
        SendMessageW(hArgon, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ProfileParanoid)));
        SendMessageW(hArgon, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::ProfileUltra)));
        SendMessageW(hArgon, CB_SETCURSEL, static_cast<int>(st->cfg->argonProfile), 0);

        HWND hLock = GetDlgItem(hDlg, IDC_CBO_AUTOLOCK);
        SendMessageW(hLock, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::AutoLockOff)));
        SendMessageW(hLock, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::AutoLock5)));
        SendMessageW(hLock, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::AutoLock15)));
        SendMessageW(hLock, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(tr(lang, StrId::AutoLock30)));
        int lockIdx = 2;
        if (st->cfg->autoLockMinutes == 0) lockIdx = 0;
        else if (st->cfg->autoLockMinutes <= 5) lockIdx = 1;
        else if (st->cfg->autoLockMinutes <= 15) lockIdx = 2;
        else lockIdx = 3;
        SendMessageW(hLock, CB_SETCURSEL, lockIdx, 0);

        CheckDlgButton(hDlg, IDC_CHK_COMPRESS, st->cfg->compressLongText ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDC_CHK_PURGE_UNDO, st->cfg->purgeUndoAfterEncrypt ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDC_CHK_AUTO_DECRYPT, st->cfg->autoDecryptOnOpen ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDC_CHK_BACKUP_WARN, st->cfg->showBackupWarning ? BST_CHECKED : BST_UNCHECKED);
        return TRUE;
    }
    case WM_COMMAND: {
        if (!st) break;
        WORD id = LOWORD(wParam);
        if (id == IDOK) {
            int lSel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_LANG, CB_GETCURSEL, 0, 0));
            st->cfg->language = (lSel == 1) ? Language::English : Language::Spanish;
            int aSel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_ARGON, CB_GETCURSEL, 0, 0));
            st->cfg->argonProfile = (aSel >= 0 && aSel <= 3) ? static_cast<ArgonProfile>(aSel) : ArgonProfile::Standard;
            int lockSel = static_cast<int>(SendDlgItemMessageW(hDlg, IDC_CBO_AUTOLOCK, CB_GETCURSEL, 0, 0));
            static const uint32_t LOCK_MINS[] = { 0, 5, 15, 30 };
            st->cfg->autoLockMinutes = (lockSel >= 0 && lockSel <= 3) ? LOCK_MINS[lockSel] : 15;
            st->cfg->compressLongText = (IsDlgButtonChecked(hDlg, IDC_CHK_COMPRESS) == BST_CHECKED);
            st->cfg->purgeUndoAfterEncrypt = (IsDlgButtonChecked(hDlg, IDC_CHK_PURGE_UNDO) == BST_CHECKED);
            st->cfg->autoDecryptOnOpen = (IsDlgButtonChecked(hDlg, IDC_CHK_AUTO_DECRYPT) == BST_CHECKED);
            st->cfg->showBackupWarning = (IsDlgButtonChecked(hDlg, IDC_CHK_BACKUP_WARN) == BST_CHECKED);
            saveConfig(*st->configDir, *st->cfg);
            EndDialog(hDlg, IDOK);
            return TRUE;
        }
        if (id == IDCANCEL) {
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    }
    return FALSE;
}

} // namespace

bool showEncryptDialog(
    HINSTANCE hInst,
    HWND hParent,
    AegisConfig &cfg,
    const std::wstring &configDir,
    const std::string &plaintextUtf8,
    std::string &outArmored,
    bool &outPurgeUndo,
    SessionCredentials *outCreds
) {
    EncDecState st{};
    st.isEncrypt = true;
    st.hInst = hInst;
    st.cfg = &cfg;
    st.configDir = &configDir;
    st.inputText = plaintextUtf8;
    st.purgeUndo = cfg.purgeUndoAfterEncrypt;
    st.outCreds = outCreds;
    INT_PTR rc = DialogBoxParamW(hInst, MAKEINTRESOURCEW(IDD_ENCRYPT_DECRYPT), hParent, EncDecDlgProc, reinterpret_cast<LPARAM>(&st));
    secureWipeString(st.inputText);
    if (rc == IDOK) {
        outArmored = std::move(st.outputText);
        outPurgeUndo = st.purgeUndo;
        secureWipeString(st.outputText);
        return true;
    }
    secureWipeString(st.outputText);
    return false;
}

bool showDecryptDialog(
    HINSTANCE hInst,
    HWND hParent,
    AegisConfig &cfg,
    const std::wstring &configDir,
    const std::string &armoredText,
    std::string &outPlaintextUtf8,
    SessionCredentials *outCreds
) {
    EncDecState st{};
    st.isEncrypt = false;
    st.hInst = hInst;
    st.cfg = &cfg;
    st.configDir = &configDir;
    st.inputText = armoredText;
    st.outCreds = outCreds;
    st.envInfo = inspectArmored(armoredText);
    if (!st.envInfo.valid) {
        MessageBoxW(hParent, tr(cfg.language, StrId::ErrInvalidFormat), L"NppAegis", MB_OK | MB_ICONWARNING);
        return false;
    }
    INT_PTR rc = DialogBoxParamW(hInst, MAKEINTRESOURCEW(IDD_ENCRYPT_DECRYPT), hParent, EncDecDlgProc, reinterpret_cast<LPARAM>(&st));
    secureWipeString(st.inputText);
    if (rc == IDOK) {
        outPlaintextUtf8 = std::move(st.outputText);
        secureWipeString(st.outputText);
        return true;
    }
    secureWipeString(st.outputText);
    return false;
}

void showGeneratorDialog(
    HINSTANCE hInst,
    HWND hParent,
    AegisConfig &cfg,
    const std::wstring &configDir,
    const std::function<void(const std::string &)> &insertCallback,
    bool isPasswordPicker
) {
    GenState st{ &cfg, &configDir, &insertCallback, isPasswordPicker, {} };
    DialogBoxParamW(hInst, MAKEINTRESOURCEW(IDD_GENERATOR), hParent, GeneratorDlgProc, reinterpret_cast<LPARAM>(&st));
}

void showKeyManagerDialog(HINSTANCE hInst, HWND hParent, AegisConfig &cfg, const std::wstring &configDir) {
    KeyMgrState st{ hInst, &cfg, &configDir, L'*', {} };
    DialogBoxParamW(hInst, MAKEINTRESOURCEW(IDD_KEYMANAGER), hParent, KeyMgrDlgProc, reinterpret_cast<LPARAM>(&st));
}

void showHashDialog(
    HINSTANCE hInst,
    HWND hParent,
    const AegisConfig &cfg,
    const std::string &targetTextUtf8,
    const std::function<void(const std::string &)> &insertCallback
) {
    HashState st{ &cfg, targetTextUtf8, &insertCallback };
    DialogBoxParamW(hInst, MAKEINTRESOURCEW(IDD_HASH), hParent, HashDlgProc, reinterpret_cast<LPARAM>(&st));
}

bool showPreferencesDialog(HINSTANCE hInst, HWND hParent, AegisConfig &cfg, const std::wstring &configDir) {
    PrefState st{ &cfg, &configDir };
    return DialogBoxParamW(hInst, MAKEINTRESOURCEW(IDD_PREFERENCES), hParent, PrefDlgProc, reinterpret_cast<LPARAM>(&st)) == IDOK;
}

void clearClipboardTimer() {
    if (g_clipTimerId != 0) {
        KillTimer(nullptr, g_clipTimerId);
        g_clipTimerId = 0;
    }
}

} // namespace aegis
