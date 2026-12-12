#pragma once

#include <cstdint>

namespace aegis {

enum class Language : uint8_t {
    Spanish = 0,
    English = 1
};

enum class StrId : uint16_t {
    // Menu items
    MenuEncrypt = 0,
    MenuDecrypt,
    MenuLockNow,
    MenuGenerator,
    MenuKeyManager,
    MenuHash,
    MenuPreferences,
    MenuAbout,

    // Common buttons / labels
    BtnOk,
    BtnCancel,
    BtnClose,
    BtnBrowse,
    BtnCopy,
    BtnInsert,
    BtnGenerate,
    BtnGenInline,
    BtnClear,
    LblLanguage,

    // Encrypt / Decrypt dialog
    TitleEncrypt,
    TitleDecrypt,
    LblMode,
    ModePassword,
    ModeHybridPQ,
    LblPassword,
    ChkShowPassword,
    LblStrength,
    StrengthWeak,
    StrengthMedium,
    StrengthStrong,
    LblKeyfileOptional,
    LblKeyfileRequired,
    LblArgonProfile,
    ProfileFast,
    ProfileStandard,
    ProfileParanoid,
    ProfileUltra,
    ChkCompressLong,
    ChkPurgeUndo,
    LblRecipientPubKey,
    LblPrivateKey,

    // Generator dialog
    TitleGenerator,
    TabPassword,
    TabPassphrase,
    LblLength,
    ChkLower,
    ChkUpper,
    ChkDigits,
    ChkSymbols,
    ChkExcludeAmbiguous,
    LblWordCount,
    LblWordlist,
    WordlistES,
    WordlistEN,
    WordlistCustom,
    LblSeparator,
    ChkCapitalize,
    ChkAppendNumber,
    LblResult,

    // Key Manager dialog
    TitleKeyManager,
    BtnNewKeypair,
    LblPublicKey,
    LblPrivateKeyEnc,
    BtnSavePub,
    BtnSavePriv,
    BtnLoadPriv,

    // Hash dialog
    TitleHash,
    LblAlgorithm,
    BtnComputeHash,

    // Preferences & Security Warning
    TitlePreferences,
    LblAutoLock,
    AutoLockOff,
    AutoLock5,
    AutoLock15,
    AutoLock30,
    ChkAutoDecryptOnOpen,
    ChkShowBackupWarn,
    LblBackupTip,

    // About
    TitleAbout,
    AboutBody,

    // Status / Errors
    ErrNoText,
    ErrEmptyPassword,
    ErrAuthFailed,
    ErrInvalidFormat,
    ErrInvalidKey,
    ErrKeyfileRead,
    ErrWordlistLoad,
    ErrNoCharset,
    ErrNotUnlocked,
    WarnWeakPassword,
    ErrGeneric,
    MsgBackupWarning,
    MsgSaveEncryptNotice,
    MsgCopied,
    MsgKeypairReady,
    MsgNeedKeyfileHint,

    Count
};

Language detectSystemLanguage();
const wchar_t *tr(Language lang, StrId id);

} // namespace aegis
