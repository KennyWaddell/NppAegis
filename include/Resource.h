#pragma once

// Dialogs
#define IDD_ENCRYPT_DECRYPT     101
#define IDD_GENERATOR           102
#define IDD_KEYMANAGER          103
#define IDD_HASH                104
#define IDD_PREFERENCES         105

// Common / Encrypt-Decrypt controls
#define IDC_LBL_MODE            1001
#define IDC_CBO_MODE            1002
#define IDC_LBL_PASSWORD        1003
#define IDC_EDT_PASSWORD        1004
#define IDC_CHK_SHOW_PWD        1005
#define IDC_LBL_STRENGTH        1006
#define IDC_BAR_STRENGTH        1007
#define IDC_LBL_STRENGTH_VAL    1008
#define IDC_LBL_KEYFILE         1009
#define IDC_EDT_KEYFILE         1010
#define IDC_BTN_BROWSE_KF       1011
#define IDC_BTN_CLEAR_KF        1012
#define IDC_LBL_ARGON           1013
#define IDC_CBO_ARGON           1014
#define IDC_CHK_COMPRESS        1015
#define IDC_CHK_PURGE_UNDO      1016
#define IDC_LBL_PQ_KEY          1017
#define IDC_EDT_PQ_KEY          1018
#define IDC_BTN_BROWSE_PQ       1019
#define IDC_BTN_GEN_PWD         1020

// Generator controls
#define IDC_RAD_GEN_PWD         1101
#define IDC_RAD_GEN_PHRASE      1102
#define IDC_LBL_LEN             1103
#define IDC_EDT_LEN             1104
#define IDC_CHK_LOWER           1105
#define IDC_CHK_UPPER           1106
#define IDC_CHK_DIGITS          1107
#define IDC_CHK_SYMBOLS         1108
#define IDC_CHK_NO_AMBIG        1109
#define IDC_LBL_WORDS           1110
#define IDC_EDT_WORDS           1111
#define IDC_LBL_WORDLIST        1112
#define IDC_CBO_WORDLIST        1113
#define IDC_EDT_CUSTOM_WL       1114
#define IDC_BTN_BROWSE_WL       1115
#define IDC_LBL_SEP             1116
#define IDC_EDT_SEP             1117
#define IDC_CHK_CAPITALIZE      1118
#define IDC_CHK_APPEND_NUM      1119
#define IDC_LBL_RESULT          1120
#define IDC_EDT_RESULT          1121
#define IDC_BTN_GENERATE        1122
#define IDC_BTN_COPY            1123
#define IDC_BTN_INSERT          1124

// Key Manager controls
#define IDC_BTN_NEW_KEYPAIR     1201
#define IDC_LBL_PUBKEY          1202
#define IDC_EDT_PUBKEY          1203
#define IDC_BTN_COPY_PUB        1204
#define IDC_BTN_SAVE_PUB        1205
#define IDC_LBL_PRIVKEY         1206
#define IDC_EDT_PRIVKEY         1207
#define IDC_BTN_COPY_PRIV       1208
#define IDC_BTN_SAVE_PRIV       1209

// Hash controls
#define IDC_LBL_HASH_ALGO       1301
#define IDC_CBO_HASH_ALGO       1302
#define IDC_BTN_COMPUTE_HASH    1303
#define IDC_EDT_HASH_OUT        1304

// Preferences controls
#define IDC_LBL_LANG            1401
#define IDC_CBO_LANG            1402
#define IDC_CHK_BACKUP_WARN     1403
#define IDC_LBL_BACKUP_TIP      1404
#define IDC_CHK_AUTO_DECRYPT    1405
#define IDC_LBL_AUTOLOCK        1406
#define IDC_CBO_AUTOLOCK        1407
#define IDC_LBL_HW_LANES        1408
