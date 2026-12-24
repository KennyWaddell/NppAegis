#include "AegisLang.h"

#include <windows.h>

namespace aegis {
namespace {

struct LangEntry {
    const wchar_t *es;
    const wchar_t *en;
};

constexpr LangEntry TABLE[] = {
    // Menu items
    { L"Cifrar...",                     L"Encrypt..." },
    { L"Descifrar...",                  L"Decrypt..." },
    { L"Bloquear ahora",                L"Lock now" },
    { L"Generador aleatorio...",        L"Random generator..." },
    { L"Llaves poscu\u00e1nticas...",   L"Post-quantum keys..." },
    { L"Hash (BLAKE2b / SHA-3)...",     L"Hash (BLAKE2b / SHA-3)..." },
    { L"Preferencias...",               L"Preferences..." },
    { L"Acerca de NppAegis...",         L"About NppAegis..." },

    // Common buttons / labels
    { L"Aceptar",                       L"OK" },
    { L"Cancelar",                      L"Cancel" },
    { L"Cerrar",                        L"Close" },
    { L"Examinar...",                   L"Browse..." },
    { L"Copiar",                        L"Copy" },
    { L"Copiado (30s)",                 L"Copied (30s)" },
    { L"Insertar en editor",            L"Insert into editor" },
    { L"Generar",                       L"Generate" },
    { L"Generar...",                    L"Generate..." },
    { L"Limpiar",                       L"Clear" },
    { L"Idioma / Language:",            L"Language / Idioma:" },

    // Encrypt / Decrypt dialog
    { L"NppAegis \u2014 Cifrar",        L"NppAegis \u2014 Encrypt" },
    { L"NppAegis \u2014 Descifrar",     L"NppAegis \u2014 Decrypt" },
    { L"Modo:",                         L"Mode:" },
    { L"Contrase\u00f1a",               L"Password" },
    { L"H\u00edbrido Poscu\u00e1ntico (ML-KEM-1024 + X25519)", L"Post-Quantum Hybrid (ML-KEM-1024 + X25519)" },
    { L"Contrase\u00f1a:",              L"Password:" },
    { L"Mostrar",                       L"Show" },
    { L"Fuerza:",                       L"Strength:" },
    { L"D\u00e9bil",                    L"Weak" },
    { L"Media",                         L"Medium" },
    { L"Fuerte",                        L"Strong" },
    { L"Keyfile (opcional):",           L"Keyfile (optional):" },
    { L"Keyfile (requerido por este bloque):", L"Keyfile (required by this block):" },
    { L"Perfil Argon2id:",              L"Argon2id profile:" },
    { L"R\u00e1pido (16 MiB)",          L"Fast (16 MiB)" },
    { L"Est\u00e1ndar (64 MiB)",        L"Standard (64 MiB)" },
    { L"Paranoico (128 MiB)",           L"Paranoid (128 MiB)" },
    { L"Ultra (256 MiB)",               L"Ultra (256 MiB)" },
    { L"Comprimir texto largo (>= 5 MiB)", L"Compress long text (>= 5 MiB)" },
    { L"Purgar historial Undo al cifrar", L"Purge Undo history after encrypt" },
    { L"Llave p\u00fablica del destinatario:", L"Recipient public key:" },
    { L"Llave privada cifrada:",        L"Encrypted private key:" },

    // Generator dialog
    { L"NppAegis \u2014 Generador CSPRNG", L"NppAegis \u2014 CSPRNG Generator" },
    { L"Contrase\u00f1a aleatoria",     L"Random password" },
    { L"Frase Diceware",                L"Diceware passphrase" },
    { L"Longitud:",                     L"Length:" },
    { L"Min\u00fasculas (a-z)",         L"Lowercase (a-z)" },
    { L"May\u00fasculas (A-Z)",         L"Uppercase (A-Z)" },
    { L"D\u00edgitos (0-9)",            L"Digits (0-9)" },
    { L"S\u00edmbolos (!@#...)",        L"Symbols (!@#...)" },
    { L"Evitar ambiguos (0OIl1)",       L"Exclude ambiguous (0OIl1)" },
    { L"Palabras:",                     L"Words:" },
    { L"Diccionario:",                  L"Wordlist:" },
    { L"Espa\u00f1ol (integrado)",      L"Spanish (built-in)" },
    { L"Ingl\u00e9s (integrado)",       L"English (built-in)" },
    { L"Archivo personalizado (.txt)",  L"Custom file (.txt)" },
    { L"Separador:",                    L"Separator:" },
    { L"Capitalizar palabras",          L"Capitalize words" },
    { L"Agregar n\u00famero al final",  L"Append number at end" },
    { L"Resultado:",                    L"Result:" },

    // Key Manager
    { L"NppAegis \u2014 Llaves H\u00edbridas Poscu\u00e1nticas", L"NppAegis \u2014 Post-Quantum Hybrid Keys" },
    { L"Generar nuevo par de llaves (ML-KEM-1024 + X25519)", L"Generate new keypair (ML-KEM-1024 + X25519)" },
    { L"Llave p\u00fablica (compartir):", L"Public key (shareable):" },
    { L"Llave privada cifrada (proteger con contrase\u00f1a):", L"Encrypted private key (password-protected):" },
    { L"Guardar p\u00fablica...",       L"Save public..." },
    { L"Guardar privada...",            L"Save private..." },

    // Hash
    { L"NppAegis \u2014 Hash Criptogr\u00e1fico", L"NppAegis \u2014 Cryptographic Hash" },
    { L"Algoritmo:",                    L"Algorithm:" },
    { L"Calcular Hash",                 L"Compute Hash" },

    // Preferences
    { L"NppAegis \u2014 Preferencias",  L"NppAegis \u2014 Preferences" },
    { L"Auto-bloquear tras:",           L"Auto-lock after:" },
    { L"Desactivado",                   L"Disabled" },
    { L"5 minutos",                     L"5 minutes" },
    { L"15 minutos",                    L"15 minutes" },
    { L"30 minutos",                    L"30 minutes" },
    { L"Pedir descifrado autom\u00e1ticamente al abrir archivos cifrados", L"Auto-prompt decrypt when opening encrypted files" },
    { L"Mostrar aviso de seguridad sobre respaldo peri\u00f3dico de Notepad++", L"Show Notepad++ periodic backup security warning" },
    { L"Consejo de seguridad: Notepad++ guarda borradores sin cifrar si 'Instant\u00e1nea de sesi\u00f3n y respaldo peri\u00f3dico' est\u00e1 activo en Configuraci\u00f3n -> Preferencias -> Respaldo.",
      L"Security tip: Notepad++ saves unencrypted drafts if 'Session snapshot and periodic backup' is enabled in Settings -> Preferences -> Backup." },
    { L"Hardware detectado: %u carril(es) Argon2id",
      L"Detected hardware: %u Argon2id lane(s)" },

    // About
    { L"Acerca de NppAegis",            L"About NppAegis" },
    { L"NppAegis 1.2.0 (x64)\r\n"
      L"Cifrado poscu\u00e1ntico moderno para Notepad++\r\n\r\n"
      L"Criptograf\u00eda: Argon2id + XChaCha20-Poly1305 + ML-KEM-1024 (FIPS 203) + X25519 + BLAKE2b + SHA-3\r\n"
      L"Generador CSPRNG: Windows BCryptGenRandom\r\n\r\n"
      L"Creado por: Kenny Waddell\r\n"
      L"GitHub: https://github.com/KennyWaddell",
      L"NppAegis 1.2.0 (x64)\r\n"
      L"Modern post-quantum encryption for Notepad++\r\n\r\n"
      L"Cryptography: Argon2id + XChaCha20-Poly1305 + ML-KEM-1024 (FIPS 203) + X25519 + BLAKE2b + SHA-3\r\n"
      L"CSPRNG Generator: Windows BCryptGenRandom\r\n\r\n"
      L"Created by: Kenny Waddell\r\n"
      L"GitHub: https://github.com/KennyWaddell" },

    // Status / Errors
    { L"No hay texto seleccionado ni contenido en el documento.", L"There is no selected text or content in the document." },
    { L"Ingresa una contrase\u00f1a.",   L"Please enter a password." },
    { L"Error de autenticaci\u00f3n: contrase\u00f1a, keyfile o llave incorrectos, o el bloque fue alterado.",
      L"Authentication failed: wrong password, keyfile, or key, or the block was tampered with." },
    { L"El texto no contiene un bloque NPPAEGIS v\u00e1lido.", L"The text does not contain a valid NPPAEGIS block." },
    { L"Llave p\u00fablica o privada inv\u00e1lida.", L"Invalid public or private key." },
    { L"No se pudo leer el archivo keyfile.", L"Could not read the keyfile." },
    { L"No se pudo guardar el archivo en el disco.", L"Could not write the file to disk." },
    { L"No se pudo cargar el diccionario personalizado (m\u00ednimo 2 palabras).", L"Could not load custom wordlist (minimum 2 words)." },
    { L"Selecciona al menos un tipo de car\u00e1cter.", L"Select at least one character type." },
    { L"Esta pesta\u00f1a no tiene una sesi\u00f3n activa; usa Cifrar...", L"This tab has no active session; use Encrypt..." },
    { L"La contrase\u00f1a ingresada es D\u00c9BIL (Rojo).\r\n\u00bfSeguro que deseas usarla?", L"The entered password is WEAK (Red).\r\nAre you sure you want to use it?" },
    { L"Ocurri\u00f3 un error inesperado.", L"An unexpected error occurred." },
    { L"Aviso de privacidad:\r\nNotepad++ tiene una opci\u00f3n llamada 'Instant\u00e1nea de sesi\u00f3n y respaldo peri\u00f3dico' que guarda texto plano temporal en el disco.\r\nSi manejas datos sensibles, te recomendamos desactivarla en:\r\nConfiguraci\u00f3n -> Preferencias -> Respaldo.",
      L"Privacy notice:\r\nNotepad++ has a feature called 'Session snapshot and periodic backup' that writes temporary plaintext to disk.\r\nIf you handle sensitive data, we recommend disabling it in:\r\nSettings -> Preferences -> Backup." },
    { L"Este archivo fue desbloqueado con NppAegis.\r\n\r\n\u00bfQuieres cifrar los nuevos datos antes de guardar?\r\nA partir de ahora, al pulsar Ctrl+S en un archivo desbloqueado, se cifrar\u00e1 autom\u00e1ticamente con la misma contrase\u00f1a y keyfile antes de escribirlo en el disco.\r\n\r\n(Este aviso aparece una sola vez).",
      L"This file was unlocked with NppAegis.\r\n\r\nDo you want to encrypt the new data before saving?\r\nFrom now on, when pressing Ctrl+S on an unlocked file, it will automatically re-encrypt with the same password and keyfile before writing to disk.\r\n\r\n(This notice appears only once)." },
    { L"Par de llaves poscu\u00e1nticas generado correctamente.", L"Post-quantum keypair generated successfully." },
    { L"Este bloque cifrado requiere el mismo Keyfile usado al cifrar.", L"This encrypted block requires the same Keyfile used during encryption." }
};

static_assert(sizeof(TABLE) / sizeof(TABLE[0]) == static_cast<size_t>(StrId::Count),
              "AegisLang TABLE size mismatch with StrId enum");

} // namespace

Language detectSystemLanguage() {
    LANGID lid = GetUserDefaultUILanguage();
    if (PRIMARYLANGID(lid) == LANG_SPANISH) {
        return Language::Spanish;
    }
    return Language::English;
}

const wchar_t *tr(Language lang, StrId id) {
    size_t idx = static_cast<size_t>(id);
    if (idx >= static_cast<size_t>(StrId::Count)) {
        return L"";
    }
    return (lang == Language::Spanish) ? TABLE[idx].es : TABLE[idx].en;
}

} // namespace aegis
