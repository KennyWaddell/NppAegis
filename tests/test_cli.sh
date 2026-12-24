#!/bin/sh
set -eu

BIN="${1:-./build/aegis}"
TMPDIR="build/cli_test_tmp"
rm -rf "$TMPDIR"
mkdir -p "$TMPDIR"

cleanup() {
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

files_equal() {
    if command -v cmp >/dev/null 2>&1; then
        command cmp -s "$1" "$2"
    else
        [ "$(sha256sum "$1" | awk '{print $1}')" = "$(sha256sum "$2" | awk '{print $1}')" ]
    fi
}

pass() {
    printf "[PASS] %s\n" "$1"
}

fail() {
    printf "[FAIL] %s\n" "$1" >&2
    exit 1
}

# 1. Version & Help (bilingual EN/ES)
"$BIN" --version | grep -q "aegis-cli" || fail "version output"
"$BIN" --lang es --help | grep -q "ML-KEM-1024" || fail "help output ES"
"$BIN" --lang en --help | grep -q "Post-Quantum" || fail "help output EN"
pass "version and bilingual help"

# 2. Generators
PWD_OUT=$("$BIN" gen --pwd --len 24 --no-ambig)
[ "${#PWD_OUT}" -eq 24 ] || fail "gen pwd length"
DICE_ES=$("$BIN" gen --diceware --es --words 5)
[ -n "$DICE_ES" ] || fail "gen diceware es"
DICE_EN=$("$BIN" gen --diceware --en --words 4 --cap --num)
[ -n "$DICE_EN" ] || fail "gen diceware en"
pass "password and diceware generators"

# 3. Streaming Hash KATs
EMPTY_B2B=$(printf "" | "$BIN" hash - --algo blake2b-512 | awk '{print $1}')
[ "$EMPTY_B2B" = "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce" ] || fail "blake2b-512 empty KAT"
ABC_SHA3=$(printf "abc" | "$BIN" hash - --algo sha3-256 | awk '{print $1}')
[ "$ABC_SHA3" = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" ] || fail "sha3-256 abc KAT"
pass "streaming hash KATs"

# 4. Binary Password Encrypt / Inspect / Decrypt / Wrong Password / Overwrite Guard
printf "Hola Aegis CLI binario!\nLinea 2 con UTF-8.\n" > "$TMPDIR/secret.txt"
printf "MiClaveSegura#2026!\n" | "$BIN" enc "$TMPDIR/secret.txt" -p fast --keep --password-stdin
[ -f "$TMPDIR/secret.txt.aegis" ] || fail "binary output missing"

"$BIN" --lang es inspect "$TMPDIR/secret.txt.aegis" | grep -q "Binario" || fail "inspect binary ES"
"$BIN" --lang en inspect "$TMPDIR/secret.txt.aegis" | grep -q "Binary" || fail "inspect binary EN"

# Overwrite guard check
set +e
printf "MiClaveSegura#2026!\n" | "$BIN" dec "$TMPDIR/secret.txt.aegis" -o "$TMPDIR/secret.txt" --password-stdin 2>/dev/null
RC=$?
set -e
[ "$RC" -eq 1 ] || fail "overwrite guard should fail without -f"

printf "MiClaveSegura#2026!\n" | "$BIN" dec "$TMPDIR/secret.txt.aegis" -o "$TMPDIR/dec.txt" --password-stdin
files_equal "$TMPDIR/secret.txt" "$TMPDIR/dec.txt" || fail "binary roundtrip mismatch"

# Wrong password must return exit code 2
set +e
printf "ClaveIncorrecta!\n" | "$BIN" dec "$TMPDIR/secret.txt.aegis" --stdout --password-stdin >/dev/null 2>&1
RC=$?
set -e
[ "$RC" -eq 2 ] || fail "wrong password must exit 2 (got $RC)"
pass "binary password roundtrip, inspect, overwrite guard, exit code 2"

# 5. Armored Encrypt / Inspect / Decrypt
printf "Texto largo repetido AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" > "$TMPDIR/long.txt"
printf "MiClaveArmor#2026!\n" | "$BIN" enc "$TMPDIR/long.txt" -o "$TMPDIR/long.armor.txt" --armor --compress -p fast --keep --password-stdin
grep -q "BEGIN NPPAEGIS ENCRYPTED" "$TMPDIR/long.armor.txt" || fail "armor header missing"
"$BIN" --lang es inspect "$TMPDIR/long.armor.txt" | grep -q "ASCII Armor" || fail "inspect armor"
printf "MiClaveArmor#2026!\n" | "$BIN" dec "$TMPDIR/long.armor.txt" -o "$TMPDIR/long.dec.txt" --password-stdin
files_equal "$TMPDIR/long.txt" "$TMPDIR/long.dec.txt" || fail "armor roundtrip mismatch"
pass "armored roundtrip"

# 6. Keyfile support (-k)
printf "keyfile-entropy-0123456789ABCDEF" > "$TMPDIR/my.kf"
printf "ClaveConKeyfile#2026!\n" | "$BIN" enc "$TMPDIR/secret.txt" -o "$TMPDIR/kf.aegis" -k "$TMPDIR/my.kf" -p fast --keep --password-stdin
set +e
printf "ClaveConKeyfile#2026!\n" | "$BIN" dec "$TMPDIR/kf.aegis" --stdout --password-stdin >/dev/null 2>&1
RC=$?
set -e
[ "$RC" -eq 2 ] || fail "missing keyfile should exit 2 (got $RC)"
printf "ClaveConKeyfile#2026!\n" | "$BIN" dec "$TMPDIR/kf.aegis" -k "$TMPDIR/my.kf" -o "$TMPDIR/kf.dec.txt" --password-stdin
files_equal "$TMPDIR/secret.txt" "$TMPDIR/kf.dec.txt" || fail "keyfile roundtrip mismatch"
pass "keyfile binding"

# 7. Hybrid PQ Keygen + Encrypt (binary & armor) + Decrypt
printf "ClavePrivadaPQ#2026!\n" | "$BIN" keygen -o "$TMPDIR/alice" -p fast --password-stdin
[ -f "$TMPDIR/alice.pub" ] && [ -f "$TMPDIR/alice.key" ] || fail "keygen files missing"

"$BIN" enc "$TMPDIR/secret.txt" --pub "$TMPDIR/alice.pub" -o "$TMPDIR/pq.aegis" --keep
"$BIN" inspect "$TMPDIR/pq.aegis" | grep -q "ML-KEM-1024" || fail "inspect hybrid"
printf "ClavePrivadaPQ#2026!\n" | "$BIN" dec "$TMPDIR/pq.aegis" --priv "$TMPDIR/alice.key" -o "$TMPDIR/pq.dec.txt" --password-stdin
files_equal "$TMPDIR/secret.txt" "$TMPDIR/pq.dec.txt" || fail "hybrid binary roundtrip mismatch"

"$BIN" enc "$TMPDIR/secret.txt" --pub "$TMPDIR/alice.pub" --armor -o "$TMPDIR/pq.armor.txt" --keep
printf "ClavePrivadaPQ#2026!\n" | "$BIN" dec "$TMPDIR/pq.armor.txt" --priv "$TMPDIR/alice.key" -o "$TMPDIR/pq.armor.dec.txt" --password-stdin
files_equal "$TMPDIR/secret.txt" "$TMPDIR/pq.armor.dec.txt" || fail "hybrid armor roundtrip mismatch"
pass "hybrid ML-KEM-1024 + X25519 keygen and roundtrip"

# 8. --shred removes original
cp "$TMPDIR/secret.txt" "$TMPDIR/toshred.txt"
printf "ClaveShred#2026!\n" | "$BIN" enc "$TMPDIR/toshred.txt" -p fast --shred --password-stdin
[ ! -f "$TMPDIR/toshred.txt" ] || fail "--shred did not delete original"
[ -f "$TMPDIR/toshred.txt.aegis" ] || fail "--shred output missing"
pass "--shred deletes original after verified encryption"

# 9. Edge cases: 0-byte file, paths with spaces, negative flags
: > "$TMPDIR/empty.txt"
printf "EmptyPass#2026!\n" | "$BIN" enc "$TMPDIR/empty.txt" -p fast --keep --password-stdin
printf "EmptyPass#2026!\n" | "$BIN" dec "$TMPDIR/empty.txt.aegis" -o "$TMPDIR/empty.dec.txt" --password-stdin
files_equal "$TMPDIR/empty.txt" "$TMPDIR/empty.dec.txt" || fail "0-byte roundtrip mismatch"

printf "texto con espacios\n" > "$TMPDIR/mi archivo con espacios.txt"
printf "SpacePass#2026!\n" | "$BIN" enc "$TMPDIR/mi archivo con espacios.txt" -p fast --keep --password-stdin
printf "SpacePass#2026!\n" | "$BIN" dec "$TMPDIR/mi archivo con espacios.txt.aegis" -o "$TMPDIR/mi descifrado.txt" --password-stdin
files_equal "$TMPDIR/mi archivo con espacios.txt" "$TMPDIR/mi descifrado.txt" || fail "space path roundtrip mismatch"

expect_fail() {
    set +e
    "$@" >/dev/null 2>&1
    RC=$?
    set -e
    [ "$RC" -ne 0 ] || fail "expected failure for: $*"
}

expect_fail "$BIN" --lang fr --help
expect_fail "$BIN" enc "$TMPDIR/secret.txt" -o
expect_fail "$BIN" enc "$TMPDIR/secret.txt" --shred --keep
expect_fail "$BIN" enc "$TMPDIR/secret.txt" --pub "$TMPDIR/alice.pub" -k "$TMPDIR/my.kf"
expect_fail "$BIN" --lang fr --help
expect_fail "$BIN" enc "$TMPDIR/secret.txt" -o "$TMPDIR/secret.txt" -f --shred
expect_fail "$BIN" gen --len abc
expect_fail "$BIN" inspect "$TMPDIR/secret.txt.aegis" extra_arg
printf "OtroPass#2026!\n" | "$BIN" keygen -o "$TMPDIR/alice" --password-stdin >/dev/null 2>&1 && fail "keygen should refuse overwrite without -f" || true

# Check all 4 hash algorithms run cleanly
for ALG in blake2b-256 blake2b-512 sha3-256 sha3-512; do
    printf "abc" | "$BIN" hash - --algo "$ALG" | grep -q "  -$" || fail "hash failed for $ALG"
done

# On POSIX (Linux), verify .key permission bits are 0600 (rw-------)
if [ "$(uname -s 2>/dev/null || echo Windows)" = "Linux" ]; then
    PERM=$(stat -c "%a" "$TMPDIR/alice.key")
    [ "$PERM" = "600" ] || fail "private key permissions should be 600, got $PERM"
fi
pass "edge cases, space paths, negative flags & strict validation"

printf "\nAll aegis-cli tests passed.\n"
