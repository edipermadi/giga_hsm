#!/bin/sh
# Builds and runs the unit tests (needs g++ and OpenSSL headers). With OpenSC
# installed, also runs its PKCS#11 module against a simulated card.
set -eu
cd "$(dirname "$0")/.."
B=$(mktemp -d)
trap 'rm -rf "$B"' EXIT
SRC="src/piv_card.cpp src/secret_keys.cpp src/key_wrap.cpp src/ccid.cpp src/der_cert.cpp"
FLAGS="-std=c++14 -O1 -g -Wall -Wextra"
g++ $FLAGS -fsanitize=address,undefined -fno-sanitize-recover test/host/test_card.cpp $SRC -lcrypto -o "$B/unit" &
unit=$!
g++ $FLAGS -shared -fPIC test/host/fake_pcsc.cpp $SRC -lcrypto -o "$B/libfakepcsc.so"
host/pkcs11/build.sh "$B/giga-hsm-pkcs11.so" &
module=$!
g++ -std=c++17 -O1 -Wall -Wextra test/module_check.cpp -lcrypto -ldl -o "$B/module_check"
wait $module
wait $unit
"$B/unit"
export GIGA_HSM_PCSC_LIB="$B/libfakepcsc.so"
GIGA_HSM_STATE="$B/secrets.bin" "$B/module_check" "$B/giga-hsm-pkcs11.so" 123456
GIGA_HSM_STATE="$B/denied.bin" GIGA_HSM_DENY=1 "$B/module_check" "$B/giga-hsm-pkcs11.so" 123456 deny

if command -v "${PKCS11_TOOL:-pkcs11-tool}" >/dev/null; then
    echo "app default { reader_driver pcsc { provider_library = $B/libfakepcsc.so; } framework pkcs15 { use_file_caching = no; } }" >"$B/opensc.conf"
    export OPENSC_CONF="$B/opensc.conf" GIGA_HSM_STATE="$B/state.bin"
    PIN=123456 test/pkcs11_check.sh
    head -c 32 /dev/urandom >"$B/digest"
    if GIGA_HSM_DENY=1 "${PKCS11_TOOL:-pkcs11-tool}" --module "${MODULE:-opensc-pkcs11.so}" -l -p 123456 \
        -s -m ECDSA --id 01 -i "$B/digest" -o "$B/sig" >/dev/null 2>&1; then
        echo "FAILED: signed although the user denied it"
        exit 1
    fi
    echo "denied signature is refused: ok"
else
    echo "pkcs11-tool not found: skipped the OpenSC test"
fi
