#!/bin/sh
# Builds and runs the unit tests (needs g++ and OpenSSL headers). With OpenSC
# installed, also runs its PKCS#11 module against a simulated card.
set -eu
cd "$(dirname "$0")/.."
B=$(mktemp -d)
trap 'rm -rf "$B"' EXIT
SRC="src/piv_card.cpp src/ccid.cpp src/der_cert.cpp"
FLAGS="-std=c++14 -O1 -g -Wall -Wextra"
g++ $FLAGS -fsanitize=address,undefined -fno-sanitize-recover test/host/test_card.cpp $SRC -lcrypto -o "$B/unit" &
unit=$!
g++ $FLAGS -shared -fPIC test/host/fake_pcsc.cpp $SRC -lcrypto -o "$B/libfakepcsc.so"
wait $unit
"$B/unit"

if command -v "${PKCS11_TOOL:-pkcs11-tool}" >/dev/null; then
    echo "app default { reader_driver pcsc { provider_library = $B/libfakepcsc.so; } framework pkcs15 { use_file_caching = no; } }" >"$B/opensc.conf"
    OPENSC_CONF="$B/opensc.conf" GIGA_HSM_STATE="$B/state.bin" PIN=123456 test/pkcs11_check.sh
else
    echo "pkcs11-tool not found: skipped the OpenSC test"
fi
