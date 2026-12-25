#!/bin/sh
# Builds and runs the unit tests (needs g++ and OpenSSL headers). With OpenSC
# installed, also runs its PKCS#11 module against a simulated card. Everything is
# tested with plain and with encrypted storage.
set -eu
cd "$(dirname "$0")/.."
B=$(mktemp -d)
trap 'rm -rf "$B"' EXIT
SRC="src/piv_card.cpp src/secret_keys.cpp src/key_wrap.cpp src/ccid.cpp src/der_cert.cpp src/key_vault.cpp src/atecc.cpp src/flash_store.cpp"
FLAGS="-std=c++14 -faligned-new -O1 -g -Wall -Wextra"
CHECKED="-fsanitize=address,undefined -fno-sanitize-recover"

# Runs a command in the background. finish waits for all of them, then shows their
# output and stops if any failed.
N=0
start() {
    N=$((N + 1))
    ( # not with &&, which would turn off set -e inside functions
        "$@"
        echo ok >"$B/ok.$N"
    ) >"$B/out.$N" 2>&1 &
}
finish() {
    wait
    failed=0
    i=0
    while [ $i -lt $N ]; do
        i=$((i + 1))
        cat "$B/out.$i"
        [ -f "$B/ok.$i" ] || { echo "FAILED (part $i)"; failed=1; }
        rm -f "$B/out.$i" "$B/ok.$i"
    done
    N=0
    [ $failed = 0 ] || exit 1
}

start g++ $FLAGS $CHECKED test/host/test_card.cpp $SRC -lcrypto -o "$B/unit"
start g++ $FLAGS $CHECKED test/host/test_storage.cpp $SRC -lcrypto -o "$B/storage"
start g++ $FLAGS -shared -fPIC test/host/fake_pcsc.cpp $SRC -lcrypto -o "$B/libfakepcsc.so"
start host/pkcs11/build.sh "$B/giga-hsm-pkcs11.so"
start g++ -std=c++17 -O1 -Wall -Wextra test/module_check.cpp -lcrypto -ldl -o "$B/module_check"
finish

export GIGA_HSM_PCSC_LIB="$B/libfakepcsc.so"
TOOL=${PKCS11_TOOL:-pkcs11-tool}
opensc_check() { # name
    export GIGA_HSM_STATE="$B/$1.opensc"
    PIN=123456 test/pkcs11_check.sh
    head -c 32 /dev/urandom >"$B/$1.digest"
    if GIGA_HSM_DENY=1 "$TOOL" --module "${MODULE:-opensc-pkcs11.so}" -l -p 123456 \
        -s -m ECDSA --id 01 -i "$B/$1.digest" -o "$B/$1.sig" >/dev/null 2>&1; then
        echo "FAILED: signed although the user denied it"
        return 1
    fi
    echo "denied signature is refused: ok"
}
module_runs() { # name
    GIGA_HSM_STATE="$B/$1.secrets" "$B/module_check" "$B/giga-hsm-pkcs11.so" 123456
    GIGA_HSM_STATE="$B/$1.denied" GIGA_HSM_DENY=1 "$B/module_check" "$B/giga-hsm-pkcs11.so" 123456 deny
}
part() { # name, function
    sh_name=$1
    [ "$sh_name" = plain ] || export GIGA_HSM_SEALED=1
    echo "== $2, $sh_name storage"
    "$2" "$sh_name"
}

start "$B/unit"
start "$B/unit" sealed
start "$B/storage" chip
start "$B/storage" cuts 1
start "$B/storage" cuts 2
start "$B/storage" journal 1
finish
for name in plain encrypted; do start part $name module_runs; done
if command -v "$TOOL" >/dev/null; then
    echo "app default { reader_driver pcsc { provider_library = $B/libfakepcsc.so; } framework pkcs15 { use_file_caching = no; } }" >"$B/opensc.conf"
    export OPENSC_CONF="$B/opensc.conf"
    for name in plain encrypted; do start part $name opensc_check; done
else
    echo "pkcs11-tool not found: skipped the OpenSC test"
fi
finish
echo "all host tests passed"
