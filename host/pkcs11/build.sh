#!/bin/sh
# Builds the PKCS#11 module for AES and HMAC keys. Needs only g++.
#   host/pkcs11/build.sh [output file]     default: build/giga-hsm-pkcs11.so
set -eu
cd "$(dirname "$0")/../.."
OUT=${1:-build/giga-hsm-pkcs11.so}
mkdir -p "$(dirname "$OUT")"
g++ -std=c++17 -O2 -Wall -Wextra ${EXTRA_FLAGS:-} -shared -fPIC -fvisibility=hidden \
    host/pkcs11/giga_hsm_pkcs11.cpp -ldl -o "$OUT"
