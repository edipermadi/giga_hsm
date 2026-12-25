#!/bin/sh
# Exercises the card through OpenSC's PKCS#11 module: listing, signing, ECDH
# and wrong-PIN handling. The one wrong PIN is followed by a correct one, so
# the retry counter ends up full again.
#   PIN=123456 test/pkcs11_check.sh
# On the board, tap Approve each time the display asks (8 times).
# MODULE and PKCS11_TOOL override the OpenSC files used.
set -eu
PIN=${PIN:-123456}
TOOL=${PKCS11_TOOL:-pkcs11-tool}
MODULE=${MODULE:-opensc-pkcs11.so}
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
p11() { timeout 45 "$TOOL" --module "$MODULE" --token-label "$LABEL" "$@"; }
step() { printf '%-44s' "$1"; }

LABEL=$(timeout 30 "$TOOL" --module "$MODULE" -L | sed -n 's/.*token label *: *\(Giga HSM [0-9A-F]*\).*/\1/p' | head -n 1)
[ -n "$LABEL" ] || { echo "no Giga HSM token found"; exit 1; }
echo "token: $LABEL"
[ -n "${OPENSC_CONF:-}" ] || echo "Tap Approve on the display when asked (8 times)."

head -c 1000 /dev/urandom >"$D/msg"
openssl dgst -sha256 -binary "$D/msg" >"$D/digest"
for id in 01 02 03 05 06 07; do
    p11 -r -y cert --id $id -o "$D/$id.der" >/dev/null 2>&1
    openssl x509 -inform DER -in "$D/$id.der" -pubkey -noout >"$D/$id.pub"
done
for id in 01 02 05; do
    step "sign with key $id, verify with OpenSSL"
    p11 -l -p "$PIN" -s -m ECDSA --id $id --signature-format openssl \
        -i "$D/digest" -o "$D/$id.sig" >"$D/log" 2>&1 || { echo FAILED; cat "$D/log"; exit 1; }
    openssl dgst -sha256 -verify "$D/$id.pub" -signature "$D/$id.sig" "$D/msg" >/dev/null && echo ok
done

step "RSA sign with key 06, verify with OpenSSL"
p11 -l -p "$PIN" -s -m SHA256-RSA-PKCS --id 06 -i "$D/msg" -o "$D/06.sig" >"$D/log" 2>&1 ||
    { echo FAILED; cat "$D/log"; exit 1; }
openssl dgst -sha256 -verify "$D/06.pub" -signature "$D/06.sig" "$D/msg" >/dev/null && echo ok
step "RSA decrypt with key 06"
openssl pkeyutl -encrypt -pubin -inkey "$D/06.pub" -in "$D/digest" -out "$D/enc"
p11 -l -p "$PIN" --decrypt -m RSA-PKCS --id 06 -i "$D/enc" -o "$D/dec" >"$D/log" 2>&1 ||
    { echo FAILED; cat "$D/log"; exit 1; }
cmp "$D/dec" "$D/digest" && echo ok

for pair in 03:prime256v1 07:secp384r1; do
id=${pair%:*}
step "ECDH with key $id, compare with OpenSSL"
openssl ecparam -name "${pair#*:}" -genkey -noout -out "$D/peer.pem"
openssl pkey -in "$D/peer.pem" -pubout -outform DER -out "$D/peer.der"
p11 -l -p "$PIN" --derive -m ECDH1-DERIVE --id $id -i "$D/peer.der" -o "$D/z1" >"$D/log" 2>&1 ||
    { echo FAILED; cat "$D/log"; exit 1; }
openssl pkeyutl -derive -inkey "$D/peer.pem" -peerkey "$D/$id.pub" -out "$D/z2"
cmp "$D/z1" "$D/z2" && echo ok
done

step "wrong PIN is refused"
WRONG=00000000
if p11 -l -p "$WRONG" -s -m ECDSA --id 01 -i "$D/digest" -o "$D/x" >"$D/log" 2>&1; then
    echo FAILED; exit 1
fi
grep -q CKR_PIN_INCORRECT "$D/log" && echo ok
step "correct PIN still works"
p11 -l -p "$PIN" -s -m ECDSA --id 01 -i "$D/digest" -o "$D/x" >/dev/null 2>&1 && echo ok
echo "all passed"
