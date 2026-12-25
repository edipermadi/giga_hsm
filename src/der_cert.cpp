#include "der_cert.h"

#include <string.h>

namespace hsm {
namespace {

// Writes DER back to front, so lengths are known when each header is written.
class DerWriter {
public:
    DerWriter(uint8_t *buf, size_t cap) : _buf(buf), _cap(cap), _pos(cap), _ok(true) {}

    void raw(const void *data, size_t len) {
        if (!_ok || len > _pos) {
            _ok = false;
            return;
        }
        _pos -= len;
        memcpy(_buf + _pos, data, len);
    }
    void byte(uint8_t b) { raw(&b, 1); }

    size_t mark() const { return _pos; }

    // Wraps everything written since `mark` in a tag/length header.
    void wrap(uint8_t tag, size_t mark) {
        size_t len = mark - _pos;
        if (len < 0x80) {
            byte((uint8_t)len);
        } else {
            uint8_t n = 0;
            for (size_t l = len; l; l >>= 8, n++) byte((uint8_t)l);
            byte(0x80 | n);
        }
        byte(tag);
    }

    bool ok() const { return _ok; }
    const uint8_t *data() const { return _buf + _pos; }
    size_t size() const { return _cap - _pos; }

private:
    uint8_t *_buf;
    size_t _cap;
    size_t _pos;
    bool _ok;
};

// AlgorithmIdentifier: ecdsa-with-SHA256
const uint8_t kSigAlg[] = {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
// AlgorithmIdentifier: id-ecPublicKey, prime256v1
const uint8_t kKeyAlg[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                           0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
const uint8_t kOidCommonName[] = {0x06, 0x03, 0x55, 0x04, 0x03};
const uint8_t kOidKeyUsage[] = {0x06, 0x03, 0x55, 0x1D, 0x0F};
// The board has no trusted clock: fixed start, and RFC 5280's "no expiry" end.
const char kNotBefore[] = "260101000000Z";
const char kNotAfter[] = "99991231235959Z";

void writeName(DerWriter &w, const char *cn) {
    size_t m = w.mark();
    w.raw(cn, strlen(cn));
    w.wrap(0x0C, m); // UTF8String
    w.raw(kOidCommonName, sizeof(kOidCommonName));
    w.wrap(0x30, m);
    w.wrap(0x31, m);
    w.wrap(0x30, m);
}

} // namespace

size_t buildSelfSignedCert(Crypto &crypto, const uint8_t priv[kPrivLen], const uint8_t pub[kPubLen],
                           const char *commonName, KeyUsage usage, uint8_t *out, size_t outCap) {
    uint8_t tbsBuf[400];
    DerWriter tbs(tbsBuf, sizeof(tbsBuf));
    const size_t all = tbs.mark();

    // extensions [3]: keyUsage, critical
    tbs.byte(usage.bits);
    tbs.byte(usage.unusedBits);
    tbs.wrap(0x03, all);
    tbs.wrap(0x04, all);
    const uint8_t critical[] = {0x01, 0x01, 0xFF};
    tbs.raw(critical, sizeof(critical));
    tbs.raw(kOidKeyUsage, sizeof(kOidKeyUsage));
    tbs.wrap(0x30, all);
    tbs.wrap(0x30, all);
    tbs.wrap(0xA3, all);

    // subjectPublicKeyInfo
    size_t m = tbs.mark();
    tbs.raw(pub, kPubLen);
    tbs.byte(0x00);
    tbs.wrap(0x03, m);
    tbs.raw(kKeyAlg, sizeof(kKeyAlg));
    tbs.wrap(0x30, m);

    writeName(tbs, commonName); // subject

    m = tbs.mark();
    size_t t = m;
    tbs.raw(kNotAfter, sizeof(kNotAfter) - 1);
    tbs.wrap(0x18, t);
    t = tbs.mark();
    tbs.raw(kNotBefore, sizeof(kNotBefore) - 1);
    tbs.wrap(0x17, t);
    tbs.wrap(0x30, m);

    writeName(tbs, commonName); // issuer
    tbs.raw(kSigAlg, sizeof(kSigAlg));

    uint8_t serial[16];
    if (!crypto.random(serial, sizeof(serial))) return 0;
    serial[0] = (serial[0] & 0x7F) | 0x40; // positive, minimally encoded
    m = tbs.mark();
    tbs.raw(serial, sizeof(serial));
    tbs.wrap(0x02, m);

    const uint8_t version3[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    tbs.raw(version3, sizeof(version3));
    tbs.wrap(0x30, all);
    if (!tbs.ok()) return 0;

    uint8_t digest[32], sig[kMaxSigLen];
    size_t sigLen = 0;
    if (!crypto.sha256(tbs.data(), tbs.size(), digest) ||
        !crypto.sign(priv, digest, sizeof(digest), sig, &sigLen)) {
        return 0;
    }

    DerWriter cert(out, outCap);
    const size_t end = cert.mark();
    cert.raw(sig, sigLen);
    cert.byte(0x00);
    cert.wrap(0x03, end);
    cert.raw(kSigAlg, sizeof(kSigAlg));
    cert.raw(tbs.data(), tbs.size());
    cert.wrap(0x30, end);
    if (!cert.ok()) return 0;

    const size_t len = cert.size();
    memmove(out, cert.data(), len);
    return len;
}

} // namespace hsm
