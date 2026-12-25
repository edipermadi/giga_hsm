// Unit tests for the CCID and PIV layers.
#include <openssl/x509v3.h>
#include <stdlib.h>

#include <algorithm>
#include <vector>

#include "../../src/ccid.h"
#include "../../src/key_wrap.h"
#include "host_platform.h"

using Bytes = std::vector<uint8_t>;

#define CHECK(c)                                                 \
    do {                                                         \
        checks++;                                                \
        if (!(c)) {                                              \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
            failures++;                                          \
        }                                                        \
    } while (0)
static int checks, failures;
// Whether to run on a board whose security chip is set up
static bool sealed;

struct Rig {
    HostCrypto crypto;
    MemStore store;
    HostApprover approver;
    PowerCut power;
    SimAtecc simulated{power};
    hsm::Atecc chip{simulated};
    hsm::PivCard card{crypto, store, approver, chip};
    hsm::CcidReader reader{card};

    Bytes ccid(uint8_t type, const Bytes &data = {}, uint8_t slot = 0) {
        Bytes m = {type, (uint8_t)data.size(), (uint8_t)(data.size() >> 8), 0, 0, slot, 7, 0, 0, 0};
        m.insert(m.end(), data.begin(), data.end());
        Bytes out(hsm::CcidReader::kMaxMessage);
        out.resize(reader.handle(m.data(), m.size(), out.data()));
        return out;
    }
    // Sends an APDU, follows 61xx, returns the status word.
    unsigned apdu(const Bytes &a, Bytes *resp = nullptr) {
        Bytes data, cmd = a;
        for (;;) {
            Bytes r = ccid(0x6F, cmd);
            CHECK(r.size() >= 12 && r[7] == 0);
            if (r.size() < 12) return 0;
            unsigned sw = r[r.size() - 2] << 8 | r[r.size() - 1];
            data.insert(data.end(), r.begin() + 10, r.end() - 2);
            if ((sw >> 8) != 0x61) {
                if (resp) *resp = data;
                return sw;
            }
            cmd = {0x00, 0xC0, 0x00, 0x00, (uint8_t)sw};
        }
    }
    Rig() {
        if (sealed) simulated.lockWith(0x42);
    }
    void start() {
        CHECK(card.begin());
        CHECK(card.protection() == (sealed ? hsm::PivCard::Protection::Full : hsm::PivCard::Protection::None));
        CHECK(ccid(0x62)[7] == 0);
    }
};

static Bytes cat(Bytes a, const Bytes &b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}
static Bytes str(const char *s) { return Bytes(s, s + strlen(s)); }
static Bytes pin(const char *s) {
    Bytes b = str(s);
    b.resize(8, 0xFF);
    return b;
}
static Bytes verify(const char *p) { return cat({0, 0x20, 0, 0x80, 8}, pin(p)); }
static Bytes change(uint8_t ins, uint8_t ref, const Bytes &a, const Bytes &b) {
    return cat(cat({0, ins, 0, ref, 16}, a), b);
}
static Bytes signCmd(uint8_t key, const Bytes &digest) {
    Bytes b = {0x7C, (uint8_t)(digest.size() + 4), 0x82, 0, 0x81, (uint8_t)digest.size()};
    b = cat(b, digest);
    return cat(cat({0, 0x87, 0x11, key, (uint8_t)b.size()}, b), {0});
}
static X509 *cert(Rig &r, uint8_t tag) {
    Bytes o;
    CHECK(r.apdu({0, 0xCB, 0x3F, 0xFF, 5, 0x5C, 3, 0x5F, 0xC1, tag, 0}, &o) == 0x9000);
    CHECK(o.size() > 8 && o[0] == 0x53 && o[1] == 0x82 && o[4] == 0x70 && o[5] == 0x82);
    if (o.size() < 9) return nullptr;
    size_t len = o[6] << 8 | o[7];
    CHECK((size_t)(o[2] << 8 | o[3]) == o.size() - 4 && len + 13 == o.size());
    const uint8_t *p = o.data() + 8;
    X509 *x = d2i_X509(nullptr, &p, (long)len);
    CHECK(x && p == o.data() + 8 + len);
    return x;
}

static void testCcid() {
    Rig r;
    CHECK(r.ccid(0x65)[7] == 2); // not provisioned: no card
    CHECK(r.ccid(0x62)[7] == 0x42);
    CHECK(r.card.begin());
    CHECK(r.ccid(0x65)[7] == 1);
    CHECK(r.ccid(0x6F, {0, 0xA4, 4, 0})[7] == 0x41); // APDU before power on
    Bytes atr = r.ccid(0x62);
    CHECK(atr[0] == 0x80 && atr[6] == 7 && atr[7] == 0);
    uint8_t x = 0;
    for (size_t i = 11; i < atr.size(); i++) x ^= atr[i];
    CHECK(x == 0);
    CHECK(r.ccid(0x65)[7] == 0);
    Bytes p = r.ccid(0x6C);
    CHECK(p[0] == 0x82 && p[9] == 1 && p.size() == 17);
    CHECK(r.ccid(0x6B)[7] == 0x40); // escape: unsupported
    Bytes bad = r.ccid(0x65, {}, 1);
    CHECK(bad[7] == 0x40 && bad[8] == 5);
    uint8_t lie[10] = {0x6F, 0xFF, 0xFF, 0xFF, 0xFF}, out[hsm::CcidReader::kMaxMessage];
    CHECK(r.reader.handle(lie, 10, out) == 10 && out[7] == 0x40 && out[8] == 1);
    CHECK(r.reader.handle(lie, 9, out) == 0);
    CHECK(r.ccid(0x63)[7] == 1);
}

static void testSelectAndCerts() {
    Rig r;
    r.start();
    Bytes o;
    CHECK(r.apdu({0, 0xA4, 4, 0, 9, 0xA0, 0, 0, 3, 8, 0, 0, 0x10, 0, 0}, &o) == 0x9000);
    CHECK(o.size() == 19 && o[0] == 0x61 && o[1] == 17);
    CHECK(r.apdu({0, 0xA4, 4, 0, 5, 0xA0, 0, 0, 3, 9, 0}) == 0x6A82);
    CHECK(r.apdu({0, 0xCB, 0x3F, 0xFF, 5, 0x5C, 3, 0x5F, 0xC1, 0x02, 0}, &o) == 0x9000);
    CHECK(o.size() == 61 && !memcmp(&o[31], r.store.saved.guid, 16) && o[47] == 0x35);
    CHECK(r.apdu({0, 0xCB, 0x3F, 0xFF, 5, 0x5C, 3, 0x5F, 0xC1, 0x01, 0}) == 0x6A82);
    const uint8_t tags[] = {0x05, 0x0A, 0x0B};
    const uint32_t usage[] = {X509v3_KU_DIGITAL_SIGNATURE,
                              X509v3_KU_DIGITAL_SIGNATURE | X509v3_KU_NON_REPUDIATION,
                              X509v3_KU_KEY_AGREEMENT};
    for (int i = 0; i < 3; i++) {
        X509 *x = cert(r, tags[i]);
        CHECK(X509_get_version(x) == 2);
        CHECK(X509_verify(x, X509_get0_pubkey(x)) == 1);
        CHECK(X509_get_key_usage(x) == usage[i]);
        CHECK(X509_cmp_current_time(X509_get0_notAfter(x)) > 0);
        X509_free(x);
    }
}

static void testSigning() {
    Rig r;
    r.start();
    Bytes digest(32, 0x5A), o;
    CHECK(r.apdu(signCmd(0x9A, digest)) == 0x6982);
    CHECK(r.apdu(verify("123456")) == 0x9000);
    const uint8_t keys[2][2] = {{0x9A, 0x05}, {0x9C, 0x0A}};
    for (auto &k : keys) {
        X509 *x = cert(r, k[1]);
        CHECK(r.apdu(verify("123456")) == 0x9000);
        CHECK(r.apdu(signCmd(k[0], digest), &o) == 0x9000);
        CHECK(o.size() > 4 && o[0] == 0x7C && o[2] == 0x82 && o[3] == o.size() - 4);
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(X509_get0_pubkey(x), nullptr);
        EVP_PKEY_verify_init(c);
        CHECK(EVP_PKEY_verify(c, &o[4], o.size() - 4, digest.data(), 32) == 1);
        EVP_PKEY_CTX_free(c);
        X509_free(x);
    }
    CHECK(r.apdu(signCmd(0x9C, digest)) == 0x6982); // 9C wants the PIN every time
    CHECK(r.apdu(signCmd(0x9A, digest)) == 0x9000); // 9A does not
    CHECK(r.apdu(signCmd(0x9D, digest)) == 0x6A80); // ECDH-only key
    CHECK(r.apdu(signCmd(0x9A, Bytes(33, 1))) == 0x6A80);
    CHECK(r.apdu({0, 0x20, 0xFF, 0x80}) == 0x9000); // log out
    CHECK(r.apdu(signCmd(0x9A, digest)) == 0x6982);
    CHECK(r.apdu(verify("123456")) == 0x9000);
    r.ccid(0x62); // card reset
    CHECK(r.apdu(signCmd(0x9A, digest)) == 0x6982);
}

static void testEcdh() {
    Rig r;
    r.start();
    uint8_t priv[32], pub[65], z[32];
    r.crypto.generateKey(hsm::Algorithm::P256, priv, pub);
    Bytes cmd = cat({0, 0x87, 0x11, 0x9D, 71, 0x7C, 69, 0x82, 0, 0x85, 65}, Bytes(pub, pub + 65)), o;
    CHECK(r.apdu(cmd) == 0x6982);
    CHECK(r.apdu(verify("123456")) == 0x9000);
    CHECK(r.apdu(cmd, &o) == 0x9000 && o.size() == 36);
    CHECK(r.crypto.ecdh(hsm::Algorithm::P256, priv, r.store.saved.keys[2].pub, z) && !memcmp(z, &o[4], 32));
    cmd.back() ^= 1; // no longer on the curve
    CHECK(r.apdu(cmd) == 0x6A80);
}

static void testApproval() {
    Rig r;
    r.start();
    uint8_t priv[32], pub[65];
    r.crypto.generateKey(hsm::Algorithm::P256, priv, pub);
    const Bytes ecdh = cat({0, 0x87, 0x11, 0x9D, 71, 0x7C, 69, 0x82, 0, 0x85, 65}, Bytes(pub, pub + 65));
    const Bytes digest(32, 0x5A);
    const Bytes ops[] = {signCmd(0x9A, digest), signCmd(0x9C, digest), ecdh};

    // Never ask the user about something that would be refused anyway.
    for (auto &op : ops) CHECK(r.apdu(op) == 0x6982);
    CHECK(r.apdu(verify("123456")) == 0x9000);
    CHECK(r.apdu(signCmd(0x9A, Bytes(33, 1))) == 0x6A80);
    CHECK(r.approver.calls == 0);

    for (int i = 0; i < 3; i++) {
        CHECK(r.apdu(verify("123456")) == 0x9000);
        r.approver.allow = false;
        r.approver.calls = 0;
        Bytes o;
        CHECK(r.apdu(ops[i], &o) == 0x6985 && o.empty());
        CHECK(r.approver.calls == 1);
        CHECK(r.approver.last.keyId == i + 1 && (r.approver.last.action == hsm::ApprovalRequest::KeyAgreement) == (i == 2));
        CHECK(r.approver.last.dataLen == (i == 2 ? 65u : 32u));
        r.approver.allow = true;
        CHECK(r.apdu(verify("123456")) == 0x9000);
        CHECK(r.apdu(ops[i], &o) == 0x9000 && !o.empty());
        CHECK(r.approver.calls == 2);
    }
    // One approval covers one operation, and refusing one uses up 9C's PIN entry.
    CHECK(r.apdu(ops[0]) == 0x9000 && r.approver.calls == 3);
    CHECK(r.apdu(verify("123456")) == 0x9000);
    r.approver.allow = false;
    CHECK(r.apdu(ops[1]) == 0x6985);
    CHECK(r.apdu(ops[1]) == 0x6982);
}

static Bytes tlv(uint8_t tag, const Bytes &v) {
    Bytes h = {tag};
    if (v.size() >= 0x100) h = {tag, 0x82, (uint8_t)(v.size() >> 8), (uint8_t)v.size()};
    else if (v.size() >= 0x80) h = {tag, 0x81, (uint8_t)v.size()};
    else h.push_back((uint8_t)v.size());
    return cat(h, v);
}
// GENERAL AUTHENTICATE of any length, chained when needed.
static unsigned genAuth(Rig &r, uint8_t alg, uint8_t key, uint8_t tag, const Bytes &v, Bytes *o) {
    Bytes b = tlv(0x7C, cat({0x82, 0}, tlv(tag, v)));
    while (b.size() > 255) {
        CHECK(r.apdu(cat({0x10, 0x87, alg, key, 255}, Bytes(b.begin(), b.begin() + 255))) == 0x9000);
        b.erase(b.begin(), b.begin() + 255);
    }
    return r.apdu(cat(cat({0, 0x87, alg, key, (uint8_t)b.size()}, b), {0}), o);
}

static void testExtraKeys() {
    Rig r;
    r.start();
    Bytes o;
    CHECK(r.apdu({0, 0xCB, 0x3F, 0xFF, 5, 0x5C, 3, 0x5F, 0xC1, 0x0C, 0}, &o) == 0x9000);
    CHECK(o.size() == 12 && o[4] == 3);
    const uint32_t usage[] = {X509v3_KU_DIGITAL_SIGNATURE,
                              X509v3_KU_DIGITAL_SIGNATURE | X509v3_KU_KEY_ENCIPHERMENT,
                              X509v3_KU_KEY_AGREEMENT};
    X509 *x[3];
    for (int i = 0; i < 3; i++) {
        x[i] = cert(r, (uint8_t)(0x0D + i));
        CHECK(X509_verify(x[i], X509_get0_pubkey(x[i])) == 1);
        CHECK(X509_get_key_usage(x[i]) == usage[i]);
    }
    CHECK(EVP_PKEY_get_bits(X509_get0_pubkey(x[0])) == 384);
    CHECK(EVP_PKEY_get_bits(X509_get0_pubkey(x[1])) == 2048);

    const Bytes digest(48, 0x5A);
    CHECK(genAuth(r, 0x14, 0x82, 0x81, digest, &o) == 0x6982);
    CHECK(r.apdu(verify("123456")) == 0x9000);

    // P-384 signature
    CHECK(genAuth(r, 0x14, 0x82, 0x81, digest, &o) == 0x9000);
    CHECK(r.approver.last.keyId == 5 && r.approver.last.action == hsm::ApprovalRequest::Sign);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(X509_get0_pubkey(x[0]), nullptr);
    EVP_PKEY_verify_init(c);
    CHECK(o.size() > 4 && EVP_PKEY_verify(c, &o[4], o.size() - 4, digest.data(), 48) == 1);
    EVP_PKEY_CTX_free(c);
    CHECK(genAuth(r, 0x11, 0x82, 0x81, digest, &o) == 0x6A86); // wrong algorithm for the slot
    CHECK(genAuth(r, 0x14, 0x82, 0x81, Bytes(49, 1), &o) == 0x6A80);

    // P-384 ECDH
    uint8_t priv[48], pub[97], z[48];
    r.crypto.generateKey(hsm::Algorithm::P384, priv, pub);
    CHECK(genAuth(r, 0x14, 0x84, 0x85, Bytes(pub, pub + 97), &o) == 0x9000 && o.size() == 52);
    CHECK(r.approver.last.keyId == 7);
    CHECK(r.crypto.ecdh(hsm::Algorithm::P384, priv, r.store.extra.ecdh384.pub, z) && !memcmp(z, &o[4], 48));
    pub[96] ^= 1;
    CHECK(genAuth(r, 0x14, 0x84, 0x85, Bytes(pub, pub + 97), &o) == 0x6A80);

    // RSA: a PKCS#1 v1.5 signature is recognised and its digest is shown
    const Bytes info = {0x30, 0x31, 0x30, 0x0D, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0, 4, 0x20};
    const Bytes hash(32, 0xC3);
    Bytes em = {0, 1};
    em.resize(256 - 1 - info.size() - 32, 0xFF);
    em = cat(cat(cat(em, {0}), info), hash);
    CHECK(genAuth(r, 0x07, 0x83, 0x81, em, &o) == 0x9000 && o.size() == 264);
    CHECK(r.approver.last.keyId == 6 && r.approver.last.action == hsm::ApprovalRequest::Sign);
    CHECK(r.approver.last.dataLen == 32);
    c = EVP_PKEY_CTX_new(X509_get0_pubkey(x[1]), nullptr);
    EVP_PKEY_verify_init(c);
    EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING);
    EVP_PKEY_CTX_set_signature_md(c, EVP_sha256());
    CHECK(EVP_PKEY_verify(c, &o[8], 256, hash.data(), 32) == 1);
    EVP_PKEY_CTX_free(c);

    em[1] = 2;
    CHECK(genAuth(r, 0x07, 0x83, 0x81, em, &o) == 0x9000);
    CHECK(r.approver.last.action == hsm::ApprovalRequest::RsaRaw && r.approver.last.dataLen == 256);
    CHECK(genAuth(r, 0x07, 0x83, 0x81, Bytes(256, 0xFF), &o) == 0x6A80); // not below the modulus
    CHECK(genAuth(r, 0x07, 0x83, 0x81, Bytes(255, 1), &o) == 0x6A80);
    r.approver.allow = false;
    CHECK(genAuth(r, 0x07, 0x83, 0x81, em, &o) == 0x6985);
    r.approver.allow = true;

    // Chaining: too long, abandoned, and dropped by a reset
    const Bytes part = cat({0x10, 0x87, 0x07, 0x83, 255}, Bytes(255, 0x7C));
    CHECK(r.apdu(part) == 0x9000);
    CHECK(r.apdu(part) == 0x6700);
    CHECK(r.apdu(part) == 0x9000);
    CHECK(r.apdu({0, 0x20, 0, 0x80}) == 0x9000); // another command ends it
    CHECK(genAuth(r, 0x14, 0x82, 0x81, digest, &o) == 0x9000);
    for (X509 *cert : x) X509_free(cert);

    if (sealed) return; // new keys cannot be encrypted before the PIN is known
    // An upgrade adds the keys and leaves the existing state alone.
    const hsm::CardState before = r.store.saved;
    const int saves = r.store.saves;
    r.store.extraValid = false;
    CHECK(r.card.begin() && r.card.hasExtraKeys());
    CHECK(r.store.saves == saves && !memcmp(&before, &r.store.saved, sizeof(before)));
    // They are kept on the next start, but replaced if they belong to another card.
    const hsm::ExtraKeys kept = r.store.extra;
    CHECK(r.card.begin() && !memcmp(&kept, &r.store.extra, sizeof(kept)));
    r.store.extra.guid[0] ^= 1;
    CHECK(r.card.begin() && memcmp(kept.rsa.primes, r.store.extra.rsa.primes, 256) != 0);
}

static unsigned secret(Rig &r, uint8_t ins, uint8_t p1, const Bytes &data, Bytes *o = nullptr, uint8_t p2 = 0) {
    Bytes c = {0x80, ins, p1, p2};
    if (data.size()) c = cat(cat(c, {(uint8_t)data.size()}), data);
    return r.apdu(cat(c, {0}), o);
}
static Bytes attributes(uint8_t type, uint8_t len, uint8_t flags, const char *label) {
    return cat({type, len, flags, 1, 0x42, (uint8_t)strlen(label)}, str(label));
}
static unsigned compute(Rig &r, uint8_t op, const Bytes &serial, const Bytes &param, const Bytes &input, Bytes *o, uint8_t p2 = 0) {
    CHECK(secret(r, 0x15, 0, {}) == 0x9000);
    for (size_t i = 0; i < input.size(); i += 255) {
        CHECK(secret(r, 0x16, 0, Bytes(input.begin() + i, input.begin() + std::min(i + 255, input.size()))) == 0x9000);
    }
    unsigned sw = secret(r, 0x17, op, cat(serial, param), o, p2);
    if (sw != 0x9000 || op < 3) return sw;
    size_t len = (*o)[2] << 8 | (*o)[3];
    o->clear();
    for (size_t b = 0; b * 256 < len; b++) {
        Bytes part;
        CHECK(secret(r, 0x18, (uint8_t)(b >> 8), {}, &part, (uint8_t)b) == 0x9000);
        *o = cat(*o, part);
    }
    CHECK(o->size() == len);
    return sw;
}

static void testSecretKeys() {
    using R = hsm::ApprovalRequest;
    Rig r;
    r.start();
    const Bytes login = cat({0x80, 0x20, 0, 0x80, 8}, pin("123456"));
    Bytes o, mac, aes, once;
    CHECK(secret(r, 0x10, 0, {}, &o) == 0x9000 && o == Bytes({2, 16, 0, 0, 0x80, 0}));
    CHECK(secret(r, 0x19, 0, {}, &o, 40) == 0x9000 && o.size() == 40);

    CHECK(secret(r, 0x1A, 0, {}, &o) == 0x9000 && o == Bytes(r.store.saved.guid, r.store.saved.guid + 8));

    // Logging in to PIV does not open these keys, nor the other way round.
    CHECK(r.apdu(verify("123456")) == 0x9000);
    for (uint8_t ins = 0x11; ins <= 0x1C; ins++) if (ins != 0x19 && ins != 0x1A) CHECK(secret(r, ins, 0, {}) == 0x6982);
    CHECK(r.apdu({0, 0x20, 0xFF, 0x80}) == 0x9000);
    CHECK(r.apdu(login) == 0x9000);
    CHECK(r.apdu(signCmd(0x9A, Bytes(32, 1))) == 0x6982);

    const Bytes hmacKey = str("0123456789abcdefghijklmnopqrstuv");
    CHECK(secret(r, 0x13, 0, cat(attributes(2, 32, 0, "mac\x01"), hmacKey), &mac) == 0x9000 && mac.size() == 4);
    CHECK(secret(r, 0x12, 0, attributes(1, 32, 0, "aes"), &aes) == 0x9000);
    CHECK(secret(r, 0x12, 0, attributes(1, 16, 1, "once"), &once) == 0x9000);
    CHECK(secret(r, 0x11, 0, {}, &o) == 0x9000);
    CHECK(o == cat(cat(mac, {2, 32, 2, 1, 0x42, 4}), str("mac\x01"))); // never the value
    CHECK(secret(r, 0x11, 3, {}) == 0x6A88 && secret(r, 0x11, 16, {}) == 0x6A86);
    CHECK(secret(r, 0x12, 0, attributes(1, 17, 0, "x")) == 0x6A80);
    CHECK(secret(r, 0x12, 0, attributes(2, 15, 0, "x")) == 0x6A80);
    CHECK(secret(r, 0x12, 0, attributes(2, 65, 0, "x")) == 0x6A80);
    CHECK(secret(r, 0x12, 0, attributes(5, 16, 0, "x")) == 0x6A80);
    CHECK(secret(r, 0x12, 0, attributes(1, 16, 2, "x")) == 0x6A80);
    CHECK(secret(r, 0x12, 0, cat(attributes(1, 16, 0, "x"), {0})) == 0x6A80);
    CHECK(secret(r, 0x12, 0, attributes(1, 16, 0, "123456789012345678901234567890123")) == 0x6A80);
    CHECK(r.approver.calls == 0);

    // HMAC, with a tap every time
    for (size_t n : {0u, 1u, 255u, 256u, 1000u, 32768u}) {
        Bytes msg(n, 0x5C), want(32);
        r.crypto.hmac(hsm::Crypto::Hash::Sha256, hmacKey.data(), 32, msg.data(), n, want.data());
        CHECK(compute(r, 1, mac, {}, msg, &o) == 0x9000 && o == want);
        CHECK(compute(r, 2, mac, want, msg, &o) == 0x9000);
        want[31] ^= 1;
        CHECK(compute(r, 2, mac, want, msg, &o) == 0x6300);
    }
    CHECK(r.approver.calls == 18 && r.approver.last.action == R::Mac && r.approver.last.secretKey);
    CHECK(r.approver.last.keyId == 1 && !r.approver.last.wholeSession);
    CHECK(compute(r, 3, mac, {12, 0, 0, 0, 0, 16}, Bytes(20), &o) == 0x6A80); // wrong type of key
    CHECK(compute(r, 5, mac, {}, {}, &o) == 0x6A86);
    CHECK(compute(r, 1, {0, 0, 0, 0}, {}, {}, &o) == 0x6A88);
    CHECK(secret(r, 0x17, 1, mac) == 0x6985); // no input started

    // AES-GCM. The plaintext only comes out when the tag is right.
    const hsm::SecretKey &ak = r.store.secrets.keys[1];
    CHECK(ak.valueLen == 32);
    for (size_t n : {0u, 1u, 16u, 240u, 256u, 5000u, 32768u - 12 - 5 - 16}) {
        const Bytes head = cat(Bytes(12, 9), str("aad..")), text(n, 0x33), param = {12, 0, 0, 0, 5, 16};
        Bytes want = cat(text, Bytes(16));
        r.crypto.gcmEncrypt(ak.value, 32, head.data(), 12, head.data() + 12, 5, want.data(), n, want.data() + n, 16);
        CHECK(compute(r, 3, aes, param, cat(head, text), &o) == 0x9000 && (sealed || o == want));
        want = o;
        CHECK(r.approver.last.action == R::Encrypt);
        CHECK(compute(r, 4, aes, param, cat(head, want), &o) == 0x9000 && o == text);
        CHECK(r.approver.last.action == R::Decrypt);
        want[n / 2] ^= 1;
        CHECK(compute(r, 4, aes, param, cat(head, want), &o) == 0x6300);
        CHECK(secret(r, 0x18, 0, {}) == 0x6A86);
    }
    CHECK(compute(r, 3, aes, {11, 0, 0, 0, 0, 16}, Bytes(20), &o) == 0x6A80); // short IV
    CHECK(compute(r, 3, aes, {12, 0, 0, 0, 0, 11}, Bytes(20), &o) == 0x6A80); // short tag
    CHECK(compute(r, 3, aes, {12, 0, 0, 0, 9, 16}, Bytes(20), &o) == 0x6A80); // AAD past the end
    CHECK(compute(r, 3, aes, {12, 0xFF, 0xFF, 0xFF, 0xFF, 16}, Bytes(20), &o) == 0x6A80);
    CHECK(compute(r, 4, aes, {12, 0, 0, 0, 0, 16}, Bytes(20), &o) == 0x6A80); // no room for the tag

    // One tap per PIN session
    const Bytes param = {12, 0, 0, 0, 0, 16};
    int calls = r.approver.calls;
    for (int i = 0; i < 3; i++) CHECK(compute(r, 3, once, param, Bytes(20), &o) == 0x9000);
    CHECK(r.approver.calls == calls + 1 && r.approver.last.wholeSession);
    CHECK(r.apdu(login) == 0x9000); // a new session asks again, and a no is not remembered
    r.approver.allow = false;
    CHECK(compute(r, 3, once, param, Bytes(20), &o) == 0x6985);
    CHECK(compute(r, 1, mac, {}, Bytes(5), &o) == 0x6985);
    CHECK(secret(r, 0x14, 0, once) == 0x6985);
    r.approver.allow = true;
    CHECK(compute(r, 3, once, param, Bytes(20), &o) == 0x9000);
    CHECK(r.approver.calls == calls + 5);
    CHECK(r.apdu({0x80, 0x20, 0xFF, 0x80}) == 0x9000);
    CHECK(secret(r, 0x15, 0, {}) == 0x6982);
    CHECK(r.apdu(login) == 0x9000);
    CHECK(compute(r, 3, once, param, Bytes(20), &o) == 0x9000 && r.approver.calls == calls + 6);

    // Input is limited, and does not survive a logout
    CHECK(secret(r, 0x15, 0, {}) == 0x9000);
    for (int i = 0; i < 128; i++) CHECK(secret(r, 0x16, 0, Bytes(255)) == 0x9000);
    CHECK(secret(r, 0x16, 0, Bytes(129)) == 0x6700);
    CHECK(secret(r, 0x16, 0, {1}) == 0x6985);
    CHECK(secret(r, 0x15, 0, {}) == 0x9000);
    CHECK(r.apdu(login) == 0x9000);
    CHECK(secret(r, 0x17, 1, mac) == 0x6985);

    // A wrong PIN ends both logins; both count the same attempts
    CHECK(r.apdu(verify("123456")) == 0x9000);
    CHECK(r.apdu(cat({0x80, 0x20, 0, 0x80, 8}, pin("999999"))) == 0x63C2);
    CHECK(r.apdu({0, 0x20, 0, 0x80}) == 0x63C2);
    CHECK(secret(r, 0x15, 0, {}) == 0x6982);
    CHECK(r.apdu(login) == 0x9000);

    // Keys survive a restart; deleted ones are gone and their serial is not reused
    CHECK(secret(r, 0x14, 0, aes) == 0x9000 && r.approver.last.action == R::DeleteKey);
    CHECK(compute(r, 3, aes, param, Bytes(20), &o) == 0x6A88);
    static const hsm::SecretKey empty = {};
    CHECK(!memcmp(&r.store.secrets.keys[1], &empty, sizeof(empty)));
    r.start();
    CHECK(r.apdu(login) == 0x9000);
    CHECK(secret(r, 0x12, 0, attributes(1, 32, 0, "new"), &o) == 0x9000 && o != aes);
    CHECK(secret(r, 0x11, 1, {}, &o) == 0x9000 && secret(r, 0x11, 2, {}, &o) == 0x9000);
    CHECK(Bytes(o.begin(), o.begin() + 4) == once);

    // Failed saves change nothing; the table can fill up
    r.store.failSaves = true;
    CHECK(secret(r, 0x12, 0, attributes(1, 32, 0, "f")) == 0x6581 && secret(r, 0x11, 3, {}) == 0x6A88);
    CHECK(secret(r, 0x14, 0, mac) == 0x6581 && compute(r, 1, mac, {}, {}, &o) == 0x9000);
    r.store.failSaves = false;
    for (int i = 3; i < 16; i++) CHECK(secret(r, 0x12, 0, attributes(2, 64, 0, "")) == 0x9000);
    CHECK(secret(r, 0x12, 0, attributes(2, 64, 0, "")) == 0x6A84);

    // A factory reset removes them, even if it was interrupted halfway
    const hsm::SecretTable left = r.store.secrets;
    for (int i = 0; i < 3; i++) r.apdu(verify("999999"));
    for (int i = 0; i < 3; i++) r.apdu(change(0x24, 0x81, pin("0"), pin("12345678")));
    CHECK(r.apdu({0, 0xFB, 0, 0}) == 0x9000);
    CHECK(r.apdu(login) == 0x9000 && secret(r, 0x11, 0, {}) == 0x6A88);
    r.store.secrets = left;
    r.store.secretsValid = true;
    r.start();
    CHECK(r.apdu(login) == 0x9000 && secret(r, 0x11, 0, {}) == 0x6A88);
}

static Bytes unhex(const char *s) {
    Bytes b;
    for (; *s; s += 2) b.push_back((uint8_t)std::stoi(std::string(s, 2), nullptr, 16));
    return b;
}

static void testMacsAndWrapping() {
    using R = hsm::ApprovalRequest;
    Rig r;
    r.start();
    Bytes o, big, mac, cmac, kek, once, plain, copy;
    CHECK(r.apdu(cat({0x80, 0x20, 0, 0x80, 8}, pin("123456"))) == 0x9000);

    // HMAC-SHA384 and 512: RFC 4231 test case 6 uses a key that is too long for
    // us, so use its data with a shorter key and compare with OpenSSL.
    const Bytes key(64, 0xAA), data = str("Test Using Larger Than Block-Size Key - Hash Key First");
    CHECK(secret(r, 0x13, 0, cat(attributes(2, 64, 0, "mac"), key), &mac) == 0x9000);
    for (uint8_t alg = 0; alg < 3; alg++) {
        const auto h = (hsm::Crypto::Hash)alg;
        Bytes want(hsm::Crypto::hashLen(h));
        r.crypto.hmac(h, key.data(), 64, data.data(), data.size(), want.data());
        CHECK(compute(r, 1, mac, {}, data, &o, alg) == 0x9000 && o == want);
        CHECK(compute(r, 2, mac, want, data, &o, alg) == 0x9000);
        CHECK(compute(r, 2, mac, want, data, &o, (alg + 1) % 3) == 0x6A80);
        want.back() ^= 1;
        CHECK(compute(r, 2, mac, want, data, &o, alg) == 0x6300);
    }
    CHECK(compute(r, 1, mac, {}, data, &o, 3) == 0x6A86);

    // CMAC: RFC 4493 examples 1 to 4
    const Bytes ck = unhex("2b7e151628aed2a6abf7158809cf4f3c");
    const Bytes m = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                          "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    CHECK(secret(r, 0x13, 0, cat(attributes(3, 16, 0, "cmac"), ck), &cmac) == 0x9000);
    const struct { size_t len; const char *mac; } examples[] = {{0, "bb1d6929e95937287fa37d129b756746"},
        {16, "070a16b46b4d4144f79bdd9dd04a287c"}, {40, "dfa66747de9ae63030ca32611497c827"}, {64, "51f0bebf7e3b9d92fc49741779363cfe"}};
    for (const auto &e : examples) {
        const Bytes in(m.begin(), m.begin() + e.len);
        CHECK(compute(r, 1, cmac, {}, in, &o) == 0x9000 && o == unhex(e.mac));
        CHECK(compute(r, 2, cmac, unhex(e.mac), in, &o) == 0x9000);
    }
    CHECK(compute(r, 1, cmac, {}, m, &o, 1) == 0x6A86);
    CHECK(compute(r, 3, cmac, {12, 0, 0, 0, 0, 16}, Bytes(20), &o) == 0x6A80); // one job per key

    // Key wrap: RFC 3394 sections 4.1 and 4.6
    uint8_t out[72], back[64];
    const Bytes k16 = unhex("000102030405060708090a0b0c0d0e0f"), k32 = unhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    const Bytes d32 = unhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
    const Bytes w16 = unhex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
    const Bytes w32 = unhex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
    CHECK(hsm::wrapKey(r.crypto, k16.data(), 16, d32.data(), 16, out) && !memcmp(out, w16.data(), 24));
    CHECK(hsm::wrapKey(r.crypto, k32.data(), 32, d32.data(), 32, out) && !memcmp(out, w32.data(), 40));
    CHECK(hsm::unwrapKey(r.crypto, k32.data(), 32, w32.data(), 32, back) && !memcmp(back, d32.data(), 32));
    CHECK(!hsm::wrapKey(r.crypto, k32.data(), 32, d32.data(), 20, out));
    for (size_t i = 0; i < w32.size(); i++) {
        Bytes bad = w32;
        bad[i] ^= 0x10;
        CHECK(!hsm::unwrapKey(r.crypto, k32.data(), 32, bad.data(), 32, back));
        CHECK(Bytes(back, back + 32) == Bytes(32));
    }

    // The same through the card
    CHECK(secret(r, 0x13, 0, cat(attributes(4, 32, 0, "kek"), k32), &kek) == 0x9000);
    CHECK(secret(r, 0x13, 0, cat(attributes(1, 32, 5, "once"), d32), &once) == 0x9000);
    CHECK(secret(r, 0x13, 0, cat(attributes(1, 32, 0, "plain"), d32), &plain) == 0x9000);
    CHECK(secret(r, 0x12, 0, attributes(2, 20, 4, "odd")) == 0x6A80); // could never be wrapped
    int calls = r.approver.calls;
    CHECK(secret(r, 0x1B, 0, cat(kek, plain), &o) == 0x6A80); // not exportable
    CHECK(secret(r, 0x1B, 0, cat(plain, once), &o) == 0x6A80); // not a wrapping key
    CHECK(secret(r, 0x1B, 0, cat(cmac, once), &o) == 0x6A80);
    CHECK(secret(r, 0x1B, 0, cat(kek, {0, 0, 0, 0}), &o) == 0x6A88);
    CHECK(secret(r, 0x1B, 0, kek, &o) == 0x6A80);
    CHECK(compute(r, 3, kek, {12, 0, 0, 0, 0, 16}, Bytes(20), &o) == 0x6A80);
    CHECK(compute(r, 1, kek, {}, {}, &o) == 0x6A80);
    CHECK(r.approver.calls == calls);
    // Exports always ask, even for a key that is approved for the session.
    CHECK(compute(r, 3, once, {12, 0, 0, 0, 0, 16}, Bytes(20), &o) == 0x9000);
    for (int i = 0; i < 2; i++) CHECK(secret(r, 0x1B, 0, cat(kek, once), &o) == 0x9000 && o == w32);
    CHECK(r.approver.calls == calls + 3 && r.approver.last.action == R::ExportKey);
    CHECK(r.approver.last.keyId == 4 && r.approver.last.otherKeyId == 3 && !r.approver.last.wholeSession);
    r.approver.allow = false;
    CHECK(secret(r, 0x1B, 0, cat(kek, once), &o) == 0x6985 && o.empty());
    CHECK(secret(r, 0x1C, 0, cat(cat(kek, attributes(1, 32, 0, "copy")), w32)) == 0x6985);
    r.approver.allow = true;

    CHECK(secret(r, 0x1C, 0, cat(cat(kek, attributes(1, 32, 0, "copy")), w32), &copy) == 0x9000);
    CHECK(r.approver.last.action == R::UnwrapKey && r.approver.last.keyId == 3);
    const hsm::SecretKey &made = r.store.secrets.keys[5];
    CHECK(!memcmp(made.value, d32.data(), 32) == !sealed && made.flags == hsm::SecretKey::Imported);
    Bytes bad = w32;
    bad[39] ^= 1;
    CHECK(secret(r, 0x1C, 0, cat(cat(kek, attributes(1, 32, 0, "bad")), bad)) == 0x6300);
    CHECK(secret(r, 0x1C, 0, cat(cat(kek, attributes(1, 24, 0, "bad")), w32)) == 0x6A80);
    CHECK(secret(r, 0x1C, 0, cat(cat(plain, attributes(1, 32, 0, "bad")), w32)) == 0x6A80);
    CHECK(secret(r, 0x11, 6, {}) == 0x6A88);
    // The largest key
    CHECK(secret(r, 0x12, 0, attributes(2, 64, 4, "big"), &big) == 0x9000);
    CHECK(secret(r, 0x1B, 0, cat(kek, big), &o) == 0x9000 && o.size() == 72);
    CHECK(secret(r, 0x1C, 0, cat(cat(kek, attributes(2, 64, 4, "12345678901234567890123456789012")), o)) == 0x9000);
    CHECK(!memcmp(r.store.secrets.keys[6].value, r.store.secrets.keys[7].value, 64) == !sealed);
}

static void testPins() {
    Rig r;
    r.start();
    CHECK(r.apdu({0, 0x20, 0, 0x80}) == 0x63C3);
    CHECK(r.apdu(verify("000000")) == 0x63C2);
    CHECK(r.store.saved.pinRetries == 2);
    CHECK(r.apdu(verify("123456")) == 0x9000);
    CHECK(r.store.saved.pinRetries == 3);
    CHECK(r.apdu({0, 0x20, 0, 0x80}) == 0x9000);

    CHECK(r.apdu(change(0x24, 0x80, pin("123456"), pin("12345"))) == 0x6A80);
    CHECK(r.apdu(change(0x24, 0x80, pin("123456"), pin("12345a"))) == 0x6A80);
    CHECK(r.apdu(change(0x24, 0x80, pin("123456"), pin("654321"))) == 0x9000);
    CHECK(r.apdu(verify("123456")) == 0x63C2);

    // The attempt must be stored before the PIN is checked, or not checked at all.
    r.store.failSaves = true;
    CHECK(r.apdu(verify("654321")) == 0x6581);
    CHECK(r.apdu({0, 0x20, 0, 0x80}) != 0x9000);
    r.store.failSaves = false;
    CHECK(r.apdu(verify("654321")) == 0x9000);

    for (int i = 0; i < 3; i++) r.apdu(verify("000000"));
    CHECK(r.apdu(verify("654321")) == 0x6983);
    hsm::PivCard rebooted(r.crypto, r.store, r.approver, r.chip);
    CHECK(rebooted.begin());
    uint8_t out[hsm::PivCard::kMaxResponse];
    Bytes v = verify("654321");
    CHECK(rebooted.transceive(v.data(), v.size(), out) == 2 && out[0] == 0x69 && out[1] == 0x83);

    CHECK(r.apdu({0, 0xFB, 0, 0}) == 0x6985); // PUK still usable
    CHECK(r.apdu(change(0x2C, 0x80, str("12345678"), pin("111111"))) == 0x9000);
    CHECK(r.apdu(verify("111111")) == 0x9000);

    for (int i = 0; i < 3; i++) r.apdu(verify("000000"));
    for (int i = 0; i < 3; i++) r.apdu(change(0x2C, 0x80, str("00000000"), pin("111111")));
    CHECK(r.apdu(change(0x2C, 0x80, str("12345678"), pin("111111"))) == 0x6983);
    hsm::CardState before = r.store.saved;
    CHECK(r.apdu({0, 0xFB, 0, 0}) == 0x9000);
    CHECK(memcmp(before.keys[0].priv, r.store.saved.keys[0].priv, 32) != 0);
    CHECK(r.apdu(verify("123456")) == 0x9000);
}

static void testMalformed() {
    Rig r;
    r.start();
    CHECK(r.apdu({0, 0xA4, 4}) == 0x6700);
    CHECK(r.apdu({0, 0xA4, 4, 0, 9, 1}) == 0x6700);
    CHECK(r.apdu({0x10, 0x20, 0x00, 0x80, 1, 0}) == 0x6884); // only GENERAL AUTHENTICATE chains
    CHECK(r.apdu({0, 0xC0, 0, 0, 0}) == 0x6985);
    CHECK(r.apdu({0, 0x99, 0, 0}) == 0x6D00);
    CHECK(r.apdu({0, 0xDB, 0x3F, 0xFF, 1, 0}) == 0x6982);
    // Random and mutated commands; run under ASan/UBSan. The PIN is right half
    // the time, so key operations are reached too.
    srand(1);
    Bytes rsaPart = {0x10, 0x87, 0x07, 0x83, 200, 0x7C, 0x82, 1, 6, 0x82, 0, 0x81, 0x82, 1, 0};
    rsaPart.resize(205, 0x11);
    Bytes rsaEnd = {0, 0x87, 0x07, 0x83, 66};
    rsaEnd.resize(71, 0x11);
    const Bytes newKey = attributes(1, 16, 1, "fuzz");
    const Bytes seeds[] = {cat({0x80, 0x12, 0, 0, (uint8_t)newKey.size()}, newKey),
                           {0x80, 0x15, 0, 0}, {0x80, 0x16, 0, 0, 4, 1, 2, 3, 4}, {0x80, 0x11, 0, 0, 0},
                           {0x80, 0x17, 3, 0, 10, 0, 0, 0, 1, 12, 0, 0, 0, 0, 16}, {0x80, 0x18, 0, 0, 0}, {0x80, 0x1B, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 2},
                           cat({0x80, 0x1C, 0, 0, 35, 0, 0, 0, 1, 1, 16, 0, 1, 1, 1, 1}, Bytes(24, 7)),
                           cat({0x80, 0x20, 0, 0x80, 8}, pin("123456")), rsaPart, rsaEnd, signCmd(0x82, Bytes(48, 1)), signCmd(0x9A, Bytes(32, 1)), signCmd(0x9D, Bytes(32, 1)), verify("123456"),
                           {0x80, 0x21, 0, 0}, {0, 0xCB, 0x3F, 0xFF, 5, 0x5C, 3, 0x5F, 0xC1, 5, 0}, {0, 0xC0, 0, 0, 0}};
    for (int i = 0; i < 100000; i++) {
        Bytes c = seeds[rand() % (sizeof(seeds) / sizeof(seeds[0]))];
        for (int n = rand() % 4; n; n--) c[rand() % c.size()] = (uint8_t)rand();
        if (rand() % 4 == 0) c.resize(rand() % 262);
        Bytes o = r.ccid(0x6F, c);
        if (o.size() < 12 || o.size() > hsm::CcidReader::kMaxMessage) {
            CHECK(!"bad response size");
            break;
        }
        if (i % 50 == 0) r.store.saved.pinRetries = 3, r.card.begin(), r.ccid(0x62);
    }
}

int main(int argc, char **argv) {
    sealed = argc > 1 && !strcmp(argv[1], "sealed");
    testCcid();
    testSelectAndCerts();
    testSigning();
    testEcdh();
    testApproval();
    testExtraKeys();
    testSecretKeys();
    testMacsAndWrapping();
    testPins();
    testMalformed();
    printf("%s: %d checks, %d failures\n", sealed ? "encrypted storage" : "plain storage", checks, failures);
    return failures != 0;
}
