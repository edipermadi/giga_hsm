// Unit tests for the CCID and PIV layers.
#include <openssl/x509v3.h>
#include <stdlib.h>

#include <vector>

#include "../../src/ccid.h"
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

struct Rig {
    HostCrypto crypto;
    MemStore store;
    HostApprover approver;
    hsm::PivCard card{crypto, store, approver};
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
    void start() {
        CHECK(card.begin());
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
    r.crypto.generateKey(priv, pub);
    Bytes cmd = cat({0, 0x87, 0x11, 0x9D, 71, 0x7C, 69, 0x82, 0, 0x85, 65}, Bytes(pub, pub + 65)), o;
    CHECK(r.apdu(cmd) == 0x6982);
    CHECK(r.apdu(verify("123456")) == 0x9000);
    CHECK(r.apdu(cmd, &o) == 0x9000 && o.size() == 36);
    CHECK(r.crypto.ecdh(priv, r.store.saved.keys[2].pub, z) && !memcmp(z, &o[4], 32));
    cmd.back() ^= 1; // no longer on the curve
    CHECK(r.apdu(cmd) == 0x6A80);
}

static void testApproval() {
    Rig r;
    r.start();
    uint8_t priv[32], pub[65];
    r.crypto.generateKey(priv, pub);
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
        CHECK(r.approver.last.keyId == i + 1 && r.approver.last.isKeyAgreement == (i == 2));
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
    hsm::PivCard rebooted(r.crypto, r.store, r.approver);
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
    CHECK(r.apdu({0x10, 0x87, 0x11, 0x9A, 1, 0}) == 0x6884);
    CHECK(r.apdu({0, 0xC0, 0, 0, 0}) == 0x6985);
    CHECK(r.apdu({0, 0x99, 0, 0}) == 0x6D00);
    CHECK(r.apdu({0, 0xDB, 0x3F, 0xFF, 1, 0}) == 0x6982);
    // Random and mutated commands; run under ASan/UBSan. The PIN is right half
    // the time, so key operations are reached too.
    srand(1);
    const Bytes seeds[] = {signCmd(0x9A, Bytes(32, 1)), signCmd(0x9D, Bytes(32, 1)), verify("123456"),
                           {0, 0xCB, 0x3F, 0xFF, 5, 0x5C, 3, 0x5F, 0xC1, 5, 0}, {0, 0xC0, 0, 0, 0}};
    for (int i = 0; i < 100000; i++) {
        Bytes c = seeds[rand() % 5];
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

int main() {
    testCcid();
    testSelectAndCerts();
    testSigning();
    testEcdh();
    testApproval();
    testPins();
    testMalformed();
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}
