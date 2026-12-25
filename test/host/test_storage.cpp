// Tests of encrypted storage: the security chip driver, the move from plain to
// encrypted keys, and power cuts at every step of it.
//   test_storage chip | cuts <seed> | journal <seed> | image <file> <PIN>
#include <stdlib.h>

#include <memory>

#include "../../src/piv_card.h"
#include "host_platform.h"

using Bytes = std::vector<uint8_t>;
using hsm::PivCard;
using hsm::SecureElement;

#define CHECK(c)                                                 \
    do {                                                         \
        checks++;                                                \
        if (!(c)) {                                              \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
            if (++failures > 20) exit(1);                        \
        }                                                        \
    } while (0)
static int checks, failures;

static Bytes pin(const char *s) {
    Bytes b(s, s + strlen(s));
    b.resize(8, 0xFF);
    return b;
}
static Bytes cat(Bytes a, const Bytes &b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// A board: what survives a restart, and what does not.
struct Board {
    HostCrypto crypto;
    HostApprover approver;
    PowerCut power;
    SimFlash flash{power};
    SimAtecc simulated{power};
    struct Running {
        hsm::FlashStore store;
        hsm::Atecc chip;
        PivCard card;
        Running(Board &b) : store(b.flash), chip(b.simulated), card(b.crypto, store, b.approver, chip) {}
    };
    std::unique_ptr<Running> run;

    void copyFrom(const Board &o) {
        flash.bytes = o.flash.bytes, flash.bad = o.flash.bad;
        memcpy(simulated.config, o.simulated.config, sizeof(simulated.config));
        memcpy(simulated.slots, o.simulated.slots, sizeof(simulated.slots));
        simulated.counter = o.simulated.counter;
    }
    bool restart() {
        run.reset();
        power.restore();
        run.reset(new Running(*this));
        return run->card.begin();
    }
    PivCard &card() { return run->card; }
    unsigned apdu(const Bytes &c, Bytes *out = nullptr) {
        uint8_t r[PivCard::kMaxResponse];
        size_t n = card().transceive(c.data(), c.size(), r);
        if (out) out->assign(r, r + n - 2);
        unsigned sw = r[n - 2] << 8 | r[n - 1];
        while (sw >> 8 == 0x61) {
            const Bytes more = {0, 0xC0, 0, 0, (uint8_t)sw};
            n = card().transceive(more.data(), more.size(), r);
            if (out) out->insert(out->end(), r, r + n - 2);
            sw = r[n - 2] << 8 | r[n - 1];
        }
        return sw;
    }
    unsigned login(const char *p, uint8_t cla = 0) { return apdu(cat({cla, 0x20, 0, 0x80, 8}, pin(p))); }
    unsigned encrypt() { return apdu({0x80, 0x21, 0, 0}); }
    unsigned change(uint8_t ins, uint8_t ref, const char *a, const char *b) {
        return apdu(cat(cat({0, ins, 0, ref, 16}, pin(a)), pin(b)));
    }
};

// Everything that must survive, taken from a board with plain storage.
struct Expected {
    hsm::CardState state;
    hsm::ExtraKeys extra;
    hsm::SecretTable secrets;
    explicit Expected(Board &b) {
        hsm::CardSeals a;
        hsm::ExtraSeals e;
        hsm::SecretSeals s;
        hsm::FlashStore store(b.flash);
        CHECK(store.load(state, a) && a.scheme == hsm::kSchemePlain);
        CHECK(store.loadExtra(extra, e) && e.scheme == hsm::kSchemePlain);
        if (!store.loadSecrets(secrets, s)) memset(&secrets, 0, sizeof(secrets));
    }
    // Secrets that must not be left anywhere
    std::vector<Bytes> hidden() const {
        std::vector<Bytes> v = {Bytes(state.pinHash, state.pinHash + 32), Bytes(state.pukHash, state.pukHash + 32),
                                Bytes(extra.sign384.priv, extra.sign384.priv + 48),
                                Bytes(extra.ecdh384.priv, extra.ecdh384.priv + 48),
                                Bytes(extra.rsa.primes, extra.rsa.primes + 128),
                                Bytes(extra.rsa.primes + 128, extra.rsa.primes + 256)};
        for (const auto &k : state.keys) v.push_back(Bytes(k.priv, k.priv + 32));
        for (const auto &k : secrets.keys) {
            if (k.serial) v.push_back(Bytes(k.value, k.value + k.valueLen));
        }
        return v;
    }
};

static bool leaks(const Expected &e, const void *data, size_t len) {
    for (const Bytes &h : e.hidden()) {
        for (size_t part = 0; part + 16 <= h.size(); part += 16) { // half a key is too much as well
            if (memmem(data, len, &h[part], 16)) return true;
        }
    }
    return false;
}
static bool leaks(const Expected &e, const Board &b) {
    return leaks(e, b.flash.bytes.data(), b.flash.bytes.size());
}

static bool verifyEcdsa(int nid, const uint8_t *pub, size_t pubLen, const Bytes &digest, const uint8_t *sig, size_t len) {
    EC_KEY *k = EC_KEY_new_by_curve_name(nid);
    const bool ok = EC_KEY_oct2key(k, pub, pubLen, nullptr) == 1 &&
                    ECDSA_verify(0, digest.data(), (int)digest.size(), sig, (int)len, k) == 1;
    EC_KEY_free(k);
    return ok;
}

// Uses all six key pairs and every AES and HMAC key.
static void checkKeys(Board &b, const Expected &e, const char *p) {
    const hsm::CardState &s = e.state;
    Bytes o, digest(32, 0xA5), digest48(48, 0xA5);
    CHECK(b.login(p) == 0x9000);
    CHECK(b.apdu(cat({0, 0x87, 0x11, 0x9A, 36, 0x7C, 34, 0x81, 32}, digest), &o) == 0x9000);
    CHECK(verifyEcdsa(NID_X9_62_prime256v1, s.keys[0].pub, 65, digest, &o[4], o.size() - 4));
    CHECK(b.login(p) == 0x9000);
    CHECK(b.apdu(cat({0, 0x87, 0x11, 0x9C, 36, 0x7C, 34, 0x81, 32}, digest), &o) == 0x9000);
    CHECK(verifyEcdsa(NID_X9_62_prime256v1, s.keys[1].pub, 65, digest, &o[4], o.size() - 4));
    CHECK(b.apdu(cat({0, 0x87, 0x14, 0x82, 52, 0x7C, 50, 0x81, 48}, digest48), &o) == 0x9000);
    CHECK(verifyEcdsa(NID_secp384r1, e.extra.sign384.pub, 97, digest48, &o[4], o.size() - 4));

    uint8_t priv[48], pub[97], z[48];
    b.crypto.generateKey(hsm::Algorithm::P256, priv, pub);
    CHECK(b.apdu(cat({0, 0x87, 0x11, 0x9D, 69, 0x7C, 67, 0x85, 65}, Bytes(pub, pub + 65)), &o) == 0x9000);
    CHECK(b.crypto.ecdh(hsm::Algorithm::P256, priv, s.keys[2].pub, z) && !memcmp(z, &o[4], 32));
    b.crypto.generateKey(hsm::Algorithm::P384, priv, pub);
    CHECK(b.apdu(cat({0, 0x87, 0x14, 0x84, 101, 0x7C, 99, 0x85, 97}, Bytes(pub, pub + 97)), &o) == 0x9000);
    CHECK(b.crypto.ecdh(hsm::Algorithm::P384, priv, e.extra.ecdh384.pub, z) && !memcmp(z, &o[4], 48));

    Bytes m(256, 0x11), want(256);
    m[0] = 0;
    CHECK(b.crypto.rsaPrivate(e.extra.rsa.primes, e.extra.rsa.modulus, m.data(), want.data()));
    const Bytes body = cat({0x7C, 0x82, 1, 4, 0x81, 0x82, 1, 0}, m);
    CHECK(b.apdu(cat({0x10, 0x87, 7, 0x83, 200}, Bytes(body.begin(), body.begin() + 200))) == 0x9000);
    CHECK(b.apdu(cat({0, 0x87, 7, 0x83, 64}, Bytes(body.begin() + 200, body.end())), &o) == 0x9000);
    CHECK(o.size() == 264 && !memcmp(&o[8], want.data(), 256));

    CHECK(b.login(p, 0x80) == 0x9000);
    for (const hsm::SecretKey &k : e.secrets.keys) {
        if (k.serial == 0) continue;
        const Bytes serial = {(uint8_t)(k.serial >> 24), (uint8_t)(k.serial >> 16), (uint8_t)(k.serial >> 8), (uint8_t)k.serial};
        CHECK(b.apdu({0x80, 0x15, 0, 0}) == 0x9000);
        if (k.type == hsm::SecretKey::Hmac) {
            CHECK(b.apdu({0x80, 0x16, 0, 0, 3, 'a', 'b', 'c'}) == 0x9000);
            CHECK(b.apdu(cat({0x80, 0x17, 1, 0, 4}, serial), &o) == 0x9000);
            b.crypto.hmac(hsm::Crypto::Hash::Sha256, k.value, k.valueLen, (const uint8_t *)"abc", 3, want.data());
            CHECK(o == Bytes(want.begin(), want.begin() + 32));
        } else if (k.type == hsm::SecretKey::AesGcm) {
            uint8_t iv[12] = {}, text[16] = {}, tag[16];
            CHECK(b.apdu(cat({0x80, 0x16, 0, 0, 28}, Bytes(28))) == 0x9000);
            CHECK(b.apdu(cat(cat({0x80, 0x17, 3, 0, 10}, serial), {12, 0, 0, 0, 0, 16}), &o) == 0x9000);
            CHECK(b.apdu({0x80, 0x18, 0, 0}, &o) == 0x9000 && o.size() == 32);
            b.crypto.gcmEncrypt(k.value, k.valueLen, iv, 12, iv, 0, text, 16, tag, 16);
            CHECK(!memcmp(o.data(), text, 16) && !memcmp(&o[16], tag, 16));
        }
    }
    CHECK(b.apdu({0, 0x20, 0xFF, 0x80}) == 0x9000 && b.apdu({0x80, 0x20, 0xFF, 0x80}) == 0x9000);
}

static const char kPin[] = "654321", kPuk[] = "87654321";

// Plain storage as earlier firmware left it, with its own PIN and PUK, two
// secret keys, and one wrong attempt at each of PIN and PUK.
static void makePlain(Board &b) {
    CHECK(b.restart());
    CHECK(b.change(0x24, 0x80, "123456", kPin) == 0x9000 && b.change(0x24, 0x81, "12345678", kPuk) == 0x9000);
    CHECK(b.login(kPin, 0x80) == 0x9000);
    CHECK(b.apdu({0x80, 0x12, 0, 0, 7, 2, 48, 0, 0, 2, 'h', 'm'}) == 0x9000);
    CHECK(b.apdu({0x80, 0x12, 0, 0, 7, 1, 32, 4, 0, 2, 'a', 'e'}) == 0x9000);
    CHECK(b.change(0x24, 0x81, "00000000", kPuk) == 0x63C2 && b.login("000000") == 0x63C2);
    CHECK(b.card().protection() == PivCard::Protection::None);
}

static void testChip() {
    // The CRC of a real answer from the chip on a Giga R1
    const uint8_t answer[] = {0x23, 0x33, 0, 0x33, 0, 0x33, 0, 0x1C, 0, 0x1C, 0, 0x1C, 0, 0x1C, 0, 0x1C, 0,
                              0x3C, 0, 0x3C, 0, 0x3C, 0, 0x3C, 0, 0x3C, 0, 0x3C, 0, 0x3C, 0, 0x1C, 0};
    CHECK(hsm::Atecc::crc(answer, sizeof(answer)) == 0x573A);

    HostCrypto crypto;
    PowerCut power;
    // Anything but the factory configuration must never be locked.
    for (int i = 16; i < 128; i++) {
        SimAtecc sim(power);
        hsm::Atecc chip(sim);
        CHECK(chip.state() == SecureElement::State::Unset);
        sim.config[i] ^= 0x01;
        CHECK(chip.state() == SecureElement::State::Unusable && !chip.setUp(crypto) && sim.locks == 0);
    }
    { // The good case, and that it cannot be repeated
        SimAtecc sim(power);
        hsm::Atecc chip(sim);
        uint8_t in[32] = {1}, a[32], b[32], c[32];
        uint32_t uses;
        CHECK(!chip.mac(false, in, a) && !chip.hasSecrets(crypto));
        CHECK(chip.setUp(crypto) && sim.locks == 2 && chip.state() == SecureElement::State::Ready);
        CHECK(memcmp(sim.slots[4], sim.slots[7], 32) && chip.hasSecrets(crypto));
        const uint32_t before = sim.counter;
        CHECK(chip.mac(false, in, a) && chip.mac(false, in, b) && !memcmp(a, b, 32) && sim.counter == before);
        CHECK(chip.mac(true, in, c) && memcmp(a, c, 32) && sim.counter == before + 1);
        CHECK(chip.uses(uses) && uses == before + 1);
        uint8_t secret[32];
        memcpy(secret, sim.slots[4], 32);
        CHECK(!chip.setUp(crypto) && sim.locks == 2 && !memcmp(secret, sim.slots[4], 32));
        sim.counter = hsm::Atecc::kMaxUses;
        CHECK(!chip.mac(true, in, c) && chip.mac(false, in, a));
    }
    { // Locked by someone who forgot to write the secrets
        SimAtecc sim(power);
        hsm::Atecc chip(sim);
        sim.config[86] = sim.config[87] = 0;
        CHECK(chip.state() == SecureElement::State::Ready && !chip.hasSecrets(crypto));
        memset(sim.slots[4], 7, 32);
        CHECK(!chip.hasSecrets(crypto));
        memset(sim.slots[7], 0, 32);
        CHECK(!chip.hasSecrets(crypto));
        memset(sim.slots[7], 8, 32);
        CHECK(chip.hasSecrets(crypto));
    }
    { // Damaged transfers: never a wrong answer, and setting up can be repeated
        int finished = 0;
        for (int i = 0; i < 300; i++) {
            SimAtecc sim(power);
            hsm::Atecc chip(sim);
            sim.noise = 5 + i % 60;
            const bool ok = chip.setUp(crypto);
            CHECK(!ok || sim.locks == 2);
            finished += ok;
            sim.noise = 0;
            const auto s = chip.state();
            if (s != SecureElement::State::Ready) CHECK(chip.setUp(crypto));
            CHECK(sim.locks == 2 && chip.hasSecrets(crypto));
            uint8_t in[32] = {(uint8_t)i}, good[32], got[32];
            CHECK(chip.mac(false, in, good));
            sim.noise = 6;
            for (int j = 0; j < 20; j++) CHECK(!chip.mac(false, in, got) || !memcmp(good, got, 32));
        }
        CHECK(finished > 20);
    }
}

static void testEncryption() {
    Board b;
    makePlain(b);
    const Expected e(b);
    Board plain;
    plain.copyFrom(b);
    CHECK(leaks(e, b));

    // Refused, or no usable chip: nothing changes
    const Bytes before = b.flash.bytes;
    b.approver.allow = false;
    CHECK(b.encrypt() == 0x6985 && b.approver.last.action == hsm::ApprovalRequest::LockChipAndEncrypt);
    b.approver.allow = true;
    b.simulated.missing = true;
    const int calls = b.approver.calls;
    CHECK(b.encrypt() == 0x6A82);
    b.simulated.missing = false;
    b.simulated.config[30] ^= 1;
    CHECK(b.encrypt() == 0x6A82 && b.approver.calls == calls);
    b.simulated.config[30] ^= 1;
    CHECK(b.flash.bytes == before && b.simulated.locks == 0);

    CHECK(b.encrypt() == 0x9000 && b.simulated.locks == 2);
    CHECK(b.card().protection() == PivCard::Protection::Full && !leaks(e, b));
    CHECK(b.encrypt() == 0x9000 && b.approver.calls == calls + 1); // already done
    CHECK(b.apdu({0, 0x20, 0, 0x80}) == 0x63C2);                   // attempts are kept
    checkKeys(b, e, kPin);
    CHECK(!leaks(e, &b.card(), sizeof(PivCard))); // logged out: nothing in RAM either
    CHECK(b.restart() && b.card().protection() == PivCard::Protection::Full);
    checkKeys(b, e, kPin);
    CHECK(!leaks(e, b));

    // Keys are plain in RAM only while they are being used
    CHECK(b.login(kPin) == 0x9000 && b.login(kPin, 0x80) == 0x9000 && !leaks(e, &b.card(), sizeof(PivCard)));

    // The master key stays until the last login ends
    CHECK(b.card().unlocked() && b.apdu({0, 0x20, 0xFF, 0x80}) == 0x9000 && b.card().unlocked());
    CHECK(b.apdu({0x80, 0x20, 0xFF, 0x80}) == 0x9000 && !b.card().unlocked());

    // Each login uses one count
    const uint32_t uses = b.simulated.counter;
    CHECK(b.login(kPin) == 0x9000 && b.login("111111") == 0x63C2 && b.simulated.counter == uses + 2);

    // Changing and unblocking the PIN
    CHECK(b.change(0x24, 0x80, kPin, "222222") == 0x9000 && b.login(kPin) == 0x63C2);
    checkKeys(b, e, "222222");
    for (int i = 0; i < 3; i++) b.login("000000");
    CHECK(b.login("222222") == 0x6983);
    CHECK(b.change(0x2C, 0x80, kPuk, "33333333") == 0x9000);
    CHECK(b.apdu(cat({0, 0x87, 0x11, 0x9A, 36, 0x7C, 34, 0x81, 32}, Bytes(32))) == 0x6982); // the PUK is no login
    CHECK(!b.card().unlocked() && b.change(0x24, 0x81, kPuk, "12121212") == 0x9000 && !b.card().unlocked());
    CHECK(b.restart());
    checkKeys(b, e, "33333333");
    CHECK(b.change(0x2C, 0x80, "12121212", kPin) == 0x9000);
    checkKeys(b, e, kPin);

    // A chip that does not answer costs no attempts
    b.simulated.missing = true;
    for (int i = 0; i < 5; i++) CHECK(b.login(kPin) == 0x6F00);
    CHECK(b.change(0x24, 0x80, kPin, "444444") == 0x6F00 && b.change(0x2C, 0x80, "12121212", "444444") == 0x6F00);
    CHECK(b.apdu({0, 0x20, 0, 0x80}) == 0x63C3 && b.restart() && b.card().ready());
    CHECK(b.login(kPin) == 0x6F00);
    b.simulated.missing = false;
    checkKeys(b, e, kPin);

    // A copy of the flash is useless with another board's chip
    Board other;
    other.copyFrom(b);
    memset(other.simulated.slots[4], 9, 32);
    CHECK(other.restart() && other.login(kPin) == 0x63C2);
    other.copyFrom(b);
    memset(other.simulated.slots[7], 9, 32);
    CHECK(other.restart() && other.login(kPin) == 0x63C2);

    { // Values cannot be moved or relabelled in flash, even with a valid checksum
        hsm::FlashStore store(b.flash);
        hsm::CardState s;
        hsm::CardSeals cs;
        hsm::ExtraKeys x;
        hsm::ExtraSeals xs;
        hsm::SecretTable t;
        hsm::SecretSeals ts;
        CHECK(store.load(s, cs) && store.loadExtra(x, xs) && store.loadSecrets(t, ts));
        t.keys[0].flags |= hsm::SecretKey::Exportable;
        std::swap(s.keys[0], s.keys[1]);
        std::swap(cs.keys[0], cs.keys[1]);
        CHECK(store.save(s, cs) && store.saveSecrets(t, ts, nullptr));
        CHECK(b.restart() && b.login(kPin) == 0x9000);
        CHECK(b.apdu(cat({0, 0x87, 0x11, 0x9A, 36, 0x7C, 34, 0x81, 32}, Bytes(32))) == 0x6F00);
        CHECK(b.login(kPin, 0x80) == 0x9000 && b.apdu({0x80, 0x15, 0, 0}) == 0x9000);
        const uint32_t n = t.keys[0].serial;
        CHECK(b.apdu({0x80, 0x17, 1, 0, 4, (uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n}) == 0x6F00);
    }

    // A factory reset needs the chip, and gives an encrypted card with new keys
    for (int i = 0; i < 3; i++) b.login("000000"), b.change(0x24, 0x81, "00000000", kPuk);
    b.simulated.missing = true;
    CHECK(b.apdu({0, 0xFB, 0, 0}) == 0x6F00);
    b.simulated.missing = false;
    CHECK(b.apdu({0, 0xFB, 0, 0}) == 0x9000 && b.card().protection() == PivCard::Protection::Full && b.card().hasExtraKeys());
    CHECK(b.login("123456") == 0x9000 && b.restart() && b.login("123456") == 0x9000);
    CHECK(b.card().hasExtraKeys() && b.card().protection() == PivCard::Protection::Full);

    // Encrypting many times gives different results each time
    Board again;
    again.copyFrom(plain);
    CHECK(again.restart() && again.encrypt() == 0x9000 && again.flash.bytes != b.flash.bytes);
    CHECK(!b.flash.misuse && !again.flash.misuse);
}

// Cuts the power at every step of encrypting, and then at steps of finishing it.
static void testCuts() {
    Board base;
    makePlain(base);
    const Expected e(base);
    int partial = 0, inside = 0;
    bool done = false;
    for (int n = 1; !done; n++) {
        Board b;
        b.copyFrom(base);
        CHECK(b.restart());
        b.power.left = n;
        const unsigned sw = b.encrypt();
        done = !b.power.dead;
        CHECK((sw == 0x9000) == done || b.power.dead);
        CHECK(n < 200);

        Board cut;
        cut.copyFrom(b);
        CHECK(b.restart() && b.card().hasExtraKeys());
        CHECK(b.apdu({0, 0x20, 0, 0x80}) == 0x63C2);
        checkKeys(b, e, kPin); // also finishes encrypting
        if (b.card().protection() == PivCard::Protection::None) {
            CHECK(b.encrypt() == 0x9000); // whatever state the chip is in
            checkKeys(b, e, kPin);
        }
        CHECK(b.card().protection() == PivCard::Protection::Full && b.simulated.locks <= 2);
        CHECK(b.restart() && !leaks(e, b) && !b.flash.misuse);
        CHECK(b.change(0x2C, 0x80, kPuk, "999999") == 0x9000);
        checkKeys(b, e, "999999");

        // The second cut
        Board probe;
        probe.copyFrom(cut);
        CHECK(probe.restart());
        if (probe.card().protection() != PivCard::Protection::Partial) continue;
        partial++;
        for (int m = 1;; m++) {
            Board c;
            c.copyFrom(cut);
            CHECK(c.restart());
            c.power.restore();
            c.power.left = m;
            c.login(kPin);
            if (!c.power.dead) break;
            inside++;
            CHECK(c.restart() && c.card().hasExtraKeys());
            checkKeys(c, e, kPin);
            CHECK(c.restart() && c.card().protection() == PivCard::Protection::Full && !leaks(e, c));
            checkKeys(c, e, kPin);
        }
    }
    CHECK(partial > 3 && inside > 20);
}

// After a PIN or PUK change, the master key encrypted with the old one must be
// gone: otherwise an old default PIN would still open the storage.
static void testOldPins() {
    Board base;
    makePlain(base);
    const Expected e(base);
    CHECK(base.encrypt() == 0x9000);
    for (int i = 0; i < 70; i++) CHECK(base.login(kPin) == 0x9000); // both sectors hold records
    struct Change {
        uint8_t ins, ref;
        const char *old;
    };
    for (const Change &c : {Change{0x24, 0x80, kPin}, Change{0x24, 0x81, kPuk}, Change{0x2C, 0x80, kPuk}}) {
        bool done = false;
        int cuts = 0;
        for (int n = 1; !done; n++) {
            Board b;
            b.copyFrom(base);
            CHECK(b.restart());
            hsm::CardState s;
            hsm::CardSeals seals;
            CHECK(hsm::FlashStore(b.flash).load(s, seals));
            const uint8_t *old = c.ref == 0x80 ? s.pinHash : s.pukHash;
            CHECK(b.flash.contains(old, 32));
            b.power.left = n;
            const unsigned sw = b.change(c.ins, c.ref, c.old, "24682468");
            done = !b.power.dead;
            cuts += !done;
            CHECK(sw == 0x9000 || !done);
            b.power.restore();
            CHECK(done || b.restart());
            // Either the old one still works, or no trace of it is left.
            const bool changed = c.ref == 0x80 ? b.login("24682468") == 0x9000
                                               : b.change(0x2C, 0x80, "24682468", kPin) == 0x9000;
            CHECK(changed || !done);
            CHECK(b.flash.contains(old, 32) == !changed);
            checkKeys(b, e, c.ref == 0x80 && changed ? "24682468" : kPin);
            CHECK(!b.flash.misuse);
        }
        CHECK(cuts >= 3);
    }
}

// Many logins with random power cuts, over several laps of the journal.
static void testJournal() {
    Board b;
    makePlain(b);
    const Expected e(b);
    for (int lap = 0; lap < 2; lap++) {
        CHECK(b.login(kPin) == 0x9000);
        int retries = 3;
        for (int i = 0; i < 400; i++) {
            const bool right = rand() % 3 == 0 || retries == 1;
            if (rand() % 4 == 0) b.power.left = 1 + rand() % 3;
            const unsigned sw = b.login(right ? kPin : "000000");
            if (!b.power.dead) {
                b.power.restore();
                retries = right ? 3 : retries - 1;
                CHECK(sw == (right ? 0x9000u : 0x63C0u + (unsigned)retries));
                continue;
            }
            CHECK(sw != 0x9000 && b.restart());
            const unsigned left = b.apdu({0, 0x20, 0, 0x80}), now = left == 0x6983 ? 0 : left & 0xF;
            // An attempt may be lost, but only a right PIN can give any back.
            CHECK((int)now == retries || (int)now == retries - 1 || (right && now == 3));
            retries = (int)now;
            if (retries == 0) {
                CHECK(b.change(0x2C, 0x80, kPuk, kPin) == 0x9000);
                retries = 3;
            }
        }
        checkKeys(b, e, kPin);
        if (lap == 0) CHECK(b.encrypt() == 0x9000);
    }
    CHECK(b.restart() && !leaks(e, b) && !b.flash.misuse);
    checkKeys(b, e, kPin);
}

// A flash dump of a real board (0x08160000 to 0x081FFFFF) with plain storage.
static void testImage(const char *path, const char *p) {
    Board b;
    FILE *f = fopen(path, "rb");
    CHECK(f && fread(b.flash.bytes.data(), 1, SimFlash::kSize, f) == SimFlash::kSize);
    if (f) fclose(f);
    const Expected e(b);
    const Bytes before = b.flash.bytes;
    CHECK(b.restart() && b.card().hasExtraKeys() && b.flash.bytes == before);
    checkKeys(b, e, p);
    CHECK(b.encrypt() == 0x9000 && b.restart());
    checkKeys(b, e, p);
    CHECK(!leaks(e, b) && !b.flash.misuse);
}

int main(int argc, char **argv) {
    const std::string mode = argc > 1 ? argv[1] : "chip";
    setvbuf(stdout, nullptr, _IOLBF, 0);
    srand(argc == 3 ? (unsigned)atoi(argv[2]) : 1);
    if (mode == "chip") testChip(), testEncryption(), testOldPins();
    if (mode == "cuts") testCuts();
    if (mode == "journal") testJournal();
    if (mode == "image" && argc == 4) testImage(argv[2], argv[3]);
    printf("storage %s: %d checks, %d failures\n", mode.c_str(), checks, failures);
    return failures != 0;
}
