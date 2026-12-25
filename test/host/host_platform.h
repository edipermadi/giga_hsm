// OpenSSL and file/memory stand-ins for the board's crypto and flash.
#pragma once
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <string.h>

#include <string>
#include <vector>

#include "../../src/atecc.h"
#include "../../src/flash_store.h"

#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

class HostCrypto : public hsm::Crypto {
public:
    bool random(uint8_t *out, size_t len) override { return RAND_bytes(out, (int)len) == 1; }
    bool sha256(const uint8_t *in, size_t len, uint8_t out[32]) override {
        return EVP_Digest(in, len, out, nullptr, EVP_sha256(), nullptr) == 1;
    }
    bool generateKey(hsm::Algorithm alg, uint8_t *priv, uint8_t *pub) override {
        const int len = fieldLen(alg);
        EC_KEY *k = EC_KEY_new_by_curve_name(nid(alg));
        bool ok = EC_KEY_generate_key(k) == 1 &&
                  BN_bn2binpad(EC_KEY_get0_private_key(k), priv, len) == len &&
                  EC_POINT_point2oct(EC_KEY_get0_group(k), EC_KEY_get0_public_key(k),
                                     POINT_CONVERSION_UNCOMPRESSED, pub, 2 * len + 1,
                                     nullptr) == (size_t)(2 * len + 1);
        EC_KEY_free(k);
        return ok;
    }
    bool sign(hsm::Algorithm alg, const uint8_t *priv, const uint8_t *digest, size_t digestLen,
              uint8_t *sig, size_t *sigLen) override {
        EC_KEY *k = load(alg, priv);
        unsigned n = 0;
        bool ok = ECDSA_sign(0, digest, (int)digestLen, sig, &n, k) == 1;
        *sigLen = n;
        EC_KEY_free(k);
        return ok;
    }
    bool ecdh(hsm::Algorithm alg, const uint8_t *priv, const uint8_t *peer, uint8_t *out) override {
        const int len = fieldLen(alg);
        EC_KEY *k = load(alg, priv);
        const EC_GROUP *g = EC_KEY_get0_group(k);
        EC_POINT *p = EC_POINT_new(g);
        bool ok = EC_POINT_oct2point(g, p, peer, 2 * len + 1, nullptr) == 1 && // checks the curve
                  ECDH_compute_key(out, len, p, k, nullptr) == len;
        EC_POINT_free(p);
        EC_KEY_free(k);
        return ok;
    }
    bool generateRsa(uint8_t primes[256], uint8_t modulus[256], hsm::Progress progress) override {
        if (progress) progress();
        EVP_PKEY *k = EVP_RSA_gen(2048);
        const RSA *r = EVP_PKEY_get0_RSA(k);
        bool ok = BN_bn2binpad(RSA_get0_p(r), primes, 128) == 128 &&
                  BN_bn2binpad(RSA_get0_q(r), primes + 128, 128) == 128 &&
                  BN_bn2binpad(RSA_get0_n(r), modulus, 256) == 256;
        EVP_PKEY_free(k);
        return ok;
    }
    bool rsaPrivate(const uint8_t primes[256], const uint8_t modulus[256], const uint8_t in[256],
                    uint8_t out[256]) override {
        BN_CTX *c = BN_CTX_new();
        BN_CTX_start(c);
        BIGNUM *p = BN_CTX_get(c), *q = BN_CTX_get(c), *n = BN_CTX_get(c), *e = BN_CTX_get(c),
               *phi = BN_CTX_get(c), *x = BN_CTX_get(c);
        BN_bin2bn(primes, 128, p);
        BN_bin2bn(primes + 128, 128, q);
        BN_bin2bn(modulus, 256, n);
        BN_bin2bn(in, 256, x);
        BN_set_word(e, 65537);
        BN_sub_word(p, 1);
        BN_sub_word(q, 1);
        BN_mul(phi, p, q, c);
        bool ok = BN_cmp(x, n) < 0 && BN_mod_inverse(e, e, phi, c) && BN_mod_exp(x, x, e, n, c) &&
                  BN_bn2binpad(x, out, 256) == 256;
        BN_CTX_end(c);
        BN_CTX_free(c);
        return ok;
    }

    bool hmac(Hash hash, const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len,
              uint8_t *out) override {
        const EVP_MD *md = hash == Hash::Sha256 ? EVP_sha256() : hash == Hash::Sha384 ? EVP_sha384() : EVP_sha512();
        return HMAC(md, key, (int)keyLen, in, len, out, nullptr) != nullptr;
    }
    bool cmac(const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len, uint8_t out[16]) override {
        const char *cipher = keyLen == 16 ? "AES-128-CBC" : keyLen == 24 ? "AES-192-CBC" : "AES-256-CBC";
        size_t n = 0;
        return EVP_Q_mac(nullptr, "CMAC", nullptr, cipher, nullptr, key, keyLen, in, len, out, 16, &n) && n == 16;
    }
    bool aesBlock(bool encrypt, const uint8_t *key, size_t keyLen, const uint8_t in[16],
                  uint8_t out[16]) override {
        const EVP_CIPHER *type = keyLen == 16 ? EVP_aes_128_ecb() : keyLen == 24 ? EVP_aes_192_ecb() : EVP_aes_256_ecb();
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
        int n = 0;
        const bool ok = EVP_CipherInit_ex(c, type, nullptr, key, nullptr, encrypt) == 1 &&
                        EVP_CIPHER_CTX_set_padding(c, 0) == 1 && EVP_CipherUpdate(c, out, &n, in, 16) == 1 && n == 16;
        EVP_CIPHER_CTX_free(c);
        return ok;
    }
    bool gcmEncrypt(const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                    const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len, uint8_t *tag,
                    size_t tagLen) override {
        return gcm(true, key, keyLen, iv, ivLen, aad, aadLen, text, len, tag, tagLen);
    }
    bool gcmDecrypt(const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                    const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len,
                    const uint8_t *tag, size_t tagLen) override {
        return gcm(false, key, keyLen, iv, ivLen, aad, aadLen, text, len, (uint8_t *)tag, tagLen);
    }

private:
    static bool gcm(bool enc, const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                    const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len, uint8_t *tag,
                    size_t tagLen) {
        const EVP_CIPHER *type = keyLen == 16 ? EVP_aes_128_gcm() : keyLen == 24 ? EVP_aes_192_gcm() : EVP_aes_256_gcm();
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
        int n = 0;
        uint8_t end[16];
        bool ok = EVP_CipherInit_ex(c, type, nullptr, nullptr, nullptr, enc) == 1 &&
                  EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, (int)ivLen, nullptr) == 1 &&
                  EVP_CipherInit_ex(c, nullptr, nullptr, key, iv, enc) == 1 &&
                  (aadLen == 0 || EVP_CipherUpdate(c, nullptr, &n, aad, (int)aadLen) == 1) &&
                  (len == 0 || EVP_CipherUpdate(c, text, &n, text, (int)len) == 1) &&
                  (enc || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, (int)tagLen, tag) == 1) &&
                  EVP_CipherFinal_ex(c, end, &n) == 1 &&
                  (!enc || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, (int)tagLen, tag) == 1);
        EVP_CIPHER_CTX_free(c);
        return ok;
    }
    static int nid(hsm::Algorithm a) {
        return a == hsm::Algorithm::P256 ? NID_X9_62_prime256v1 : NID_secp384r1;
    }
    static int fieldLen(hsm::Algorithm a) { return a == hsm::Algorithm::P256 ? 32 : 48; }
    static EC_KEY *load(hsm::Algorithm alg, const uint8_t *priv) {
        EC_KEY *k = EC_KEY_new_by_curve_name(nid(alg));
        BIGNUM *d = BN_bin2bn(priv, fieldLen(alg), nullptr);
        EC_KEY_set_private_key(k, d);
        BN_free(d);
        return k;
    }
};

class HostApprover : public hsm::Approver {
public:
    bool approve(const hsm::ApprovalRequest &r) override {
        calls++;
        last = r;
        return allow;
    }
    bool allow = true;
    int calls = 0;
    hsm::ApprovalRequest last = {};
};

class MemStore : public hsm::Store {
public:
    bool load(hsm::CardState &s, hsm::CardSeals &e) override {
        if (valid) s = saved, e = seals;
        return valid;
    }
    bool save(const hsm::CardState &s, const hsm::CardSeals &e) override {
        if (failSaves) return false;
        saved = s, seals = e;
        valid = true;
        saves++;
        return true;
    }
    bool loadExtra(hsm::ExtraKeys &k, hsm::ExtraSeals &e) override {
        if (extraValid) k = extra, e = extraSeals;
        return extraValid;
    }
    bool saveExtra(const hsm::ExtraKeys &k, const hsm::ExtraSeals &e) override {
        if (failSaves) return false;
        extra = k, extraSeals = e;
        return extraValid = true;
    }
    bool loadSecrets(hsm::SecretTable &k, hsm::SecretSeals &e) override {
        if (secretsValid) k = secrets, e = secretSeals;
        return secretsValid;
    }
    bool saveSecrets(const hsm::SecretTable &k, const hsm::SecretSeals &e, hsm::Progress) override {
        if (failSaves) return false;
        secrets = k, secretSeals = e;
        return secretsValid = true;
    }
    bool wipe(hsm::Progress) override {
        valid = extraValid = secretsValid = false;
        return true;
    }
    hsm::CardState saved;
    hsm::CardSeals seals;
    hsm::ExtraKeys extra;
    hsm::ExtraSeals extraSeals;
    hsm::SecretTable secrets;
    hsm::SecretSeals secretSeals;
    bool valid = false, extraValid = false, secretsValid = false, failSaves = false;
    int saves = 0;
};

// Cuts the power at the given step. From then on nothing works until it is restored.
struct PowerCut {
    int left = -1; // steps until the cut; negative for never
    bool dead = false;
    int steps = 0;
    // True if this step is the one interrupted
    bool step() {
        steps++;
        if (left > 0 && --left == 0) return dead = true;
        return false;
    }
    void restore() { left = -1, dead = false, steps = 0; }
};

// The STM32's flash. Writes and erases stop halfway when the power is cut, and
// can leave a unit that cannot be read.
class SimFlash : public hsm::Flash {
public:
    static constexpr uint32_t kStart = hsm::FlashStore::kSecretBase, kSize = hsm::FlashStore::kEnd - kStart;
    explicit SimFlash(PowerCut &power) : bytes(kSize, 0xFF), bad(kSize / kUnit, 0), _power(power) {}

    bool read(void *out, uint32_t address, size_t len) override {
        if (_power.dead || !inside(address, len)) return false;
        for (size_t i = (address - kStart) / kUnit; i < (address - kStart + len) / kUnit; i++) {
            if (bad[i]) return false;
        }
        memcpy(out, &bytes[address - kStart], len);
        return true;
    }
    bool program(const void *data, uint32_t address, size_t len) override {
        if (_power.dead || !inside(address, len)) return false;
        const uint32_t pos = address - kStart, units = (uint32_t)len / kUnit;
        for (size_t i = 0; i < len; i++) {
            if (bytes[pos + i] != 0xFF) misuse = true; // must be erased first
        }
        const bool cut = _power.step();
        const uint32_t done = cut ? (uint32_t)rand() % (units + 1) : units;
        memcpy(&bytes[pos], data, done * kUnit);
        if (cut && done < units && rand() % 2) bad[pos / kUnit + done] = 1;
        return !cut;
    }
    bool erase(uint32_t address) override {
        if (_power.dead || !inside(address, kSectorSize) || address % kSectorSize) return false;
        const bool cut = _power.step();
        const uint32_t pos = address - kStart, units = kSectorSize / kUnit;
        // Interrupted: nothing, everything, or random units erased, some of them unreadable
        const int how = cut ? rand() % 3 : 1;
        for (uint32_t i = 0; i < units && how; i++) {
            const bool gone = how == 1 || rand() % 2;
            if (gone) memset(&bytes[pos + i * kUnit], 0xFF, kUnit);
            bad[pos / kUnit + i] = how == 2 && rand() % 8 == 0;
        }
        return !cut;
    }
    bool contains(const void *what, size_t len) const {
        return memmem(bytes.data(), bytes.size(), what, len) != nullptr;
    }
    std::vector<uint8_t> bytes, bad;
    bool misuse = false;

private:
    static bool inside(uint32_t address, size_t len) {
        return address >= kStart && address % kUnit == 0 && len % kUnit == 0 && address + len <= kStart + kSize;
    }
    PowerCut &_power;
};

// An ATECC608A as seen over I2C, with the locking rules of its datasheet.
class SimAtecc : public hsm::AteccBus {
public:
    explicit SimAtecc(PowerCut &power) : _power(power) {
        static const uint8_t kHead[16] = {0x01, 0x23, 1, 2, 0, 0, 0x60, 3, 4, 5, 6, 7, 0xEE, 0x61, 0x51, 0};
        // As read from a new Giga R1
        static const char kRest[] =
            "C0000000" "83208720" "8F20C48F" "8F8F8F8F" "9F8FAF8F" "00000000" "00000000" "00000000"
            "0000AF8F" "FFFFFFFF" "00000000" "FFFFFFFF" "00000000" "00000000" "00000000" "00000000"
            "00000000" "00005555" "FFFF0000" "00000000" "33003300" "33001C00" "1C001C00" "1C001C00"
            "3C003C00" "3C003C00" "3C003C00" "3C001C00";
        memcpy(config, kHead, 16);
        for (int i = 0; i < 112; i++) config[16 + i] = (uint8_t)std::stoi(std::string(kRest + 2 * i, 2), nullptr, 16);
        memset(slots, 0xFF, sizeof(slots));
    }
    // Locked, with secrets that depend only on `seed`
    void lockWith(uint8_t seed) {
        memset(slots[4], seed, 32);
        memset(slots[7], seed ^ 0x55, 32);
        config[86] = config[87] = 0;
    }
    bool locked(int which) const { return config[which] != 0x55; }

    void wake() override {
        if (missing || _power.dead) return;
        _awake = true;
        _out = {0x04, 0x11, 0x33, 0x43};
    }
    void wait(unsigned) override {}
    bool read(uint8_t *data, size_t len) override {
        if (!_awake || _power.dead || fail()) return false;
        if (_busy > 0) return _busy--, false;
        for (size_t i = 0; i < len; i++) data[i] = i < _out.size() ? _out[i] : 0xFF;
        if (len && noise && rand() % noise == 0) data[rand() % len] ^= 0x10;
        return true;
    }
    bool write(const uint8_t *data, size_t len) override {
        if (!_awake || _power.dead || fail()) return false;
        if (data[0] == 0x01) return _awake = false, true;
        std::vector<uint8_t> p(data + 1, data + len);
        if (data[0] != 0x03 || p.size() < 7 || p[0] != p.size()) return false;
        if (noise && rand() % noise == 0) p[rand() % p.size()] ^= 0x10;
        _busy = 2;
        const uint16_t sum = hsm::Atecc::crc(p.data(), p.size() - 2);
        if ((p[p.size() - 2] | p[p.size() - 1] << 8) != sum) return reply({0xFF}), true;
        run(p[1], p[2], (uint16_t)(p[3] | p[4] << 8), p.data() + 5, p.size() - 7);
        return true;
    }

    uint8_t config[128], slots[16][32];
    uint32_t counter = 0;
    int locks = 0, macs = 0;
    bool missing = false;
    int noise = 0; // one transfer in this many is damaged or lost

private:
    bool fail() { return missing || (noise && rand() % noise == 0); }
    void reply(std::vector<uint8_t> d) {
        d.insert(d.begin(), (uint8_t)(d.size() + 3));
        const uint16_t sum = hsm::Atecc::crc(d.data(), d.size());
        d.push_back((uint8_t)sum);
        d.push_back((uint8_t)(sum >> 8));
        _out = d;
    }
    void run(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *data, size_t len) {
        const bool configLocked = locked(87), dataLocked = locked(86);
        const unsigned slot = p2 >> 3 & 15;
        reply({0x0F}); // unless something below works
        if (op == 0x02 && p1 == 0x80 && p2 < 32) {
            reply(std::vector<uint8_t>(config + p2 * 4, config + p2 * 4 + 32));
        } else if (op == 0x1B) {
            std::vector<uint8_t> r(32);
            for (size_t i = 0; i < 32; i++) r[i] = configLocked ? (uint8_t)rand() : i % 4 < 2 ? 0xFF : 0;
            reply(r);
        } else if (op == 0x12 && p1 == 0x82 && len == 32) {
            if (!configLocked || dataLocked) return; // all slots used here are never writable later
            if (_power.step()) return;
            memcpy(slots[slot], data, 32);
            reply({0});
        } else if (op == 0x17 && p1 == 0x00) {
            if (configLocked) return;
            if (p2 != hsm::Atecc::crc(config, 128)) return;
            if (_power.step()) return;
            config[87] = 0, locks++;
            reply({0});
            _power.step(); // locked, but the answer never arrives
        } else if (op == 0x17 && p1 == 0x81) {
            if (!configLocked || dataLocked) return;
            if (_power.step()) return;
            config[86] = 0, locks++;
            reply({0});
            _power.step();
        } else if (op == 0x08 && p1 == 0 && p2 < 16 && len == 32) {
            if (!dataLocked) return;
            const uint16_t slotConfig = (uint16_t)(config[20 + 2 * p2] | config[21 + 2 * p2] << 8);
            if (slotConfig & 0x20) { // limited use
                if (counter >= 2097151) return;
                counter++;
            }
            macs++;
            uint8_t m[88] = {}, d[32];
            memcpy(m, slots[p2], 32);
            memcpy(m + 32, data, 32);
            m[64] = 0x08, m[66] = (uint8_t)p2;
            m[79] = config[12], m[84] = config[0], m[85] = config[1];
            EVP_Digest(m, sizeof(m), d, nullptr, EVP_sha256(), nullptr);
            reply(std::vector<uint8_t>(d, d + 32));
        } else if (op == 0x24 && p1 == 0 && p2 == 0) {
            reply({(uint8_t)counter, (uint8_t)(counter >> 8), (uint8_t)(counter >> 16), 0});
        }
    }
    PowerCut &_power;
    bool _awake = false;
    int _busy = 0;
    std::vector<uint8_t> _out;
};

// Keeps the simulated board's flash in a file.
class FileFlash : public SimFlash {
public:
    FileFlash(PowerCut &power, const char *path) : SimFlash(power), _path(path) {
        if (FILE *f = fopen(path, "rb")) {
            if (fread(bytes.data(), 1, bytes.size(), f) != bytes.size()) abort();
            fclose(f);
        }
    }
    bool program(const void *data, uint32_t address, size_t len) override {
        return SimFlash::program(data, address, len) && store();
    }
    bool erase(uint32_t address) override { return SimFlash::erase(address) && store(); }

private:
    bool store() {
        FILE *f = fopen(_path.c_str(), "wb");
        if (!f) return false;
        const bool ok = fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
        return fclose(f) == 0 && ok;
    }
    std::string _path;
};
