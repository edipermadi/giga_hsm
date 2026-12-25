// OpenSSL and file/memory stand-ins for the board's crypto and flash.
#pragma once
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <string.h>

#include <string>

#include "../../src/hsm_types.h"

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

private:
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
    bool load(hsm::CardState &s) override {
        if (valid) s = saved;
        return valid;
    }
    bool save(const hsm::CardState &s) override {
        if (failSaves) return false;
        saved = s;
        valid = true;
        saves++;
        return true;
    }
    bool loadExtra(hsm::ExtraKeys &k) override {
        if (extraValid) k = extra;
        return extraValid;
    }
    bool saveExtra(const hsm::ExtraKeys &k) override {
        extra = k;
        return extraValid = !failSaves;
    }
    bool wipe() override {
        valid = extraValid = false;
        return true;
    }
    hsm::CardState saved;
    hsm::ExtraKeys extra;
    bool valid = false, extraValid = false, failSaves = false;
    int saves = 0;
};

class FileStore : public hsm::Store {
public:
    explicit FileStore(const char *path) : _path(path) {}
    bool load(hsm::CardState &s) override { return get(_path, &s, sizeof(s)); }
    bool save(const hsm::CardState &s) override { return put(_path, &s, sizeof(s)); }
    bool loadExtra(hsm::ExtraKeys &k) override { return get(_path + ".extra", &k, sizeof(k)); }
    bool saveExtra(const hsm::ExtraKeys &k) override { return put(_path + ".extra", &k, sizeof(k)); }
    bool wipe() override {
        remove((_path + ".extra").c_str());
        return remove(_path.c_str()) == 0;
    }

private:
    static bool get(const std::string &path, void *data, size_t len) {
        FILE *f = fopen(path.c_str(), "rb");
        if (!f) return false;
        bool ok = fread(data, len, 1, f) == 1;
        fclose(f);
        return ok;
    }
    static bool put(const std::string &path, const void *data, size_t len) {
        FILE *f = fopen(path.c_str(), "wb");
        if (!f) return false;
        bool ok = fwrite(data, len, 1, f) == 1;
        return fclose(f) == 0 && ok;
    }
    std::string _path;
};
