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
    bool loadSecrets(hsm::SecretTable &k) override {
        if (secretsValid) k = secrets;
        return secretsValid;
    }
    bool saveSecrets(const hsm::SecretTable &k, hsm::Progress) override {
        if (failSaves) return false;
        secrets = k;
        return secretsValid = true;
    }
    bool wipe(hsm::Progress) override {
        valid = extraValid = secretsValid = false;
        return true;
    }
    hsm::CardState saved;
    hsm::ExtraKeys extra;
    hsm::SecretTable secrets;
    bool valid = false, extraValid = false, secretsValid = false, failSaves = false;
    int saves = 0;
};

class FileStore : public hsm::Store {
public:
    explicit FileStore(const char *path) : _path(path) {}
    bool load(hsm::CardState &s) override { return get(_path, &s, sizeof(s)); }
    bool save(const hsm::CardState &s) override { return put(_path, &s, sizeof(s)); }
    bool loadExtra(hsm::ExtraKeys &k) override { return get(_path + ".extra", &k, sizeof(k)); }
    bool saveExtra(const hsm::ExtraKeys &k) override { return put(_path + ".extra", &k, sizeof(k)); }
    bool loadSecrets(hsm::SecretTable &k) override { return get(_path + ".secrets", &k, sizeof(k)); }
    bool saveSecrets(const hsm::SecretTable &k, hsm::Progress) override {
        return put(_path + ".secrets", &k, sizeof(k));
    }
    bool wipe(hsm::Progress) override {
        remove((_path + ".extra").c_str());
        remove((_path + ".secrets").c_str());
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
