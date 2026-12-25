// OpenSSL and file/memory stand-ins for the board's crypto and flash.
#pragma once
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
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
    bool generateKey(uint8_t priv[32], uint8_t pub[65]) override {
        EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        bool ok = EC_KEY_generate_key(k) == 1 &&
                  BN_bn2binpad(EC_KEY_get0_private_key(k), priv, 32) == 32 &&
                  EC_POINT_point2oct(EC_KEY_get0_group(k), EC_KEY_get0_public_key(k),
                                     POINT_CONVERSION_UNCOMPRESSED, pub, 65, nullptr) == 65;
        EC_KEY_free(k);
        return ok;
    }
    bool sign(const uint8_t priv[32], const uint8_t *digest, size_t digestLen, uint8_t *sig,
              size_t *sigLen) override {
        EC_KEY *k = load(priv);
        unsigned n = 0;
        bool ok = ECDSA_sign(0, digest, (int)digestLen, sig, &n, k) == 1;
        *sigLen = n;
        EC_KEY_free(k);
        return ok;
    }
    bool ecdh(const uint8_t priv[32], const uint8_t peer[65], uint8_t out[32]) override {
        EC_KEY *k = load(priv);
        const EC_GROUP *g = EC_KEY_get0_group(k);
        EC_POINT *p = EC_POINT_new(g);
        bool ok = EC_POINT_oct2point(g, p, peer, 65, nullptr) == 1 && // checks the curve
                  ECDH_compute_key(out, 32, p, k, nullptr) == 32;
        EC_POINT_free(p);
        EC_KEY_free(k);
        return ok;
    }

private:
    static EC_KEY *load(const uint8_t priv[32]) {
        EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        BIGNUM *d = BN_bin2bn(priv, 32, nullptr);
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
    bool wipe() override {
        valid = false;
        return true;
    }
    hsm::CardState saved;
    bool valid = false, failSaves = false;
    int saves = 0;
};

class FileStore : public hsm::Store {
public:
    explicit FileStore(const char *path) : _path(path) {}
    bool load(hsm::CardState &s) override {
        FILE *f = fopen(_path.c_str(), "rb");
        if (!f) return false;
        bool ok = fread(&s, sizeof(s), 1, f) == 1;
        fclose(f);
        return ok;
    }
    bool save(const hsm::CardState &s) override {
        FILE *f = fopen(_path.c_str(), "wb");
        if (!f) return false;
        bool ok = fwrite(&s, sizeof(s), 1, f) == 1;
        return fclose(f) == 0 && ok;
    }
    bool wipe() override { return remove(_path.c_str()) == 0; }

private:
    std::string _path;
};
