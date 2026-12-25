#ifdef ARDUINO
#include "mbed_crypto.h"

#include <Arduino.h>
#include <mbed.h>

#include "hal/trng_api.h"
#include "mbedtls/aes.h"
#include "mbedtls/asn1write.h"
#include "mbedtls/cmac.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/rsa.h"
#include "mbedtls/sha256.h"
#include "rsa_keygen.h"

namespace {

trng_t trng;
mbedtls_ctr_drbg_context drbg;

int trngEntropy(void *, unsigned char *out, size_t len) {
    while (len) {
        size_t got = 0;
        if (trng_get_bytes(&trng, out, len, &got) != 0 || got == 0) {
            return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
        }
        out += got;
        len -= got;
    }
    return 0;
}

struct Group {
    mbedtls_ecp_group g;
    int err;
    size_t len; // of a scalar or coordinate
    explicit Group(hsm::Algorithm curve) {
        const bool p256 = curve == hsm::Algorithm::P256;
        len = p256 ? hsm::kPrivLen : hsm::kPriv384Len;
        mbedtls_ecp_group_init(&g);
        err = mbedtls_ecp_group_load(&g, p256 ? MBEDTLS_ECP_DP_SECP256R1 : MBEDTLS_ECP_DP_SECP384R1);
    }
    ~Group() { mbedtls_ecp_group_free(&g); }
};
struct Mpi {
    mbedtls_mpi v;
    Mpi() { mbedtls_mpi_init(&v); }
    ~Mpi() { mbedtls_mpi_free(&v); } // also zeroises
};
struct Point {
    mbedtls_ecp_point p;
    Point() { mbedtls_ecp_point_init(&p); }
    ~Point() { mbedtls_ecp_point_free(&p); }
};

struct Gcm {
    mbedtls_gcm_context c;
    int err;
    Gcm(const uint8_t *key, size_t len) {
        mbedtls_gcm_init(&c);
        err = mbedtls_gcm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, (unsigned)len * 8);
    }
    ~Gcm() { mbedtls_gcm_free(&c); }
};

} // namespace

bool MbedCrypto::begin() {
    trng_init(&trng);
    mbedtls_ctr_drbg_init(&drbg);
    static const unsigned char label[] = "giga_hsm";
    return mbedtls_ctr_drbg_seed(&drbg, trngEntropy, nullptr, label, sizeof(label) - 1) == 0;
}

bool MbedCrypto::random(uint8_t *out, size_t len) {
    return mbedtls_ctr_drbg_random(&drbg, out, len) == 0;
}

bool MbedCrypto::sha256(const uint8_t *in, size_t len, uint8_t out[32]) {
    return mbedtls_sha256_ret(in, len, out, 0) == 0;
}

bool MbedCrypto::generateKey(hsm::Algorithm curve, uint8_t *priv, uint8_t *pub) {
    Group grp(curve);
    Mpi d;
    Point q;
    size_t len = 0;
    return grp.err == 0 &&
           mbedtls_ecp_gen_keypair(&grp.g, &d.v, &q.p, mbedtls_ctr_drbg_random, &drbg) == 0 &&
           mbedtls_mpi_write_binary(&d.v, priv, grp.len) == 0 &&
           mbedtls_ecp_point_write_binary(&grp.g, &q.p, MBEDTLS_ECP_PF_UNCOMPRESSED, &len, pub,
                                          2 * grp.len + 1) == 0 &&
           len == 2 * grp.len + 1;
}

bool MbedCrypto::sign(hsm::Algorithm curve, const uint8_t *priv, const uint8_t *digest,
                      size_t digestLen, uint8_t *sig, size_t *sigLen) {
    Group grp(curve);
    Mpi d, r, s;
    // Deterministic nonce (RFC 6979), with the scalar multiplication blinded.
    if (grp.err != 0 || mbedtls_mpi_read_binary(&d.v, priv, grp.len) != 0 ||
        mbedtls_ecdsa_sign_det_ext(&grp.g, &r.v, &s.v, &d.v, digest, digestLen, MBEDTLS_MD_SHA256,
                                   mbedtls_ctr_drbg_random, &drbg) != 0) {
        return false;
    }
    uint8_t buf[hsm::kMaxSigLen];
    unsigned char *p = buf + sizeof(buf);
    int len = mbedtls_asn1_write_mpi(&p, buf, &s.v);
    int n = len < 0 ? len : mbedtls_asn1_write_mpi(&p, buf, &r.v);
    if (n < 0) return false;
    len += n;
    if ((n = mbedtls_asn1_write_len(&p, buf, len)) < 0) return false;
    len += n;
    if ((n = mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) < 0) {
        return false;
    }
    len += n;
    memcpy(sig, p, len);
    *sigLen = len;
    return true;
}

bool MbedCrypto::ecdh(hsm::Algorithm curve, const uint8_t *priv, const uint8_t *peer, uint8_t *out) {
    Group grp(curve);
    Mpi d, z;
    Point q;
    return grp.err == 0 && mbedtls_mpi_read_binary(&d.v, priv, grp.len) == 0 &&
           mbedtls_ecp_point_read_binary(&grp.g, &q.p, peer, 2 * grp.len + 1) == 0 &&
           mbedtls_ecp_check_pubkey(&grp.g, &q.p) == 0 &&
           mbedtls_ecdh_compute_shared(&grp.g, &z.v, &q.p, &d.v, mbedtls_ctr_drbg_random, &drbg) == 0 &&
           mbedtls_mpi_write_binary(&z.v, out, grp.len) == 0;
}

bool MbedCrypto::generateRsa(uint8_t primes[hsm::kRsaLen], uint8_t modulus[hsm::kRsaLen],
                             hsm::Progress progress) {
    return hsm::generateRsaPrimes(mbedtls_ctr_drbg_random, &drbg, primes, modulus, progress);
}

bool MbedCrypto::rsaPrivate(const uint8_t primes[hsm::kRsaLen], const uint8_t modulus[hsm::kRsaLen],
                            const uint8_t in[hsm::kRsaLen], uint8_t out[hsm::kRsaLen]) {
    const uint8_t e[] = {0x01, 0x00, 0x01};
    const size_t half = hsm::kRsaLen / 2;
    mbedtls_rsa_context rsa;
    mbedtls_rsa_init(&rsa, MBEDTLS_RSA_PKCS_V15, 0);
    // With an RNG, mbedTLS blinds the operation. It also checks the result
    // against the public key, so a glitch cannot leak a faulty signature.
    const bool ok = mbedtls_rsa_import_raw(&rsa, modulus, hsm::kRsaLen, primes, half, primes + half,
                                           half, nullptr, 0, e, sizeof(e)) == 0 &&
                    mbedtls_rsa_complete(&rsa) == 0 &&
                    mbedtls_rsa_private(&rsa, mbedtls_ctr_drbg_random, &drbg, in, out) == 0;
    mbedtls_rsa_free(&rsa);
    return ok;
}

bool MbedCrypto::hmac(Hash hash, const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len,
                      uint8_t *out) {
    const mbedtls_md_type_t type = hash == Hash::Sha256   ? MBEDTLS_MD_SHA256
                                   : hash == Hash::Sha384 ? MBEDTLS_MD_SHA384
                                                          : MBEDTLS_MD_SHA512;
    return mbedtls_md_hmac(mbedtls_md_info_from_type(type), key, keyLen, in, len, out) == 0;
}

bool MbedCrypto::cmac(const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len, uint8_t out[16]) {
    const mbedtls_cipher_info_t *aes =
        mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_AES, (int)keyLen * 8, MBEDTLS_MODE_ECB);
    return aes && mbedtls_cipher_cmac(aes, key, keyLen * 8, in, len, out) == 0;
}

bool MbedCrypto::aesBlock(bool encrypt, const uint8_t *key, size_t keyLen, const uint8_t in[16],
                          uint8_t out[16]) {
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    const unsigned bits = (unsigned)keyLen * 8;
    const bool ok = (encrypt ? mbedtls_aes_setkey_enc(&aes, key, bits) : mbedtls_aes_setkey_dec(&aes, key, bits)) == 0 &&
                    mbedtls_aes_crypt_ecb(&aes, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, in, out) == 0;
    mbedtls_aes_free(&aes);
    return ok;
}

bool MbedCrypto::gcmEncrypt(const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                            const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len,
                            uint8_t *tag, size_t tagLen) {
    Gcm gcm(key, keyLen);
    return gcm.err == 0 && mbedtls_gcm_crypt_and_tag(&gcm.c, MBEDTLS_GCM_ENCRYPT, len, iv, ivLen, aad,
                                                     aadLen, text, text, tagLen, tag) == 0;
}

bool MbedCrypto::gcmDecrypt(const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                            const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len,
                            const uint8_t *tag, size_t tagLen) {
    Gcm gcm(key, keyLen);
    return gcm.err == 0 && mbedtls_gcm_auth_decrypt(&gcm.c, len, iv, ivLen, aad, aadLen, tag, tagLen,
                                                    text, text) == 0;
}
#endif
