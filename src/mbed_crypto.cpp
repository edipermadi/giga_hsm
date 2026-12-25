#ifdef ARDUINO
#include "mbed_crypto.h"

#include <Arduino.h>
#include <mbed.h>

#include "hal/trng_api.h"
#include "mbedtls/asn1write.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"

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
    Group() {
        mbedtls_ecp_group_init(&g);
        err = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1);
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

bool MbedCrypto::generateKey(uint8_t priv[hsm::kPrivLen], uint8_t pub[hsm::kPubLen]) {
    Group grp;
    Mpi d;
    Point q;
    size_t len = 0;
    return grp.err == 0 &&
           mbedtls_ecp_gen_keypair(&grp.g, &d.v, &q.p, mbedtls_ctr_drbg_random, &drbg) == 0 &&
           mbedtls_mpi_write_binary(&d.v, priv, hsm::kPrivLen) == 0 &&
           mbedtls_ecp_point_write_binary(&grp.g, &q.p, MBEDTLS_ECP_PF_UNCOMPRESSED, &len, pub,
                                          hsm::kPubLen) == 0 &&
           len == hsm::kPubLen;
}

bool MbedCrypto::sign(const uint8_t priv[hsm::kPrivLen], const uint8_t *digest, size_t digestLen,
                      uint8_t *sig, size_t *sigLen) {
    Group grp;
    Mpi d, r, s;
    // Deterministic nonce (RFC 6979), with the scalar multiplication blinded.
    if (grp.err != 0 || mbedtls_mpi_read_binary(&d.v, priv, hsm::kPrivLen) != 0 ||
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

bool MbedCrypto::ecdh(const uint8_t priv[hsm::kPrivLen], const uint8_t peer[hsm::kPubLen],
                      uint8_t out[32]) {
    Group grp;
    Mpi d, z;
    Point q;
    return grp.err == 0 && mbedtls_mpi_read_binary(&d.v, priv, hsm::kPrivLen) == 0 &&
           mbedtls_ecp_point_read_binary(&grp.g, &q.p, peer, hsm::kPubLen) == 0 &&
           mbedtls_ecp_check_pubkey(&grp.g, &q.p) == 0 &&
           mbedtls_ecdh_compute_shared(&grp.g, &z.v, &q.p, &d.v, mbedtls_ctr_drbg_random, &drbg) == 0 &&
           mbedtls_mpi_write_binary(&z.v, out, 32) == 0;
}
#endif
