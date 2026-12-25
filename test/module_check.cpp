// Checks giga-hsm-pkcs11.so against OpenSSL, on a board or the simulated card.
//   module_check <module> <PIN> [deny]
// It creates eight keys and deletes them again. On a board that takes 24 taps.
// With "deny", it expects every request to be refused.
#include <dlfcn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

#include <chrono>
#include <vector>

#include "../host/pkcs11/giga_hsm_pkcs11.h"

using Bytes = std::vector<unsigned char>;
static CK_FUNCTION_LIST *p11;
static CK_SESSION_HANDLE session;
static std::vector<CK_OBJECT_HANDLE> created;
static int failures;

static void cleanUp() {
    for (CK_OBJECT_HANDLE k : created) p11->C_DestroyObject(session, k);
    created.clear();
}
static bool expect(const char *what, CK_RV got, CK_RV want = CKR_OK) {
    if (got == want) return true;
    printf("FAILED: %s returned 0x%lx, expected 0x%lx\n", what, got, want);
    failures++;
    return false;
}
#define CHECK(c) expect(#c, (c) ? CKR_OK : CKR_GENERAL_ERROR)

static CK_OBJECT_HANDLE makeKey(CK_KEY_TYPE type, const char *label, bool once, const Bytes &value,
                                std::vector<CK_ATTRIBUTE> extra = {}) {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_BBOOL yes = CK_TRUE, touch = once;
    CK_ULONG len = 32;
    CK_OBJECT_HANDLE h = 0;
    std::vector<CK_ATTRIBUTE> t = {{CKA_CLASS, &cls, sizeof(cls)}, {CKA_KEY_TYPE, &type, sizeof(type)},
                                   {CKA_TOKEN, &yes, 1}, {CKA_LABEL, (void *)label, strlen(label)},
                                   {CKA_GIGA_HSM_TOUCH_ONCE_PER_LOGIN, &touch, 1}};
    t.insert(t.end(), extra.begin(), extra.end());
    CK_RV rv;
    if (value.empty()) {
        t.push_back({CKA_VALUE_LEN, &len, sizeof(len)});
        CK_MECHANISM m = {type == CKK_AES ? CKM_AES_KEY_GEN : CKM_GENERIC_SECRET_KEY_GEN, nullptr, 0};
        rv = p11->C_GenerateKey(session, &m, t.data(), t.size(), &h);
    } else {
        t.push_back({CKA_VALUE, (void *)value.data(), value.size()});
        rv = p11->C_CreateObject(session, t.data(), t.size(), &h);
    }
    if (expect("creating a key", rv)) created.push_back(h);
    return h;
}

static Bytes gcmOpenssl(const Bytes &key, const Bytes &iv, const Bytes &aad, const Bytes &text) {
    Bytes out(text.size() + 16);
    int n;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), nullptr, key.data(), iv.data());
    EVP_EncryptUpdate(c, nullptr, &n, aad.data(), (int)aad.size());
    EVP_EncryptUpdate(c, out.data(), &n, text.data(), (int)text.size());
    EVP_EncryptFinal_ex(c, out.data() + n, &n);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out.data() + text.size());
    EVP_CIPHER_CTX_free(c);
    return out;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const bool deny = argc > 3;
    setbuf(stdout, nullptr);
    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib) return printf("%s\n", dlerror()), 1;
    ((CK_C_GetFunctionList)dlsym(lib, "C_GetFunctionList"))(&p11);
    CK_SLOT_ID slots[8];
    CK_ULONG n = 8;
    if (!expect("C_Initialize", p11->C_Initialize(nullptr)) || !expect("C_GetSlotList", p11->C_GetSlotList(CK_TRUE, slots, &n))) return 1;
    if (n == 0) return printf("no Giga HSM found\n"), 1;
    CK_TOKEN_INFO info;
    if (!expect("C_GetTokenInfo", p11->C_GetTokenInfo(slots[0], &info))) return 1;
    printf("token: %.32s\n", info.label);
    const auto open = [&] {
        return p11->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &session);
    };
    const auto login = [&] { return p11->C_Login(session, CKU_USER, (unsigned char *)argv[2], strlen(argv[2])); };
    if (!expect("C_OpenSession", open())) return 1;
    expect("login with a PIN that is too short", p11->C_Login(session, CKU_USER, (unsigned char *)"123", 3), CKR_PIN_LEN_RANGE);
    if (!expect("C_Login", login())) return 1;

    Bytes hmacKey(48), aesKey(32), iv(12), aad(300), msg(20000), out(40000);
    for (Bytes *b : {&hmacKey, &aesKey, &iv, &aad, &msg}) RAND_bytes(b->data(), (int)b->size());
    CK_MECHANISM hmac = {CKM_SHA256_HMAC, nullptr, 0};
    CK_GCM_PARAMS params = {iv.data(), iv.size(), iv.size() * 8, aad.data(), aad.size(), 128};
    CK_MECHANISM gcm = {CKM_AES_GCM, &params, sizeof(params)};

    printf("creating keys\n");
    const CK_OBJECT_HANDLE mac = makeKey(CKK_GENERIC_SECRET, "check mac", false, hmacKey);
    const CK_OBJECT_HANDLE aes = makeKey(CKK_AES, "check aes once", true, aesKey);
    if (failures) return cleanUp(), 1;

    if (deny) {
        n = out.size();
        expect("C_SignInit", p11->C_SignInit(session, &hmac, mac));
        expect("denied C_Sign", p11->C_Sign(session, msg.data(), 100, out.data(), &n), CKR_FUNCTION_REJECTED);
        n = out.size();
        expect("C_EncryptInit", p11->C_EncryptInit(session, &gcm, aes));
        expect("denied C_Encrypt", p11->C_Encrypt(session, msg.data(), 100, out.data(), &n), CKR_FUNCTION_REJECTED);
        expect("denied C_DestroyObject", p11->C_DestroyObject(session, mac), CKR_FUNCTION_REJECTED);
        p11->C_Finalize(nullptr);
        printf(failures ? "FAILED\n" : "denied requests are refused: ok\n");
        return failures != 0;
    }

    printf("HMAC, a tap for each use (3 taps)\n");
    Bytes want(32);
    HMAC(EVP_sha256(), hmacKey.data(), (int)hmacKey.size(), msg.data(), msg.size(), want.data(), nullptr);
    expect("C_SignInit", p11->C_SignInit(session, &hmac, mac));
    expect("C_Sign (size)", p11->C_Sign(session, msg.data(), msg.size(), nullptr, &n));
    CHECK(n == 32);
    n = 31;
    expect("C_Sign (small buffer)", p11->C_Sign(session, msg.data(), msg.size(), out.data(), &n), CKR_BUFFER_TOO_SMALL);
    expect("C_Sign", p11->C_Sign(session, msg.data(), msg.size(), out.data(), &n));
    CHECK(n == 32 && !memcmp(out.data(), want.data(), 32));
    expect("C_VerifyInit", p11->C_VerifyInit(session, &hmac, mac));
    expect("C_VerifyUpdate", p11->C_VerifyUpdate(session, msg.data(), 7));
    expect("C_VerifyUpdate", p11->C_VerifyUpdate(session, msg.data() + 7, msg.size() - 7));
    expect("C_VerifyFinal", p11->C_VerifyFinal(session, want.data(), 32));
    want[0] ^= 1;
    expect("C_VerifyInit", p11->C_VerifyInit(session, &hmac, mac));
    expect("C_Verify (wrong MAC)", p11->C_Verify(session, msg.data(), msg.size(), want.data(), 32), CKR_SIGNATURE_INVALID);

    printf("AES-GCM, one tap for the whole login (1 tap)\n");
    for (size_t len : {0u, 1u, 16u, 255u, 256u, 4096u, 20000u}) {
        const Bytes text(msg.begin(), msg.begin() + len), sealed = gcmOpenssl(aesKey, iv, aad, text);
        const auto start = std::chrono::steady_clock::now();
        n = out.size();
        expect("C_EncryptInit", p11->C_EncryptInit(session, &gcm, aes));
        expect("C_Encrypt", p11->C_Encrypt(session, (unsigned char *)text.data(), len, out.data(), &n));
        CHECK(n == sealed.size() && !memcmp(out.data(), sealed.data(), n));
        const std::chrono::duration<double> t = std::chrono::steady_clock::now() - start;
        if (len == 20000) printf("  20000 bytes encrypted in %.2f s\n", t.count());

        Bytes bad = sealed;
        bad[len / 2] ^= 0x80;
        expect("C_DecryptInit", p11->C_DecryptInit(session, &gcm, aes));
        n = 0;
        expect("C_DecryptUpdate", p11->C_DecryptUpdate(session, bad.data(), bad.size(), out.data(), &n));
        n = out.size();
        expect("C_DecryptFinal (altered)", p11->C_DecryptFinal(session, out.data(), &n), CKR_ENCRYPTED_DATA_INVALID);
        n = out.size();
        expect("C_DecryptInit", p11->C_DecryptInit(session, &gcm, aes));
        expect("C_Decrypt", p11->C_Decrypt(session, (unsigned char *)sealed.data(), sealed.size(), out.data(), &n));
        CHECK(n == len && !memcmp(out.data(), text.data(), n));
    }

    printf("a new login asks again (1 tap)\n");
    expect("C_Logout", p11->C_Logout(session));
    expect("C_EncryptInit (logged out)", p11->C_EncryptInit(session, &gcm, aes), CKR_USER_NOT_LOGGED_IN);
    expect("C_Login", login());
    n = out.size();
    expect("C_EncryptInit", p11->C_EncryptInit(session, &gcm, aes));
    expect("C_Encrypt", p11->C_Encrypt(session, msg.data(), 10, out.data(), &n));

    printf("keys made on the board (2 taps)\n");
    const CK_OBJECT_HANDLE mac2 = makeKey(CKK_GENERIC_SECRET, "check new mac", true, {});
    const CK_OBJECT_HANDLE aes2 = makeKey(CKK_AES, "check new aes", true, {});
    CK_ULONG macLen = 32;
    expect("C_SignInit", p11->C_SignInit(session, &hmac, mac2));
    expect("C_Sign", p11->C_Sign(session, msg.data(), 50, want.data(), &macLen));
    expect("C_VerifyInit", p11->C_VerifyInit(session, &hmac, mac2));
    expect("C_Verify", p11->C_Verify(session, msg.data(), 50, want.data(), macLen));
    n = out.size();
    expect("C_EncryptInit", p11->C_EncryptInit(session, &gcm, aes2));
    expect("C_Encrypt", p11->C_Encrypt(session, msg.data(), 500, out.data(), &n));
    CK_ULONG n2 = 500;
    Bytes back(500);
    expect("C_DecryptInit", p11->C_DecryptInit(session, &gcm, aes2));
    expect("C_Decrypt", p11->C_Decrypt(session, out.data(), n, back.data(), &n2));
    CHECK(n2 == 500 && !memcmp(back.data(), msg.data(), 500));

    printf("HMAC-SHA384, HMAC-SHA512 and CMAC (6 taps)\n");
    CK_BBOOL yes = CK_TRUE;
    const CK_OBJECT_HANDLE cmac = makeKey(CKK_AES, "check cmac", false, aesKey, {{CKA_SIGN, &yes, 1}, {CKA_VERIFY, &yes, 1}});
    Bytes want384(48), want512(64), wantCmac(16);
    size_t cmacLen;
    HMAC(EVP_sha384(), hmacKey.data(), (int)hmacKey.size(), msg.data(), msg.size(), want384.data(), nullptr);
    HMAC(EVP_sha512(), hmacKey.data(), (int)hmacKey.size(), msg.data(), msg.size(), want512.data(), nullptr);
    EVP_Q_mac(nullptr, "CMAC", nullptr, "AES-256-CBC", nullptr, aesKey.data(), 32, msg.data(), msg.size(), wantCmac.data(), 16, &cmacLen);
    const struct { CK_MECHANISM_TYPE type; CK_OBJECT_HANDLE key; Bytes &want; } macs[] = {
        {CKM_SHA384_HMAC, mac, want384}, {CKM_SHA512_HMAC, mac, want512}, {CKM_AES_CMAC, cmac, wantCmac}};
    for (const auto &m : macs) {
        CK_MECHANISM mech = {m.type, nullptr, 0};
        n = out.size();
        expect("C_SignInit", p11->C_SignInit(session, &mech, m.key));
        expect("C_Sign", p11->C_Sign(session, msg.data(), msg.size(), out.data(), &n));
        CHECK(n == m.want.size() && !memcmp(out.data(), m.want.data(), n));
        expect("C_VerifyInit", p11->C_VerifyInit(session, &mech, m.key));
        expect("C_Verify", p11->C_Verify(session, msg.data(), msg.size(), m.want.data(), m.want.size()));
    }
    expect("C_EncryptInit (CMAC key)", p11->C_EncryptInit(session, &gcm, cmac), CKR_KEY_FUNCTION_NOT_PERMITTED);

    printf("key wrap (3 taps)\n");
    CK_MECHANISM kw = {CKM_AES_KEY_WRAP, nullptr, 0};
    Bytes kekValue(32), secretValue(48), wrapped(100), wantWrapped(56);
    RAND_bytes(kekValue.data(), 32);
    RAND_bytes(secretValue.data(), 48);
    const CK_OBJECT_HANDLE kek = makeKey(CKK_AES, "check kek", true, kekValue, {{CKA_WRAP, &yes, 1}, {CKA_UNWRAP, &yes, 1}});
    const CK_OBJECT_HANDLE target = makeKey(CKK_GENERIC_SECRET, "check exportable", false, secretValue, {{CKA_EXTRACTABLE, &yes, 1}});
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int wn = 0;
    EVP_CIPHER_CTX_set_flags(c, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    EVP_EncryptInit_ex(c, EVP_aes_256_wrap(), nullptr, kekValue.data(), nullptr);
    EVP_EncryptUpdate(c, wantWrapped.data(), &wn, secretValue.data(), 48);
    EVP_CIPHER_CTX_free(c);
    expect("C_WrapKey (size)", p11->C_WrapKey(session, &kw, kek, target, nullptr, &n));
    CHECK(n == 56 && wn == 56);
    expect("C_WrapKey", p11->C_WrapKey(session, &kw, kek, target, wrapped.data(), &n));
    CHECK(n == 56 && !memcmp(wrapped.data(), wantWrapped.data(), 56));
    n = wrapped.size();
    expect("C_WrapKey (not exportable)", p11->C_WrapKey(session, &kw, kek, mac, wrapped.data(), &n), CKR_KEY_UNEXTRACTABLE);
    expect("C_WrapKey (not a wrapping key)", p11->C_WrapKey(session, &kw, aes, target, wrapped.data(), &n), CKR_WRAPPING_KEY_TYPE_INCONSISTENT);
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE generic = CKK_GENERIC_SECRET;
    CK_OBJECT_HANDLE copy = 0;
    char copyLabel[] = "check copy";
    CK_ATTRIBUTE t[] = {{CKA_CLASS, &cls, sizeof(cls)}, {CKA_KEY_TYPE, &generic, sizeof(generic)}, {CKA_TOKEN, &yes, 1}, {CKA_LABEL, copyLabel, 10}};
    Bytes bad = wantWrapped;
    bad[20] ^= 1;
    expect("C_UnwrapKey (altered)", p11->C_UnwrapKey(session, &kw, kek, bad.data(), 56, t, 4, &copy), CKR_WRAPPED_KEY_INVALID);
    if (expect("C_UnwrapKey", p11->C_UnwrapKey(session, &kw, kek, wantWrapped.data(), 56, t, 4, &copy))) created.push_back(copy);
    HMAC(EVP_sha256(), secretValue.data(), 48, msg.data(), 100, want.data(), nullptr);
    n = 32;
    expect("C_SignInit (unwrapped key)", p11->C_SignInit(session, &hmac, copy));
    expect("C_Sign (unwrapped key)", p11->C_Sign(session, msg.data(), 100, out.data(), &n));
    CHECK(!memcmp(out.data(), want.data(), 32));

    printf("limits and attributes\n");
    expect("C_SignInit (wrong key type)", p11->C_SignInit(session, &hmac, aes), CKR_KEY_TYPE_INCONSISTENT);
    CK_ATTRIBUTE value = {CKA_VALUE, out.data(), out.size()};
    expect("reading a key's value", p11->C_GetAttributeValue(session, aes2, &value, 1), CKR_ATTRIBUTE_SENSITIVE);
    Bytes big(32769);
    n = out.size();
    expect("C_SignInit", p11->C_SignInit(session, &hmac, mac2));
    expect("C_Sign (too much data)", p11->C_Sign(session, big.data(), big.size(), out.data(), &n), CKR_DATA_LEN_RANGE);
    Bytes r1(300), r2(300);
    expect("C_GenerateRandom", p11->C_GenerateRandom(session, r1.data(), 300));
    expect("C_GenerateRandom", p11->C_GenerateRandom(session, r2.data(), 300));
    CHECK(r1 != r2);

    printf("deleting the keys (8 taps)\n");
    for (CK_OBJECT_HANDLE k : created) expect("C_DestroyObject", p11->C_DestroyObject(session, k));
    created.clear();
    expect("C_SignInit (deleted key)", p11->C_SignInit(session, &hmac, mac), CKR_KEY_HANDLE_INVALID);
    expect("C_Finalize", p11->C_Finalize(nullptr));
    printf(failures ? "FAILED\n" : "all passed\n");
    return failures != 0;
}
