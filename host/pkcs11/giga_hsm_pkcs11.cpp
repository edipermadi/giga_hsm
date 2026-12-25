// PKCS#11 module for the AES and HMAC keys on a Giga HSM. The key pairs are
// served by OpenSC's module instead. src/secret_keys.h describes the commands.
#include "giga_hsm_pkcs11.h"

#include <string.h>

#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "pcsc.h"

namespace {

using Bytes = std::vector<uint8_t>;

const uint8_t kAtr[] = {0x3B, 0x89, 0x01, 0x80, 0x57, 'G', 'i', 'g', 'a', 'H', 'S', 'M'}; // then a checksum
enum : uint8_t { TYPE_GCM = 1, TYPE_HMAC = 2, TYPE_CMAC = 3, TYPE_WRAP = 4 };
enum : uint8_t { FLAG_ONCE = 1, FLAG_IMPORTED = 2, FLAG_EXPORTABLE = 4 };
enum : uint8_t { OP_MAC = 1, OP_CHECK = 2, OP_ENCRYPT = 3, OP_DECRYPT = 4 };
constexpr uint8_t kProtocol = 2; // of the board's commands
constexpr size_t kWrapOverhead = 8, kMaxId = 16, kMaxLabel = 32;

struct Key {
    uint32_t serial;
    uint8_t type, len, flags;
    Bytes id, label;
};

// ---- One board -------------------------------------------------------------

Pcsc pcsc;
Pcsc::LONG context;
bool haveContext;

struct Device {
    std::string reader;
    Pcsc::LONG handle = 0;
    bool connected = false, loggedIn = false;
    size_t maxData = 0;

    void drop() {
        if (connected) pcsc.disconnect(handle, Pcsc::LEAVE_CARD);
        connected = loggedIn = false;
    }
    CK_RV connect();
};

bool needContext() {
    if (!haveContext) haveContext = pcsc.establish(Pcsc::SCOPE_SYSTEM, nullptr, nullptr, &context) == 0;
    return haveContext;
}

CK_RV Device::connect() {
    if (connected) return CKR_OK;
    Pcsc::DWORD protocol;
    for (int i = 0; i < 2; i++) {
        if (!needContext()) return CKR_DEVICE_REMOVED;
        if (pcsc.connect(context, reader.c_str(), Pcsc::SHARE_SHARED, Pcsc::PROTOCOL_T1, &handle, &protocol) == 0) {
            connected = true;
            return CKR_OK;
        }
        pcsc.release(context); // pcscd may have been restarted
        haveContext = false;
    }
    return CKR_DEVICE_REMOVED;
}

// Exclusive use of the card for a sequence of commands.
class Card {
public:
    explicit Card(Device &d) : _d(d) {
        rv = d.connect();
        for (int i = 0; rv == CKR_OK && i < 3; i++) {
            const Pcsc::LONG r = pcsc.begin(d.handle);
            if (r == 0) {
                _open = true;
                return;
            }
            Pcsc::DWORD protocol;
            if ((unsigned)r == Pcsc::W_RESET_CARD &&
                pcsc.reconnect(d.handle, Pcsc::SHARE_SHARED, Pcsc::PROTOCOL_T1, Pcsc::LEAVE_CARD, &protocol) == 0) {
                d.loggedIn = false;
                continue;
            }
            d.drop();
            rv = d.connect();
        }
        if (rv == CKR_OK) rv = CKR_DEVICE_ERROR;
    }
    ~Card() {
        if (_open) pcsc.end(_d.handle, Pcsc::LEAVE_CARD);
    }
    Card(const Card &) = delete;
    Card &operator=(const Card &) = delete;

    // Sends one command. Returns the status word, or 0 with rv set.
    unsigned send(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data = nullptr, size_t len = 0,
                  Bytes *resp = nullptr) {
        if (!_open) return 0;
        Bytes cmd = {0x80, ins, p1, p2};
        if (len) {
            cmd.push_back((uint8_t)len);
            cmd.insert(cmd.end(), data, data + len);
        }
        if (resp) cmd.push_back(0);
        uint8_t out[258];
        Pcsc::DWORD n = sizeof(out);
        const Pcsc::IoRequest pci = {Pcsc::PROTOCOL_T1, sizeof(pci)};
        const Pcsc::LONG r = pcsc.transmit(_d.handle, &pci, cmd.data(), cmd.size(), nullptr, out, &n);
        explicit_bzero(cmd.data(), cmd.size()); // may hold a PIN or key
        if (r != 0 || n < 2) {
            _open = false;
            _d.drop();
            rv = CKR_DEVICE_REMOVED;
            return 0;
        }
        const unsigned sw = out[n - 2] << 8 | out[n - 1];
        if (resp) resp->assign(out, out + n - 2);
        explicit_bzero(out, sizeof(out));
        if (sw == 0x6982) _d.loggedIn = false;
        return sw;
    }
    CK_RV command(uint8_t ins, uint8_t p1, uint8_t p2, const Bytes &data = {}, Bytes *resp = nullptr) {
        return result(send(ins, p1, p2, data.data(), data.size(), resp));
    }
    CK_RV result(unsigned sw) const {
        switch (sw) {
            case 0: return rv;
            case 0x9000: return CKR_OK;
            case 0x6982: return CKR_USER_NOT_LOGGED_IN;
            case 0x6983: return CKR_PIN_LOCKED;
            case 0x6985: return CKR_FUNCTION_REJECTED; // denied, or no answer
            case 0x6700: return CKR_DATA_LEN_RANGE;
            case 0x6A84: return CKR_DEVICE_MEMORY;
            case 0x6A88: return CKR_KEY_HANDLE_INVALID;
            default: return (sw & 0xFFF0) == 0x63C0 ? CKR_PIN_INCORRECT : CKR_DEVICE_ERROR;
        }
    }
    CK_RV rv;

private:
    Device &_d;
    bool _open = false;
};

Bytes be32(uint32_t v) { return {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v}; }
uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
void append(Bytes &b, const void *p, size_t n) {
    if (n) b.insert(b.end(), (const uint8_t *)p, (const uint8_t *)p + n);
}

CK_RV listKeys(Card &card, std::vector<Key> &keys) {
    Bytes r;
    CK_RV rv = card.command(0x10, 0, 0, {}, &r);
    if (rv != CKR_OK) return rv;
    if (r.size() < 6 || r[0] != kProtocol) return CKR_DEVICE_ERROR;
    for (uint8_t slot = 0, n = r[1]; slot < n; slot++) {
        const unsigned sw = card.send(0x11, slot, 0, nullptr, 0, &r);
        if (sw == 0x6A88) continue;
        if (sw != 0x9000) return card.result(sw);
        if (r.size() < 9 || r.size() < 9u + r[7] || r.size() != 9u + r[7] + r[8 + r[7]]) return CKR_DEVICE_ERROR;
        const auto id = r.begin() + 8, label = id + r[7] + 1;
        keys.push_back({get32(r.data()), r[4], r[5], r[6], Bytes(id, id + r[7]), Bytes(label, r.end())});
    }
    return CKR_OK;
}

// ---- Sessions --------------------------------------------------------------

enum class Op { None, Sign, Verify, Encrypt, Decrypt };

struct Session {
    CK_SLOT_ID slot;
    CK_FLAGS flags;
    Op op = Op::None;
    bool started = false; // by an Update call
    uint32_t key = 0;
    Bytes iv, aad, data;
    size_t tagLen = 0;
    size_t macLen = 0;
    uint8_t algorithm = 0; // of the MAC
    bool finding = false;
    std::vector<CK_OBJECT_HANDLE> found;

    void end() {
        if (!data.empty()) explicit_bzero(data.data(), data.size());
        data.clear();
        iv.clear();
        aad.clear();
        op = Op::None;
        started = false;
    }
    ~Session() { end(); }
};

std::mutex mutex;
bool initialized;
std::vector<std::unique_ptr<Device>> devices; // the index is the slot ID
std::map<CK_SESSION_HANDLE, std::unique_ptr<Session>> sessions;
CK_SESSION_HANDLE nextSession = 1;

#define ENTER()                                    \
    std::lock_guard<std::mutex> guard(mutex);      \
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED
#define SESSION(h)                                 \
    ENTER();                                       \
    const auto found = sessions.find(h);           \
    if (found == sessions.end()) return CKR_SESSION_HANDLE_INVALID; \
    Session &s = *found->second;                   \
    Device &d = *devices[s.slot];                  \
    (void)d

// Finds readers with our card. Slots keep their number until C_Finalize.
void scan() {
    if (!needContext()) return;
    Pcsc::DWORD len = 0;
    std::vector<char> names;
    if (pcsc.listReaders(context, nullptr, nullptr, &len) != 0) return;
    names.resize(len + 1);
    if (pcsc.listReaders(context, nullptr, names.data(), &len) != 0) return;
    for (const char *p = names.data(); *p; p += strlen(p) + 1) {
        Pcsc::ReaderState st = {};
        st.reader = p;
        pcsc.statusChange(context, 0, &st, 1);
        if (!(st.eventState & Pcsc::STATE_PRESENT) || st.atrLen != sizeof(kAtr) + 1 || memcmp(st.atr, kAtr, sizeof(kAtr))) {
            continue;
        }
        const auto same = [p](const std::unique_ptr<Device> &d) { return d->reader == p; };
        if (std::none_of(devices.begin(), devices.end(), same)) {
            devices.emplace_back(new Device);
            devices.back()->reader = p;
        }
    }
}

bool present(const Device &d) {
    if (!needContext()) return false;
    Pcsc::ReaderState st = {};
    st.reader = d.reader.c_str();
    pcsc.statusChange(context, 0, &st, 1);
    return st.eventState & Pcsc::STATE_PRESENT;
}

void pad(unsigned char *out, size_t len, const std::string &text) {
    memset(out, ' ', len);
    memcpy(out, text.data(), std::min(len, text.size()));
}

void logOut(Device &d) {
    if (!d.loggedIn) return;
    Card(d).command(0x20, 0xFF, 0x80);
    d.loggedIn = false;
}

// ---- General functions -----------------------------------------------------

CK_RV initialize(void *args) {
    std::lock_guard<std::mutex> guard(mutex);
    if (initialized) return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    if (const auto *a = static_cast<CK_C_INITIALIZE_ARGS *>(args)) {
        if (a->pReserved) return CKR_ARGUMENTS_BAD;
        const bool callbacks = a->CreateMutex && a->DestroyMutex && a->LockMutex && a->UnlockMutex;
        const bool any = a->CreateMutex || a->DestroyMutex || a->LockMutex || a->UnlockMutex;
        if (any && !callbacks) return CKR_ARGUMENTS_BAD;
        if (callbacks && !(a->flags & CKF_OS_LOCKING_OK)) return CKR_CANT_LOCK; // we use OS mutexes
    }
    if (!pcsc.load()) return CKR_GENERAL_ERROR;
    initialized = true;
    scan();
    return CKR_OK;
}

CK_RV finalize(void *reserved) {
    if (reserved) return CKR_ARGUMENTS_BAD;
    ENTER();
    sessions.clear();
    for (auto &d : devices) {
        logOut(*d);
        d->drop();
    }
    devices.clear();
    if (haveContext) pcsc.release(context);
    haveContext = initialized = false;
    return CKR_OK;
}

CK_RV getInfo(CK_INFO *info) {
    if (!info) return CKR_ARGUMENTS_BAD;
    ENTER();
    memset(info, 0, sizeof(*info));
    info->cryptokiVersion = {2, 40};
    pad(info->manufacturerID, sizeof(info->manufacturerID), "giga_hsm");
    pad(info->libraryDescription, sizeof(info->libraryDescription), "Giga HSM AES and HMAC keys");
    info->libraryVersion = {1, 0};
    return CKR_OK;
}

CK_RV getSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID *list, CK_ULONG *count) {
    if (!count) return CKR_ARGUMENTS_BAD;
    ENTER();
    if (!list) scan();
    std::vector<CK_SLOT_ID> ids;
    for (size_t i = 0; i < devices.size(); i++) {
        if (!tokenPresent || present(*devices[i])) ids.push_back(i);
    }
    const CK_ULONG room = *count;
    *count = ids.size();
    if (!list) return CKR_OK;
    if (room < ids.size()) return CKR_BUFFER_TOO_SMALL;
    std::copy(ids.begin(), ids.end(), list);
    return CKR_OK;
}

CK_RV getSlotInfo(CK_SLOT_ID id, CK_SLOT_INFO *info) {
    if (!info) return CKR_ARGUMENTS_BAD;
    ENTER();
    if (id >= devices.size()) return CKR_SLOT_ID_INVALID;
    memset(info, 0, sizeof(*info));
    pad(info->slotDescription, sizeof(info->slotDescription), devices[id]->reader);
    pad(info->manufacturerID, sizeof(info->manufacturerID), "giga_hsm");
    info->flags = CKF_HW_SLOT | CKF_REMOVABLE_DEVICE | (present(*devices[id]) ? CKF_TOKEN_PRESENT : 0);
    return CKR_OK;
}

CK_RV getTokenInfo(CK_SLOT_ID id, CK_TOKEN_INFO *info) {
    if (!info) return CKR_ARGUMENTS_BAD;
    ENTER();
    if (id >= devices.size()) return CKR_SLOT_ID_INVALID;
    Device &d = *devices[id];
    if (!present(d)) return CKR_TOKEN_NOT_PRESENT;
    Card card(d);
    Bytes serial;
    CK_RV rv = card.command(0x1A, 0, 0, {}, &serial);
    if (rv != CKR_OK) return rv;
    const unsigned pin = card.send(0x20, 0, 0x80);
    if (!pin) return card.rv;

    char hex[17] = "";
    for (size_t i = 0; i < 8 && i < serial.size(); i++) snprintf(hex + 2 * i, 3, "%02X", serial[i]);
    memset(info, 0, sizeof(*info));
    pad(info->label, sizeof(info->label), "Giga HSM " + std::string(hex, 8) + " secret keys");
    pad(info->manufacturerID, sizeof(info->manufacturerID), "giga_hsm");
    pad(info->model, sizeof(info->model), "Arduino Giga R1");
    pad(info->serialNumber, sizeof(info->serialNumber), hex);
    info->flags = CKF_RNG | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED;
    if (pin == 0x6983) info->flags |= CKF_USER_PIN_LOCKED;
    if (pin == 0x63C2) info->flags |= CKF_USER_PIN_COUNT_LOW;
    if (pin == 0x63C1) info->flags |= CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY;
    info->ulMaxSessionCount = info->ulMaxRwSessionCount = CK_EFFECTIVELY_INFINITE;
    for (const auto &e : sessions) {
        if (e.second->slot != id) continue;
        info->ulSessionCount++;
        if (e.second->flags & CKF_RW_SESSION) info->ulRwSessionCount++;
    }
    info->ulMaxPinLen = 8;
    info->ulMinPinLen = 6;
    info->ulTotalPublicMemory = info->ulFreePublicMemory = CK_UNAVAILABLE_INFORMATION;
    info->ulTotalPrivateMemory = info->ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
    memset(info->utcTime, ' ', sizeof(info->utcTime));
    return CKR_OK;
}

const struct {
    CK_MECHANISM_TYPE type;
    CK_MECHANISM_INFO info; // key sizes in bytes
} kMechanisms[] = {
    {CKM_SHA256_HMAC, {16, 64, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA384_HMAC, {16, 64, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA512_HMAC, {16, 64, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_AES_CMAC, {16, 32, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_AES_GCM, {16, 32, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT}},
    {CKM_AES_KEY_WRAP, {16, 32, CKF_HW | CKF_WRAP | CKF_UNWRAP}},
    {CKM_GENERIC_SECRET_KEY_GEN, {16, 64, CKF_HW | CKF_GENERATE}},
    {CKM_AES_KEY_GEN, {16, 32, CKF_HW | CKF_GENERATE}},
};
constexpr CK_ULONG kNumMechanisms = sizeof(kMechanisms) / sizeof(kMechanisms[0]);

CK_RV getMechanismList(CK_SLOT_ID id, CK_MECHANISM_TYPE *list, CK_ULONG *count) {
    if (!count) return CKR_ARGUMENTS_BAD;
    ENTER();
    if (id >= devices.size()) return CKR_SLOT_ID_INVALID;
    const CK_ULONG room = *count;
    *count = kNumMechanisms;
    if (!list) return CKR_OK;
    if (room < kNumMechanisms) return CKR_BUFFER_TOO_SMALL;
    for (const auto &m : kMechanisms) *list++ = m.type;
    return CKR_OK;
}

CK_RV getMechanismInfo(CK_SLOT_ID id, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO *info) {
    if (!info) return CKR_ARGUMENTS_BAD;
    ENTER();
    if (id >= devices.size()) return CKR_SLOT_ID_INVALID;
    for (const auto &m : kMechanisms) {
        if (m.type != type) continue;
        *info = m.info;
        return CKR_OK;
    }
    return CKR_MECHANISM_INVALID;
}

CK_RV openSession(CK_SLOT_ID id, CK_FLAGS flags, void *, CK_NOTIFY, CK_SESSION_HANDLE *handle) {
    if (!handle) return CKR_ARGUMENTS_BAD;
    ENTER();
    if (!(flags & CKF_SERIAL_SESSION)) return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
    if (id >= devices.size()) return CKR_SLOT_ID_INVALID;
    Device &d = *devices[id];
    if (!present(d)) return CKR_TOKEN_NOT_PRESENT;
    Card card(d);
    Bytes r;
    const CK_RV rv = card.command(0x10, 0, 0, {}, &r);
    if (rv != CKR_OK) return rv;
    if (r.size() < 6 || r[0] != kProtocol) return CKR_TOKEN_NOT_RECOGNIZED;
    d.maxData = get32(r.data() + 2);
    std::unique_ptr<Session> s(new Session);
    s->slot = id;
    s->flags = flags;
    *handle = nextSession++;
    sessions[*handle] = std::move(s);
    return CKR_OK;
}

// PKCS#11 logs out when a token's last session closes.
void closed(CK_SLOT_ID id) {
    for (const auto &e : sessions) {
        if (e.second->slot == id) return;
    }
    logOut(*devices[id]);
}

CK_RV closeSession(CK_SESSION_HANDLE h) {
    SESSION(h);
    const CK_SLOT_ID id = s.slot;
    sessions.erase(found);
    closed(id);
    return CKR_OK;
}

CK_RV closeAllSessions(CK_SLOT_ID id) {
    ENTER();
    if (id >= devices.size()) return CKR_SLOT_ID_INVALID;
    for (auto i = sessions.begin(); i != sessions.end();) i = i->second->slot == id ? sessions.erase(i) : std::next(i);
    closed(id);
    return CKR_OK;
}

CK_RV getSessionInfo(CK_SESSION_HANDLE h, CK_SESSION_INFO *info) {
    if (!info) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    const bool rw = s.flags & CKF_RW_SESSION;
    info->slotID = s.slot;
    info->flags = s.flags;
    info->ulDeviceError = 0;
    info->state = d.loggedIn ? (rw ? CKS_RW_USER_FUNCTIONS : CKS_RO_USER_FUNCTIONS)
                             : (rw ? CKS_RW_PUBLIC_SESSION : CKS_RO_PUBLIC_SESSION);
    return CKR_OK;
}

CK_RV login(CK_SESSION_HANDLE h, CK_USER_TYPE user, unsigned char *pin, CK_ULONG len) {
    SESSION(h);
    if (user != CKU_USER) return CKR_USER_TYPE_INVALID;
    if (!pin) return CKR_ARGUMENTS_BAD;
    if (d.loggedIn) return CKR_USER_ALREADY_LOGGED_IN;
    // Refuse what cannot be the PIN here, so that it does not cost an attempt.
    if (len < 6 || len > 8) return CKR_PIN_LEN_RANGE;
    Bytes block(pin, pin + len);
    if (std::any_of(block.begin(), block.end(), [](uint8_t c) { return c < '0' || c > '9'; })) return CKR_PIN_INVALID;
    block.resize(8, 0xFF);
    Card card(d);
    const CK_RV rv = card.command(0x20, 0, 0x80, block);
    explicit_bzero(block.data(), block.size());
    d.loggedIn = rv == CKR_OK;
    return rv;
}

CK_RV logout(CK_SESSION_HANDLE h) {
    SESSION(h);
    if (!d.loggedIn) return CKR_USER_NOT_LOGGED_IN;
    for (auto &e : sessions) {
        if (e.second->slot == s.slot) e.second->end();
    }
    logOut(d);
    return CKR_OK;
}

CK_RV generateRandom(CK_SESSION_HANDLE h, unsigned char *out, CK_ULONG len) {
    if (!out && len) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    Card card(d);
    while (len) {
        const uint8_t n = (uint8_t)std::min<CK_ULONG>(len, 255);
        Bytes r;
        const CK_RV rv = card.command(0x19, 0, n, {}, &r);
        if (rv != CKR_OK) return rv;
        if (r.size() != n) return CKR_DEVICE_ERROR;
        memcpy(out, r.data(), n);
        out += n;
        len -= n;
    }
    return CKR_OK;
}

// ---- Objects: the handle is the key's serial number ------------------------

template <class T> Bytes raw(T v) {
    Bytes b(sizeof(v));
    memcpy(b.data(), &v, sizeof(v));
    return b;
}
Bytes flag(bool v) { return {(uint8_t)(v ? CK_TRUE : CK_FALSE)}; }

CK_RV attribute(const Key &k, CK_ATTRIBUTE_TYPE type, Bytes &out) {
    const bool aes = k.type != TYPE_HMAC, imported = k.flags & FLAG_IMPORTED;
    const bool exportable = k.flags & FLAG_EXPORTABLE;
    switch (type) {
        case CKA_CLASS: out = raw<CK_ULONG>(CKO_SECRET_KEY); break;
        case CKA_KEY_TYPE: out = raw<CK_ULONG>(aes ? CKK_AES : CKK_GENERIC_SECRET); break;
        case CKA_VALUE_LEN: out = raw<CK_ULONG>(k.len); break;
        case CKA_ID: out = k.id; break;
        case CKA_LABEL: out = k.label; break;
        case CKA_KEY_GEN_MECHANISM:
            out = raw<CK_ULONG>(imported ? CK_UNAVAILABLE_INFORMATION
                                         : (CK_ULONG)(aes ? CKM_AES_KEY_GEN : CKM_GENERIC_SECRET_KEY_GEN));
            break;
        case CKA_ALLOWED_MECHANISMS:
            if (k.type == TYPE_HMAC) {
                out = raw<CK_ULONG>(CKM_SHA256_HMAC);
                for (CK_ULONG m : {CKM_SHA384_HMAC, CKM_SHA512_HMAC}) append(out, &m, sizeof(m));
            } else {
                out = raw<CK_ULONG>(k.type == TYPE_GCM ? CKM_AES_GCM : k.type == TYPE_CMAC ? CKM_AES_CMAC : CKM_AES_KEY_WRAP);
            }
            break;
        case CKA_START_DATE:
        case CKA_END_DATE: out.clear(); break;
        case CKA_TOKEN:
        case CKA_PRIVATE:
        case CKA_SENSITIVE:
        case CKA_DESTROYABLE: out = flag(true); break;
        case CKA_ALWAYS_SENSITIVE:
        case CKA_LOCAL: out = flag(!imported); break;
        case CKA_NEVER_EXTRACTABLE: out = flag(!imported && !exportable); break;
        case CKA_EXTRACTABLE: out = flag(exportable); break;
        case CKA_ENCRYPT:
        case CKA_DECRYPT: out = flag(k.type == TYPE_GCM); break;
        case CKA_SIGN:
        case CKA_VERIFY: out = flag(k.type == TYPE_HMAC || k.type == TYPE_CMAC); break;
        case CKA_WRAP:
        case CKA_UNWRAP: out = flag(k.type == TYPE_WRAP); break;
        case CKA_MODIFIABLE:
        case CKA_COPYABLE:
        case CKA_DERIVE:
        case CKA_SIGN_RECOVER:
        case CKA_VERIFY_RECOVER:
        case CKA_TRUSTED:
        case CKA_WRAP_WITH_TRUSTED: out = flag(false); break;
        case CKA_GIGA_HSM_TOUCH_ONCE_PER_LOGIN: out = flag(k.flags & FLAG_ONCE); break;
        case CKA_VALUE: return CKR_ATTRIBUTE_SENSITIVE;
        default: return CKR_ATTRIBUTE_TYPE_INVALID;
    }
    return CKR_OK;
}

CK_RV findKey(Device &d, CK_OBJECT_HANDLE h, Key &key) {
    if (!d.loggedIn) return CKR_OBJECT_HANDLE_INVALID; // private objects are invisible
    Card card(d);
    std::vector<Key> keys;
    const CK_RV rv = listKeys(card, keys);
    if (rv != CKR_OK) return rv;
    for (const Key &k : keys) {
        if (k.serial != h) continue;
        key = k;
        return CKR_OK;
    }
    return CKR_OBJECT_HANDLE_INVALID;
}

CK_RV findObjectsInit(CK_SESSION_HANDLE h, CK_ATTRIBUTE *tmpl, CK_ULONG count) {
    if (!tmpl && count) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    if (s.finding) return CKR_OPERATION_ACTIVE;
    std::vector<Key> keys;
    if (d.loggedIn) {
        Card card(d);
        const CK_RV rv = listKeys(card, keys);
        if (rv != CKR_OK && rv != CKR_USER_NOT_LOGGED_IN) return rv;
    }
    s.found.clear();
    for (const Key &k : keys) {
        bool match = true;
        for (CK_ULONG i = 0; i < count && match; i++) {
            Bytes v;
            match = attribute(k, tmpl[i].type, v) == CKR_OK && v.size() == tmpl[i].ulValueLen &&
                    (v.empty() || !memcmp(v.data(), tmpl[i].pValue, v.size()));
        }
        if (match) s.found.push_back(k.serial);
    }
    s.finding = true;
    return CKR_OK;
}

CK_RV findObjects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE *list, CK_ULONG room, CK_ULONG *count) {
    if (!list || !count) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    if (!s.finding) return CKR_OPERATION_NOT_INITIALIZED;
    *count = std::min<CK_ULONG>(room, s.found.size());
    std::copy_n(s.found.begin(), *count, list);
    s.found.erase(s.found.begin(), s.found.begin() + *count);
    return CKR_OK;
}

CK_RV findObjectsFinal(CK_SESSION_HANDLE h) {
    SESSION(h);
    if (!s.finding) return CKR_OPERATION_NOT_INITIALIZED;
    s.finding = false;
    return CKR_OK;
}

CK_RV getAttributeValue(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE object, CK_ATTRIBUTE *tmpl, CK_ULONG count) {
    if (!tmpl && count) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    Key k;
    CK_RV rv = findKey(d, object, k);
    if (rv != CKR_OK) return rv;
    for (CK_ULONG i = 0; i < count; i++) {
        Bytes v;
        CK_RV r = attribute(k, tmpl[i].type, v);
        if (r == CKR_OK && tmpl[i].pValue && tmpl[i].ulValueLen < v.size()) r = CKR_BUFFER_TOO_SMALL;
        if (r != CKR_OK) {
            tmpl[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
            rv = r;
            continue;
        }
        if (tmpl[i].pValue && !v.empty()) memcpy(tmpl[i].pValue, v.data(), v.size());
        tmpl[i].ulValueLen = v.size();
    }
    return rv;
}

// Creates a key on the board. Requests this token cannot honour are refused,
// except that keys are always private and sensitive, even if asked not to be.
// `generate` gives the type of a new key, `wrapped` the value of one to unwrap;
// without either, the template has the value.
struct Wrapped {
    uint32_t key;
    const unsigned char *data;
    CK_ULONG len;
};
CK_RV createKey(Device &d, const CK_ATTRIBUTE *tmpl, CK_ULONG count, const CK_KEY_TYPE *generate,
                const Wrapped *wrapped, CK_OBJECT_HANDLE *out) {
    const char *env = secure_getenv("GIGA_HSM_TOUCH");
    if (env && strcmp(env, "once") != 0 && strcmp(env, "always") != 0) return CKR_ARGUMENTS_BAD;
    bool once = env && strcmp(env, "once") == 0;
    bool gcm = false, mac = false, wrap = false, exportable = false;
    bool token = false, haveType = generate != nullptr;
    CK_KEY_TYPE type = generate ? *generate : 0;
    CK_ULONG len = generate && *generate == CKK_GENERIC_SECRET ? 32 : 0;
    Bytes id, label, value;
    for (CK_ULONG i = 0; i < count; i++) {
        const CK_ATTRIBUTE &a = tmpl[i];
        if (!a.pValue && a.ulValueLen) return CKR_ATTRIBUTE_VALUE_INVALID;
        const uint8_t *p = static_cast<const uint8_t *>(a.pValue);
        CK_ULONG number = 0;
        switch (a.type) {
            case CKA_CLASS:
            case CKA_KEY_TYPE:
            case CKA_VALUE_LEN:
                if (a.ulValueLen != sizeof(number)) return CKR_ATTRIBUTE_VALUE_INVALID;
                memcpy(&number, p, sizeof(number));
                if (a.type == CKA_CLASS && number != CKO_SECRET_KEY) return CKR_ATTRIBUTE_VALUE_INVALID;
                if (a.type == CKA_VALUE_LEN) {
                    if (!generate && !wrapped) return CKR_TEMPLATE_INCONSISTENT;
                    len = number;
                }
                if (a.type == CKA_KEY_TYPE) {
                    if (generate && number != type) return CKR_TEMPLATE_INCONSISTENT;
                    type = number;
                    haveType = true;
                }
                break;
            case CKA_ID: id.assign(p, p + a.ulValueLen); break;
            case CKA_LABEL: label.assign(p, p + a.ulValueLen); break;
            case CKA_VALUE:
                if (generate || wrapped) return CKR_TEMPLATE_INCONSISTENT;
                if (a.ulValueLen > 64) return CKR_ATTRIBUTE_VALUE_INVALID;
                value.assign(p, p + a.ulValueLen);
                break;
            case CKA_TOKEN:
            case CKA_EXTRACTABLE:
            case CKA_ENCRYPT:
            case CKA_DECRYPT:
            case CKA_SIGN:
            case CKA_VERIFY:
            case CKA_WRAP:
            case CKA_UNWRAP:
            case CKA_GIGA_HSM_TOUCH_ONCE_PER_LOGIN:
                if (a.ulValueLen != 1) return CKR_ATTRIBUTE_VALUE_INVALID;
                if (a.type == CKA_TOKEN) token = *p;
                if (a.type == CKA_EXTRACTABLE) exportable = *p;
                if (a.type == CKA_ENCRYPT || a.type == CKA_DECRYPT) gcm |= *p != 0;
                if (a.type == CKA_SIGN || a.type == CKA_VERIFY) mac |= *p != 0;
                if (a.type == CKA_WRAP || a.type == CKA_UNWRAP) wrap |= *p != 0;
                if (a.type == CKA_GIGA_HSM_TOUCH_ONCE_PER_LOGIN) once = *p;
                break;
            case CKA_PRIVATE:
            case CKA_SENSITIVE:
            case CKA_DERIVE:
            case CKA_MODIFIABLE:
            case CKA_COPYABLE:
            case CKA_DESTROYABLE:
            case CKA_START_DATE:
            case CKA_END_DATE:
            case CKA_ALLOWED_MECHANISMS: break;
            default: return CKR_ATTRIBUTE_TYPE_INVALID;
        }
    }
    if (!token) return CKR_TEMPLATE_INCONSISTENT; // there are no session objects
    if (!haveType) return CKR_TEMPLATE_INCOMPLETE;
    if (wrapped) {
        if (wrapped->len < 16 + kWrapOverhead || wrapped->len > 64 + kWrapOverhead || wrapped->len % 8) return CKR_WRAPPED_KEY_LEN_RANGE;
        if (len != 0 && len != wrapped->len - kWrapOverhead) return CKR_TEMPLATE_INCONSISTENT;
        len = wrapped->len - kWrapOverhead;
        value.assign(wrapped->data, wrapped->data + wrapped->len);
    } else if (!generate) {
        if (value.empty()) return CKR_TEMPLATE_INCOMPLETE;
        len = value.size();
    } else if (len == 0) {
        return CKR_TEMPLATE_INCOMPLETE;
    }
    const bool aes = type == CKK_AES;
    if (!aes && type != CKK_GENERIC_SECRET) return CKR_ATTRIBUTE_VALUE_INVALID;
    if (aes ? (len != 16 && len != 24 && len != 32) : (len < 16 || len > 64)) {
        return generate ? CKR_KEY_SIZE_RANGE : CKR_ATTRIBUTE_VALUE_INVALID;
    }
    if (exportable && len % 8) return CKR_TEMPLATE_INCONSISTENT; // AES key wrap needs multiples of 8
    // An AES key does one job; pkcs11-tool asks for encryption unless told otherwise.
    // For HMAC keys there is no choice, so the usage flags are ignored.
    if (aes && gcm + mac + wrap > 1) return CKR_TEMPLATE_INCONSISTENT;
    const uint8_t keyType = !aes ? TYPE_HMAC : mac ? TYPE_CMAC : wrap ? TYPE_WRAP : TYPE_GCM;
    if (id.size() > kMaxId || label.size() > kMaxLabel) return CKR_ATTRIBUTE_VALUE_INVALID;

    Bytes cmd;
    if (wrapped) cmd = be32(wrapped->key);
    const uint8_t head[] = {keyType, (uint8_t)len, (uint8_t)((once ? FLAG_ONCE : 0) | (exportable ? FLAG_EXPORTABLE : 0)), (uint8_t)id.size()};
    append(cmd, head, sizeof(head));
    append(cmd, id.data(), id.size());
    cmd.push_back((uint8_t)label.size());
    append(cmd, label.data(), label.size());
    append(cmd, value.data(), value.size());
    Bytes r;
    Card card(d);
    const unsigned sw = card.send(generate ? 0x12 : wrapped ? 0x1C : 0x13, 0, 0, cmd.data(), cmd.size(), &r);
    const CK_RV rv = sw == 0x6300 ? CKR_WRAPPED_KEY_INVALID : card.result(sw);
    explicit_bzero(cmd.data(), cmd.size());
    if (!value.empty()) explicit_bzero(value.data(), value.size());
    if (rv != CKR_OK) return rv;
    if (r.size() != 4) return CKR_DEVICE_ERROR;
    *out = get32(r.data());
    return CKR_OK;
}

CK_RV createObject(CK_SESSION_HANDLE h, CK_ATTRIBUTE *tmpl, CK_ULONG count, CK_OBJECT_HANDLE *object) {
    if (!tmpl || !object) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    if (!d.loggedIn) return CKR_USER_NOT_LOGGED_IN;
    if (!(s.flags & CKF_RW_SESSION)) return CKR_SESSION_READ_ONLY;
    return createKey(d, tmpl, count, nullptr, nullptr, object);
}

CK_RV generateKey(CK_SESSION_HANDLE h, CK_MECHANISM *mechanism, CK_ATTRIBUTE *tmpl, CK_ULONG count, CK_OBJECT_HANDLE *key) {
    if (!mechanism || (!tmpl && count) || !key) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    CK_KEY_TYPE type;
    if (mechanism->mechanism == CKM_AES_KEY_GEN) type = CKK_AES;
    else if (mechanism->mechanism == CKM_GENERIC_SECRET_KEY_GEN) type = CKK_GENERIC_SECRET;
    else return CKR_MECHANISM_INVALID;
    if (!d.loggedIn) return CKR_USER_NOT_LOGGED_IN;
    if (!(s.flags & CKF_RW_SESSION)) return CKR_SESSION_READ_ONLY;
    return createKey(d, tmpl, count, &type, nullptr, key);
}

CK_RV destroyObject(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE object) {
    SESSION(h);
    Key k;
    CK_RV rv = findKey(d, object, k);
    if (rv != CKR_OK) return rv;
    if (!(s.flags & CKF_RW_SESSION)) return CKR_SESSION_READ_ONLY;
    Card card(d);
    rv = card.command(0x14, 0, 0, be32(k.serial));
    return rv == CKR_KEY_HANDLE_INVALID ? CKR_OBJECT_HANDLE_INVALID : rv;
}

CK_RV wrappingKey(Device &d, const CK_MECHANISM *mechanism, CK_OBJECT_HANDLE h, Key &key) {
    if (mechanism->mechanism != CKM_AES_KEY_WRAP) return CKR_MECHANISM_INVALID;
    if (mechanism->ulParameterLen) return CKR_MECHANISM_PARAM_INVALID; // only the standard IV
    if (!d.loggedIn) return CKR_USER_NOT_LOGGED_IN;
    const CK_RV rv = findKey(d, h, key);
    if (rv == CKR_OBJECT_HANDLE_INVALID) return CKR_WRAPPING_KEY_HANDLE_INVALID;
    if (rv == CKR_OK && key.type != TYPE_WRAP) return CKR_WRAPPING_KEY_TYPE_INCONSISTENT;
    return rv;
}

CK_RV wrapKey(CK_SESSION_HANDLE h, CK_MECHANISM *mechanism, CK_OBJECT_HANDLE wrapping, CK_OBJECT_HANDLE object,
              unsigned char *out, CK_ULONG *outLen) {
    if (!mechanism || !outLen) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    Key w, k;
    CK_RV rv = wrappingKey(d, mechanism, wrapping, w);
    if (rv != CKR_OK) return rv;
    rv = findKey(d, object, k);
    if (rv != CKR_OK) return rv == CKR_OBJECT_HANDLE_INVALID ? CKR_KEY_HANDLE_INVALID : rv;
    if (!(k.flags & FLAG_EXPORTABLE)) return CKR_KEY_UNEXTRACTABLE;
    const CK_ULONG need = k.len + kWrapOverhead, room = *outLen;
    *outLen = need;
    if (!out) return CKR_OK;
    if (room < need) return CKR_BUFFER_TOO_SMALL;
    Bytes cmd = be32(w.serial), r;
    append(cmd, be32(k.serial).data(), 4);
    Card card(d);
    rv = card.command(0x1B, 0, 0, cmd, &r);
    if (rv == CKR_OK && r.size() != need) rv = CKR_DEVICE_ERROR;
    if (rv == CKR_OK) memcpy(out, r.data(), need);
    return rv;
}

CK_RV unwrapKey(CK_SESSION_HANDLE h, CK_MECHANISM *mechanism, CK_OBJECT_HANDLE unwrapping, unsigned char *data,
                CK_ULONG len, CK_ATTRIBUTE *tmpl, CK_ULONG count, CK_OBJECT_HANDLE *key) {
    if (!mechanism || !data || (!tmpl && count) || !key) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    Key w;
    const CK_RV rv = wrappingKey(d, mechanism, unwrapping, w);
    if (rv == CKR_WRAPPING_KEY_HANDLE_INVALID) return CKR_UNWRAPPING_KEY_HANDLE_INVALID;
    if (rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT) return CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT;
    if (rv != CKR_OK) return rv;
    if (!(s.flags & CKF_RW_SESSION)) return CKR_SESSION_READ_ONLY;
    const Wrapped wrapped = {w.serial, data, len};
    return createKey(d, tmpl, count, nullptr, &wrapped, key);
}

// ---- Using keys ------------------------------------------------------------
// Data is collected here and sent in one go, so the board is not blocked for
// other programs between calls, and there is one tap for each operation.

CK_RV begin(CK_SESSION_HANDLE h, Op op, CK_MECHANISM *mechanism, CK_OBJECT_HANDLE key) {
    if (!mechanism) return CKR_ARGUMENTS_BAD;
    SESSION(h);
    if (s.op != Op::None) return CKR_OPERATION_ACTIVE;
    if (!d.loggedIn) return CKR_USER_NOT_LOGGED_IN;
    const bool mac = op == Op::Sign || op == Op::Verify;
    uint8_t type = TYPE_HMAC, algorithm = 0;
    size_t macLen = 0;
    switch (mechanism->mechanism) {
        case CKM_SHA256_HMAC: macLen = 32; break;
        case CKM_SHA384_HMAC: macLen = 48, algorithm = 1; break;
        case CKM_SHA512_HMAC: macLen = 64, algorithm = 2; break;
        case CKM_AES_CMAC: macLen = 16, type = TYPE_CMAC; break;
        case CKM_AES_GCM: type = TYPE_GCM; break;
        default: return CKR_MECHANISM_INVALID;
    }
    if (mac != (macLen != 0)) return CKR_MECHANISM_INVALID;
    Key k;
    const CK_RV rv = findKey(d, key, k);
    if (rv != CKR_OK) return rv == CKR_OBJECT_HANDLE_INVALID ? CKR_KEY_HANDLE_INVALID : rv;
    if ((k.type == TYPE_HMAC) != (type == TYPE_HMAC)) return CKR_KEY_TYPE_INCONSISTENT;
    if (k.type != type) return CKR_KEY_FUNCTION_NOT_PERMITTED; // an AES key for another job
    if (mac) {
        if (mechanism->ulParameterLen) return CKR_MECHANISM_PARAM_INVALID;
    } else {
        if (!mechanism->pParameter || mechanism->ulParameterLen != sizeof(CK_GCM_PARAMS)) return CKR_MECHANISM_PARAM_INVALID;
        const CK_GCM_PARAMS &p = *static_cast<CK_GCM_PARAMS *>(mechanism->pParameter);
        if (!p.pIv || p.ulIvLen < 12 || p.ulIvLen > 64 || (!p.pAAD && p.ulAADLen) || p.ulAADLen > d.maxData ||
            p.ulTagBits % 8 || p.ulTagBits < 96 || p.ulTagBits > 128) {
            return CKR_MECHANISM_PARAM_INVALID;
        }
        append(s.iv, p.pIv, p.ulIvLen);
        append(s.aad, p.pAAD, p.ulAADLen);
        s.tagLen = p.ulTagBits / 8;
    }
    s.key = k.serial;
    s.macLen = macLen;
    s.algorithm = algorithm;
    s.op = op;
    return CKR_OK;
}

CK_RV addData(Session &s, const Device &d, const unsigned char *in, CK_ULONG len) {
    if (!in && len) return CKR_ARGUMENTS_BAD;
    if (len > d.maxData || s.iv.size() + s.aad.size() + s.data.size() + len > d.maxData) return CKR_DATA_LEN_RANGE;
    append(s.data, in, len);
    return CKR_OK;
}

CK_RV compute(const Session &s, Device &d, uint8_t op, const Bytes &param, Bytes &out) {
    Card card(d);
    CK_RV rv = card.command(0x15, 0, 0);
    Bytes input = s.iv;
    append(input, s.aad.data(), s.aad.size());
    append(input, s.data.data(), s.data.size());
    for (size_t i = 0; rv == CKR_OK && i < input.size(); i += 255) {
        rv = card.result(card.send(0x16, 0, 0, &input[i], std::min<size_t>(255, input.size() - i)));
    }
    if (!input.empty()) explicit_bzero(input.data(), input.size());
    if (rv != CKR_OK) return rv;
    Bytes cmd = be32(s.key);
    append(cmd, param.data(), param.size());
    const unsigned sw = card.send(0x17, op, s.algorithm, cmd.data(), cmd.size(), &out);
    if (sw == 0x6300) return op == OP_CHECK ? CKR_SIGNATURE_INVALID : CKR_ENCRYPTED_DATA_INVALID;
    if (sw != 0x9000 || op == OP_MAC || op == OP_CHECK) return card.result(sw);
    if (out.size() != 4) return CKR_DEVICE_ERROR;
    const size_t len = get32(out.data());
    out.clear();
    for (size_t block = 0; out.size() < len; block++) {
        Bytes part;
        rv = card.command(0x18, (uint8_t)(block >> 8), (uint8_t)block, {}, &part);
        if (rv != CKR_OK) return rv;
        if (part.empty() || out.size() + part.size() > len) return CKR_DEVICE_ERROR;
        append(out, part.data(), part.size());
    }
    return CKR_OK;
}

// Finishes an operation that has output. Asking for the size, or giving a
// buffer that is too small, does not end it and needs no tap.
CK_RV finish(Session &s, Device &d, const unsigned char *in, CK_ULONG inLen, unsigned char *out, CK_ULONG *outLen) {
    if (!outLen || (!in && inLen)) return s.end(), CKR_ARGUMENTS_BAD;
    const size_t total = s.data.size() + inLen;
    if (s.op == Op::Decrypt && total < s.tagLen) return s.end(), CKR_ENCRYPTED_DATA_LEN_RANGE;
    const size_t need = s.op == Op::Sign ? s.macLen : s.op == Op::Encrypt ? total + s.tagLen : total - s.tagLen;
    if (!out || *outLen < need) {
        const bool query = !out;
        *outLen = need;
        return query ? CKR_OK : CKR_BUFFER_TOO_SMALL;
    }
    CK_RV rv = addData(s, d, in, inLen);
    Bytes result, param;
    if (s.op != Op::Sign) {
        param = {(uint8_t)s.iv.size()};
        append(param, be32((uint32_t)s.aad.size()).data(), 4);
        param.push_back((uint8_t)s.tagLen);
    }
    if (rv == CKR_OK) rv = compute(s, d, s.op == Op::Sign ? OP_MAC : s.op == Op::Encrypt ? OP_ENCRYPT : OP_DECRYPT, param, result);
    if (rv == CKR_OK && result.size() != need) rv = CKR_DEVICE_ERROR;
    if (rv == CKR_OK) {
        if (need) memcpy(out, result.data(), need);
        *outLen = need;
    }
    if (!result.empty()) explicit_bzero(result.data(), result.size());
    s.end();
    return rv;
}

CK_RV update(CK_SESSION_HANDLE h, Op op, unsigned char *in, CK_ULONG len) {
    SESSION(h);
    if (s.op != op) return CKR_OPERATION_NOT_INITIALIZED;
    const CK_RV rv = addData(s, d, in, len);
    if (rv != CKR_OK) return s.end(), rv;
    s.started = true;
    return CKR_OK;
}

// All output comes at the end: decrypted data may not be used before its tag
// has been checked.
CK_RV cipherUpdate(CK_SESSION_HANDLE h, Op op, unsigned char *in, CK_ULONG len, unsigned char *out, CK_ULONG *outLen) {
    if (!outLen) return CKR_ARGUMENTS_BAD;
    *outLen = 0;
    return out ? update(h, op, in, len) : CKR_OK;
}

CK_RV single(CK_SESSION_HANDLE h, Op op, unsigned char *in, CK_ULONG inLen, unsigned char *out, CK_ULONG *outLen) {
    SESSION(h);
    if (s.op != op) return CKR_OPERATION_NOT_INITIALIZED;
    if (s.started) return CKR_OPERATION_ACTIVE;
    return finish(s, d, in, inLen, out, outLen);
}

CK_RV final(CK_SESSION_HANDLE h, Op op, unsigned char *out, CK_ULONG *outLen) {
    SESSION(h);
    if (s.op != op) return CKR_OPERATION_NOT_INITIALIZED;
    return finish(s, d, nullptr, 0, out, outLen);
}

CK_RV check(Session &s, Device &d, const unsigned char *sig, CK_ULONG len) {
    CK_RV rv = CKR_ARGUMENTS_BAD;
    Bytes none;
    if (sig) rv = len != s.macLen ? CKR_SIGNATURE_LEN_RANGE : compute(s, d, OP_CHECK, Bytes(sig, sig + len), none);
    s.end();
    return rv;
}

CK_RV signInit(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE k) { return begin(h, Op::Sign, m, k); }
CK_RV sign(CK_SESSION_HANDLE h, unsigned char *in, CK_ULONG n, unsigned char *out, CK_ULONG *outLen) {
    return single(h, Op::Sign, in, n, out, outLen);
}
CK_RV signUpdate(CK_SESSION_HANDLE h, unsigned char *in, CK_ULONG n) { return update(h, Op::Sign, in, n); }
CK_RV signFinal(CK_SESSION_HANDLE h, unsigned char *out, CK_ULONG *outLen) { return final(h, Op::Sign, out, outLen); }

CK_RV verifyInit(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE k) { return begin(h, Op::Verify, m, k); }
CK_RV verify(CK_SESSION_HANDLE h, unsigned char *in, CK_ULONG n, unsigned char *sig, CK_ULONG sigLen) {
    SESSION(h);
    if (s.op != Op::Verify) return CKR_OPERATION_NOT_INITIALIZED;
    if (s.started) return CKR_OPERATION_ACTIVE;
    const CK_RV rv = addData(s, d, in, n);
    if (rv != CKR_OK) return s.end(), rv;
    return check(s, d, sig, sigLen);
}
CK_RV verifyUpdate(CK_SESSION_HANDLE h, unsigned char *in, CK_ULONG n) { return update(h, Op::Verify, in, n); }
CK_RV verifyFinal(CK_SESSION_HANDLE h, unsigned char *sig, CK_ULONG sigLen) {
    SESSION(h);
    if (s.op != Op::Verify) return CKR_OPERATION_NOT_INITIALIZED;
    return check(s, d, sig, sigLen);
}

CK_RV encryptInit(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE k) { return begin(h, Op::Encrypt, m, k); }
CK_RV encrypt(CK_SESSION_HANDLE h, unsigned char *in, CK_ULONG n, unsigned char *out, CK_ULONG *outLen) {
    return single(h, Op::Encrypt, in, n, out, outLen);
}
CK_RV encryptUpdate(CK_SESSION_HANDLE h, unsigned char *in, CK_ULONG n, unsigned char *out, CK_ULONG *outLen) {
    return cipherUpdate(h, Op::Encrypt, in, n, out, outLen);
}
CK_RV encryptFinal(CK_SESSION_HANDLE h, unsigned char *out, CK_ULONG *outLen) { return final(h, Op::Encrypt, out, outLen); }

CK_RV decryptInit(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE k) { return begin(h, Op::Decrypt, m, k); }
CK_RV decrypt(CK_SESSION_HANDLE h, unsigned char *in, CK_ULONG n, unsigned char *out, CK_ULONG *outLen) {
    return single(h, Op::Decrypt, in, n, out, outLen);
}
CK_RV decryptUpdate(CK_SESSION_HANDLE h, unsigned char *in, CK_ULONG n, unsigned char *out, CK_ULONG *outLen) {
    return cipherUpdate(h, Op::Decrypt, in, n, out, outLen);
}
CK_RV decryptFinal(CK_SESSION_HANDLE h, unsigned char *out, CK_ULONG *outLen) { return final(h, Op::Decrypt, out, outLen); }

// ---- Function table --------------------------------------------------------

template <class... Args> CK_RV unsupported(Args...) { return CKR_FUNCTION_NOT_SUPPORTED; }

CK_FUNCTION_LIST functions() {
    CK_FUNCTION_LIST f;
    f.version = {2, 40};
    f.C_Initialize = initialize;
    f.C_Finalize = finalize;
    f.C_GetInfo = getInfo;
    f.C_GetFunctionList = C_GetFunctionList;
    f.C_GetSlotList = getSlotList;
    f.C_GetSlotInfo = getSlotInfo;
    f.C_GetTokenInfo = getTokenInfo;
    f.C_GetMechanismList = getMechanismList;
    f.C_GetMechanismInfo = getMechanismInfo;
    f.C_InitToken = unsupported;
    f.C_InitPIN = unsupported;
    f.C_SetPIN = unsupported;
    f.C_OpenSession = openSession;
    f.C_CloseSession = closeSession;
    f.C_CloseAllSessions = closeAllSessions;
    f.C_GetSessionInfo = getSessionInfo;
    f.C_GetOperationState = unsupported;
    f.C_SetOperationState = unsupported;
    f.C_Login = login;
    f.C_Logout = logout;
    f.C_CreateObject = createObject;
    f.C_CopyObject = unsupported;
    f.C_DestroyObject = destroyObject;
    f.C_GetObjectSize = unsupported;
    f.C_GetAttributeValue = getAttributeValue;
    f.C_SetAttributeValue = unsupported;
    f.C_FindObjectsInit = findObjectsInit;
    f.C_FindObjects = findObjects;
    f.C_FindObjectsFinal = findObjectsFinal;
    f.C_EncryptInit = encryptInit;
    f.C_Encrypt = encrypt;
    f.C_EncryptUpdate = encryptUpdate;
    f.C_EncryptFinal = encryptFinal;
    f.C_DecryptInit = decryptInit;
    f.C_Decrypt = decrypt;
    f.C_DecryptUpdate = decryptUpdate;
    f.C_DecryptFinal = decryptFinal;
    f.C_DigestInit = unsupported;
    f.C_Digest = unsupported;
    f.C_DigestUpdate = unsupported;
    f.C_DigestKey = unsupported;
    f.C_DigestFinal = unsupported;
    f.C_SignInit = signInit;
    f.C_Sign = sign;
    f.C_SignUpdate = signUpdate;
    f.C_SignFinal = signFinal;
    f.C_SignRecoverInit = unsupported;
    f.C_SignRecover = unsupported;
    f.C_VerifyInit = verifyInit;
    f.C_Verify = verify;
    f.C_VerifyUpdate = verifyUpdate;
    f.C_VerifyFinal = verifyFinal;
    f.C_VerifyRecoverInit = unsupported;
    f.C_VerifyRecover = unsupported;
    f.C_DigestEncryptUpdate = unsupported;
    f.C_DecryptDigestUpdate = unsupported;
    f.C_SignEncryptUpdate = unsupported;
    f.C_DecryptVerifyUpdate = unsupported;
    f.C_GenerateKey = generateKey;
    f.C_GenerateKeyPair = unsupported;
    f.C_WrapKey = wrapKey;
    f.C_UnwrapKey = unwrapKey;
    f.C_DeriveKey = unsupported;
    f.C_SeedRandom = unsupported;
    f.C_GenerateRandom = generateRandom;
    f.C_GetFunctionStatus = unsupported;
    f.C_CancelFunction = unsupported;
    f.C_WaitForSlotEvent = unsupported;
    return f;
}

} // namespace

extern "C" __attribute__((visibility("default"))) CK_RV C_GetFunctionList(CK_FUNCTION_LIST **list) {
    static CK_FUNCTION_LIST table = functions();
    if (!list) return CKR_ARGUMENTS_BAD;
    *list = &table;
    return CKR_OK;
}
