// A libpcsclite stand-in whose only reader is this project's CCID and card
// code. OpenSC loads it through `provider_library`, so its real PKCS#11 module
// can be tested without a board or pcscd. State lives in $GIGA_HSM_STATE. With
// $GIGA_HSM_SEALED the security chip is set up, so stored keys are encrypted.
#include <stdlib.h>

#include "../../src/ccid.h"
#include "host_platform.h"

typedef long LONG, SCARDCONTEXT, SCARDHANDLE;
typedef unsigned long DWORD;
typedef const char *LPCSTR;
struct READERSTATE {
    const char *szReader;
    void *pvUserData;
    DWORD dwCurrentState, dwEventState, cbAtr;
    unsigned char rgbAtr[33];
};
struct IO_REQUEST {
    unsigned long dwProtocol, cbPciLength;
};

static const LONG E_TIMEOUT = 0x8010000A, E_UNSUPPORTED = 0x8010001F, E_SMALL = 0x80100008;
static const char kName[] = "Giga HSM (host test) 00 00";

struct Sim {
    HostCrypto crypto;
    PowerCut power;
    FileFlash flash{power, getenv("GIGA_HSM_STATE") ? getenv("GIGA_HSM_STATE") : "giga_hsm_state.bin"};
    hsm::FlashStore store{flash};
    SimAtecc simulated{power};
    hsm::Atecc chip{simulated};
    HostApprover approver;
    hsm::PivCard card{crypto, store, approver, chip};
    hsm::CcidReader reader{card};
    uint8_t reply[hsm::CcidReader::kMaxMessage];

    Sim() {
        approver.allow = !getenv("GIGA_HSM_DENY");
        if (getenv("GIGA_HSM_SEALED")) simulated.lockWith(0x42);
        card.begin();
    }
    size_t send(uint8_t type, const uint8_t *data = nullptr, size_t len = 0) {
        uint8_t m[hsm::CcidReader::kMaxMessage] = {type, (uint8_t)len, (uint8_t)(len >> 8)};
        if (len > sizeof(m) - 10) return 0;
        if (len) memcpy(m + 10, data, len);
        size_t n = reader.handle(m, 10 + len, reply);
        return n && reply[7] == 0 ? n - 10 : 0;
    }
};
static Sim &sim() {
    static Sim s;
    return s;
}

extern "C" {
const IO_REQUEST g_rgSCardT0Pci = {1, sizeof(IO_REQUEST)}, g_rgSCardT1Pci = {2, sizeof(IO_REQUEST)},
                 g_rgSCardRawPci = {4, sizeof(IO_REQUEST)};

LONG SCardEstablishContext(DWORD, const void *, const void *, SCARDCONTEXT *c) { return *c = 1, 0; }
LONG SCardReleaseContext(SCARDCONTEXT) { return 0; }
LONG SCardIsValidContext(SCARDCONTEXT) { return 0; }
LONG SCardCancel(SCARDCONTEXT) { return 0; }
LONG SCardListReaders(SCARDCONTEXT, LPCSTR, char *out, DWORD *len) {
    if (out) memcpy(out, kName, sizeof(kName)), out[sizeof(kName)] = 0;
    *len = sizeof(kName) + 1;
    return 0;
}
LONG SCardGetStatusChange(SCARDCONTEXT, DWORD, READERSTATE *rs, DWORD n) {
    bool changed = false;
    for (DWORD i = 0; i < n; i++) {
        if (strcmp(rs[i].szReader, kName)) {
            rs[i].dwEventState = rs[i].dwCurrentState;
            continue;
        }
        rs[i].dwEventState = 0x20; // PRESENT
        rs[i].cbAtr = hsm::PivCard::atr(rs[i].rgbAtr, sizeof(rs[i].rgbAtr));
        if (!(rs[i].dwCurrentState & 0x20)) rs[i].dwEventState |= 2, changed = true;
    }
    return changed ? 0 : E_TIMEOUT;
}
LONG SCardConnect(SCARDCONTEXT, LPCSTR, DWORD, DWORD, SCARDHANDLE *h, DWORD *proto) {
    *h = 1, *proto = 2;
    return sim().send(0x62) ? 0 : E_UNSUPPORTED;
}
LONG SCardReconnect(SCARDHANDLE, DWORD, DWORD, DWORD, DWORD *proto) {
    *proto = 2;
    return sim().send(0x62) ? 0 : E_UNSUPPORTED;
}
LONG SCardDisconnect(SCARDHANDLE, DWORD) { return 0; }
LONG SCardBeginTransaction(SCARDHANDLE) { return 0; }
LONG SCardEndTransaction(SCARDHANDLE, DWORD) { return 0; }
LONG SCardStatus(SCARDHANDLE, char *, DWORD *nameLen, DWORD *state, DWORD *proto, unsigned char *atr,
                 DWORD *atrLen) {
    if (nameLen) *nameLen = sizeof(kName);
    if (state) *state = 0x34;
    if (proto) *proto = 2;
    if (atrLen) *atrLen = atr ? hsm::PivCard::atr(atr, *atrLen) : 13;
    return 0;
}
LONG SCardControl(SCARDHANDLE, DWORD, const void *, DWORD, void *, DWORD, DWORD *n) {
    if (n) *n = 0;
    return E_UNSUPPORTED;
}
LONG SCardGetAttrib(SCARDHANDLE, DWORD, unsigned char *, DWORD *) { return E_UNSUPPORTED; }
LONG SCardTransmit(SCARDHANDLE, const IO_REQUEST *, const unsigned char *in, DWORD inLen, IO_REQUEST *,
                   unsigned char *out, DWORD *outLen) {
    size_t n = sim().send(0x6F, in, inLen);
    if (!n) return E_UNSUPPORTED;
    if (n > *outLen) return E_SMALL;
    memcpy(out, sim().reply + 10, n);
    *outLen = n;
    return 0;
}
}
