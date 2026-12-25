// The few PC/SC functions the module needs, loaded at run time so that building
// it needs no pcsc-lite headers. Types as in pcsc-lite on Linux.
#pragma once
#include <dlfcn.h>
#include <stdlib.h>

struct Pcsc {
    typedef long LONG;
    typedef unsigned long DWORD;
    struct ReaderState {
        const char *reader;
        void *userData;
        DWORD currentState, eventState, atrLen;
        unsigned char atr[33];
    };
    struct IoRequest {
        unsigned long protocol, length;
    };
    enum : DWORD { SCOPE_SYSTEM = 2, SHARE_SHARED = 2, PROTOCOL_T1 = 2, LEAVE_CARD = 0, STATE_PRESENT = 0x20 };
    enum : unsigned { W_RESET_CARD = 0x80100068 };

    LONG (*establish)(DWORD, const void *, const void *, LONG *);
    LONG (*release)(LONG);
    LONG (*listReaders)(LONG, const char *, char *, DWORD *);
    LONG (*statusChange)(LONG, DWORD, ReaderState *, DWORD);
    LONG (*connect)(LONG, const char *, DWORD, DWORD, LONG *, DWORD *);
    LONG (*reconnect)(LONG, DWORD, DWORD, DWORD, DWORD *);
    LONG (*disconnect)(LONG, DWORD);
    LONG (*begin)(LONG);
    LONG (*end)(LONG, DWORD);
    LONG (*transmit)(LONG, const IoRequest *, const unsigned char *, DWORD, IoRequest *, unsigned char *, DWORD *);

    bool load() {
        const char *name = secure_getenv("GIGA_HSM_PCSC_LIB"); // for tests
        void *lib = dlopen(name ? name : "libpcsclite.so.1", RTLD_NOW | RTLD_LOCAL);
        return lib && sym(lib, establish, "SCardEstablishContext") && sym(lib, release, "SCardReleaseContext") &&
               sym(lib, listReaders, "SCardListReaders") && sym(lib, statusChange, "SCardGetStatusChange") &&
               sym(lib, connect, "SCardConnect") && sym(lib, reconnect, "SCardReconnect") &&
               sym(lib, disconnect, "SCardDisconnect") && sym(lib, begin, "SCardBeginTransaction") &&
               sym(lib, end, "SCardEndTransaction") && sym(lib, transmit, "SCardTransmit");
    }

private:
    template <class F> static bool sym(void *lib, F &f, const char *name) {
        f = reinterpret_cast<F>(dlsym(lib, name));
        return f != nullptr;
    }
};
