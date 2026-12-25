// Vendor attribute of giga-hsm-pkcs11.so.
#pragma once
#include "pkcs11.h"

// CK_BBOOL on secret keys, set when the key is created and fixed from then on.
// False (the default): every use needs a tap. True: the first use after each
// C_Login needs a tap, which covers all uses until logout.
#define CKA_GIGA_HSM_TOUCH_ONCE_PER_LOGIN (CKA_VENDOR_DEFINED | 0x47480001UL)
