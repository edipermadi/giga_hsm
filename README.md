# giga_hsm

Firmware that turns an Arduino Giga R1 into a USB smart card reader (CCID) with a
built-in PIV card, usable through PKCS#11 with OpenSC. It uses the standard CCID driver,
which needs the board's USB ID added once.

Every use of a private key must be approved by touch on the Giga Display Shield.

> **This is not a certified HSM.** Until you [encrypt the stored keys](#encrypted-storage),
> anyone with physical access can read them from the STM32's internal flash, and the PIN only
> protects against misuse over USB. Afterwards a stolen board or a copy of its flash is of
> little use without the PIN, but someone who can tamper with the board while you still use
> it can get at the keys.

## What the card holds

Six keys, generated on the board at first boot, each with a self-signed certificate:

| PKCS#11 ID | PIV slot | Key | Use | PIN |
|---|---|---|---|---|
| 01 | 9A | P-256 | ECDSA signing (login, SSH, TLS) | once per session |
| 02 | 9C | P-256 | ECDSA signing | for every signature |
| 03 | 9D | P-256 | ECDH | once per session |
| 05 | 82 | P-384 | ECDSA signing | once per session |
| 06 | 83 | RSA-2048 | signing (PKCS#1 v1.5, PSS) and decryption | once per session |
| 07 | 84 | P-384 | ECDH | once per session |

OpenSC labels keys 05 to 07 "Retired KEY MAN", because PIV has no other spare slots. They
work like the rest. Boards with firmware from before these keys existed create them at the
first start after the upgrade, and keep their old keys and PIN.

The default PIN is `123456` and the default PUK is `12345678`. **Change both.** Three wrong
attempts block either one.

OpenSC cannot generate or import key pairs on this card.

It can also hold up to 16 AES and HMAC keys, which start out empty and need the project's own
PKCS#11 module. See [AES and HMAC keys](#aes-and-hmac-keys).

## Encrypted storage

Private keys, AES keys and HMAC keys can be stored encrypted, using the ATECC608A security
chip on the Giga R1. **This locks the chip for good.** It cannot be undone, and leaves the chip
of little use to other projects. Your keys, certificates, PIN and PUK stay the same.

    opensc-tool -s 80:21:00:00      # then tap Approve on the display

Until then the display says "ready, but keys are not encrypted". If the power fails halfway,
nothing is lost. When the display says "log in to finish encrypting the keys", do that;
otherwise run the command again.

**Choose an 8-digit PIN and a PUK that is hard to guess first.** Either one opens the storage,
and the defaults are the first thing anyone would try.

How it works: the keys are encrypted with a random master key (AES-256-GCM), which is itself
stored encrypted under the PIN and under the PUK. Turning a PIN into a key takes 17 operations
in the security chip, whose secrets cannot be read out. The master key is in RAM only while
someone is logged in, and a private key only while it is being used.

| Situation | What protects the keys |
|---|---|
| Someone copies the flash | Useless without this board's security chip |
| Someone steals the board | Every guess has to go through the chip, and the chip stops for good after 2,097,151 PIN or PUK checks. That is 2% of all 8-digit PINs, **but every 6-digit PIN** |
| Someone reads the board's RAM while you are logged in | Nothing |
| Someone changes the firmware, or taps the wires to the chip, before you log in | Nothing |

Things to know:

- **Do not go back to firmware from before this feature.** It cannot read encrypted keys, and
  creates new ones in their place.
- If the board or the security chip breaks, the keys are gone. Only AES and HMAC keys
  [created with `--extractable`](#backing-up-keys-and-moving-them-to-another-board) can be backed up.
- Your own logins count towards the chip's limit too. At 100 a day it lasts more than 50 years.
  Sending a character over the serial port shows how many are used.
- Certificates, public keys, key names and the number of PIN attempts left are not encrypted.
- The chip is locked with its factory configuration. The secrets are in slots 4 and 7. Slots
  0-2 and 8-14 stay usable for other sketches.

## Touch approval

Each use of a key shows the key and the first 8 bytes of the digest (or of the
peer's public key), and waits for **Approve** or **Deny**. Without an answer it is denied
after 30 seconds. One tap covers one operation. Some programs, `pkcs11-tool` among them,
repeat a refused request once, so the prompt can come back after you deny it. Without a
working display the certificates can still be read, but keys cannot be used.

RSA decryption and RSA-PSS signatures look the same to the card, so for those the prompt says
"Decrypt or sign" and shows the start of the raw input instead of a digest.

The display shows a digest, not the document, so it proves that someone was present, not
what was signed. PIN changes and reading certificates do not ask.

## Host setup (Debian/Ubuntu)

    sudo apt install pcscd opensc
    sudo cp udev/60-giga-hsm.rules /etc/udev/rules.d/
    sudo udevadm control --reload && sudo udevadm trigger --subsystem-match=usb
    sudo host/register_reader.py
    sudo systemctl restart pcscd

`register_reader.py` adds the Giga's USB ID to `/etc/libccid_Info.plist`; pcscd ignores
readers that are not listed there. Run it again if a libccid upgrade replaces that file.

## Build and flash

    arduino-cli core install arduino:mbed_giga
    arduino-cli lib install lvgl Arduino_GigaDisplayTouch
    ./build.sh                 # compile
    ./build.sh /dev/ttyACM0    # compile and upload

Use `build.sh`, not the IDE's build button: it selects the project's own LVGL settings
(`src/giga_lv_conf.h`). Tested with LVGL 9.6.0 and Giga core 4.6.0.

Use the port shown by `arduino-cli board list`. If the upload cannot find the board,
double-press RST to start the bootloader. Uploading newer firmware keeps the keys.

The keys live in `0x08160000`-`0x081FFFFF`. Keep the default flash split (2MB M7), because
an M4 sketch would overwrite them.

## Use

    pkcs11-tool -L -O                                               # list token and keys
    pkcs11-tool -l -s -m ECDSA --id 01 -i digest.bin -o sig.bin     # sign a SHA-256 digest
    pkcs11-tool -l -s -m SHA256-RSA-PKCS --id 06 -i file -o sig.bin # sign a file with RSA
    pkcs11-tool -l --change-pin
    pkcs15-tool --change-pin --auth-id 02                           # change the PUK (digits only)
    pkcs15-tool --unblock-pin --auth-id 01                          # set a new PIN with the PUK
    ssh-keygen -D /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so        # SSH public keys

Other applications need the path of OpenSC's module, `opensc-pkcs11.so`.

If both the PIN and PUK are blocked, this erases all keys, including AES and HMAC keys, and
creates new key pairs:

    opensc-tool -s 00:A4:04:00:05:A0:00:00:03:08 -s 00:FB:00:00

Sending any character over the serial port prints the firmware's status, how recent prompts
ended, the uptime, and the firmware fault that caused the last restart, if there was one.

## AES and HMAC keys

OpenSC does not support secret keys on PIV cards, so these have a module of their own. Both
modules can be used at the same time, with the same PIN, but each has its own login.

    host/pkcs11/build.sh                             # needs only g++
    p11() { pkcs11-tool --module "$PWD/build/giga-hsm-pkcs11.so" -l "$@"; }

    p11 --keygen --key-type AES:32 --label files --id 01
    p11 --keygen --key-type GENERIC:32 --label api --id 02
    p11 --write-object key.bin --type secrkey --key-type GENERIC:32 --label shared --id 03
    p11 --sign -m SHA256-HMAC --id 02 -i message -o mac
    p11 --encrypt -m AES-GCM --iv <24 hex digits> --tag-bits-len 128 --id 01 -i plain -o sealed
    p11 --decrypt -m AES-GCM --iv <the same> --tag-bits-len 128 --id 01 -i sealed -o plain
    p11 --delete-object --type secrkey --id 02

| Key | Mechanisms | Key size in bytes |
|---|---|---|
| `GENERIC` | HMAC with SHA-256, SHA-384 or SHA-512 | 16 to 64 |
| `AES` | AES-GCM | 16, 24 or 32 |
| `AES` with `--usage-sign` | AES-CMAC | 16, 24 or 32 |
| `AES` with `--usage-wrap` | AES key wrap (RFC 3394) | 16, 24 or 32 |

An AES key does only the job it was created for. Each operation takes up to 32 KB of input. **Never use an IV twice with the same AES key**; the board
does not check this. Keys cannot be read back, so keep a copy of one you import if you need it.
`pkcs11-tool` prints a warning about `VALUE` when it lists them, which is expected.

### Backing up keys and moving them to another board

A key can leave the board only if it was created with `--extractable`, and then only encrypted
with a wrapping key. Its length must be a multiple of 8 bytes. Every export asks for a tap and
shows both keys. The second board needs the same wrapping key, so import that from a file:

    p11 --write-object wrap.bin --type secrkey --key-type AES:32 --usage-wrap --label backup --id 10
    p11 --keygen --key-type GENERIC:32 --extractable --label api2 --id 11
    p11 --wrap -m AES-KEY-WRAP --id 10 --application-id 11 -o api2.wrapped
    p11 --unwrap -m AES-KEY-WRAP --id 10 -i api2.wrapped --key-type GENERIC: \
        --application-id 12 --application-label api2-copy

**Anyone with `wrap.bin` and the wrapped file has the key**, so keep that file offline or delete
it. Anyone who has your PIN can also import a wrapping key of their own; the tap is what stops
them from using it to export yours.

### Touch approval for each key

What a key asks for is chosen when it is created and cannot be changed later:

- **Every use** (the default): one tap for each operation.
- **Once per login**: the first use after a login asks, and the display says that approving
  allows every use until the PC logs out. `pkcs11-tool` logs in on every run, so this is for
  programs that stay logged in. Until logout, other programs that use this module can use the
  key as well.

For the second kind, set `GIGA_HSM_TOUCH=once` when creating the key, or the attribute
`CKA_GIGA_HSM_TOUCH_ONCE_PER_LOGIN` from `host/pkcs11/giga_hsm_pkcs11.h` in your own code.
Deleting and exporting a key always ask. Creating one needs only the PIN.

The prompt shows the start of the SHA-256 of the data, which you can compare with `sha256sum`.
A refused request returns `CKR_FUNCTION_REJECTED`.

## Tests

    test/run_host_tests.sh          # no board needed
    PIN=123456 test/pkcs11_check.sh # against the connected board

    # AES and HMAC keys on the board (24 taps)
    g++ -std=c++17 test/module_check.cpp -lcrypto -ldl -o build/module_check
    build/module_check build/giga-hsm-pkcs11.so 123456

The host tests include power cuts at every step of encrypting the keys, with a simulated flash
and security chip. To try that on a board without locking its chip, build with
`EXTRA_FLAGS=-DGIGA_HSM_SIMULATED_CHIP`. **That build protects nothing, and the normal firmware
cannot open keys that it encrypted**, so use it only on a board whose keys you can lose.
