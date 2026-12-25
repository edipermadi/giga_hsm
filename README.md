# giga_hsm

Firmware that turns an Arduino Giga R1 into a USB smart card reader (CCID) with a
built-in PIV card, usable through PKCS#11 with OpenSC. It uses the standard CCID driver,
which needs the board's USB ID added once.

Every use of a private key must be approved by touch on the Giga Display Shield.

> **This is not a secure HSM.** Private keys are stored unencrypted in the STM32's
> internal flash. Anyone with physical access can read them over the debug port or by
> flashing other firmware. The PIN only protects against misuse over USB.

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

Not supported: importing keys or certificates, and generating keys from the PC.

## Touch approval

Each private-key operation shows the key and the first 8 bytes of the digest (or of the
peer's public key), and waits for **Approve** or **Deny**. Without an answer it is denied
after 30 seconds. One tap covers one operation. Some programs, `pkcs11-tool` among them,
repeat a refused request once, so the prompt can come back after you deny it. Without a
working display the certificates can still be read, but private keys cannot be used.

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
double-press RST to start the bootloader. Uploading new firmware keeps the keys.

The keys live in `0x081A0000`-`0x081FFFFF`. Keep the default flash split (2MB M7), because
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

If both the PIN and PUK are blocked, this erases the keys and creates new ones:

    opensc-tool -s 00:A4:04:00:05:A0:00:00:03:08 -s 00:FB:00:00

Sending any character over the serial port prints the firmware's status, how recent prompts
ended, the uptime, and the firmware fault that caused the last restart, if there was one.

## Tests

    test/run_host_tests.sh          # no board needed
    PIN=123456 test/pkcs11_check.sh # against the connected board
