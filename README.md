# giga_hsm

Firmware that turns an Arduino Giga R1 into a USB smart card reader (CCID) with a
built-in PIV card, usable through PKCS#11 with OpenSC. It uses the standard CCID driver,
which needs the board's USB ID added once.

> **This is not a secure HSM.** Private keys are stored unencrypted in the STM32's
> internal flash. Anyone with physical access can read them over the debug port or by
> flashing other firmware. The PIN only protects against misuse over USB.

## What the card holds

Three P-256 keys, generated on the board at first boot, each with a self-signed certificate:

| PKCS#11 ID | PIV slot | Use | PIN |
|---|---|---|---|
| 01 | 9A | ECDSA signing (login, SSH, TLS) | once per session |
| 02 | 9C | ECDSA signing | for every signature |
| 03 | 9D | ECDH | once per session |

The default PIN is `123456` and the default PUK is `12345678`. **Change both.** Three wrong
attempts block either one.

Not supported: RSA, importing keys or certificates, and generating keys from the PC. The
display is not used.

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
    arduino-cli compile -b arduino:mbed_giga:giga .
    arduino-cli upload -b arduino:mbed_giga:giga -p /dev/ttyACM0 .

Use the port shown by `arduino-cli board list`. If the upload cannot find the board,
double-press RST to start the bootloader. Uploading new firmware keeps the keys.

The keys live in `0x081C0000`-`0x081FFFFF`. Keep the default flash split (2MB M7), because
an M4 sketch would overwrite them.

## Use

    pkcs11-tool -L -O                                               # list token and keys
    pkcs11-tool -l -s -m ECDSA --id 01 -i digest.bin -o sig.bin     # sign a SHA-256 digest
    pkcs11-tool -l --change-pin
    pkcs15-tool --change-pin --auth-id 02                           # change the PUK (digits only)
    pkcs15-tool --unblock-pin --auth-id 01                          # set a new PIN with the PUK
    ssh-keygen -D /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so        # SSH public keys

Other applications need the path of OpenSC's module, `opensc-pkcs11.so`.

If both the PIN and PUK are blocked, this erases the keys and creates new ones:

    opensc-tool -s 00:A4:04:00:05:A0:00:00:03:08 -s 00:FB:00:00

Sending any character over the serial port prints the firmware's status.

## Tests

    test/run_host_tests.sh          # no board needed
    PIN=123456 test/pkcs11_check.sh # against the connected board
