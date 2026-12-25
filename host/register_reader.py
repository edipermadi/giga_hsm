#!/usr/bin/env python3
"""Add the Arduino Giga (2341:0266) to libccid's list of supported readers.

pcscd ignores CCID devices whose USB ID is not in this file. Safe to run again,
for example after a libccid upgrade replaces the file.
"""
import os
import plistlib
import re
import sys

PATH = sys.argv[1] if len(sys.argv) > 1 else "/etc/libccid_Info.plist"
ENTRY = {"ifdVendorID": "0x2341", "ifdProductID": "0x0266", "ifdFriendlyName": "Arduino Giga HSM"}


def readers(text):
    p = plistlib.loads(text.encode())
    columns = [p[key] for key in ENTRY]
    if len({len(c) for c in columns}) != 1:
        sys.exit(f"{PATH}: reader lists differ in length, not touching it")
    return [(v.lower(), i.lower(), n) for v, i, n in zip(*columns)]


with open(PATH, encoding="utf-8") as f:
    old = f.read()
before = readers(old)
if any(r[:2] == ("0x2341", "0x0266") for r in before):
    print(f"{PATH}: already registered")
    sys.exit()

new = old
for key, value in ENTRY.items():
    new, n = re.subn(rf"(<key>{key}</key>\s*<array>)", rf"\1\n\t\t<string>{value}</string>", new)
    if n != 1:
        sys.exit(f"{PATH}: unexpected layout near {key}, not touching it")
if readers(new) != [("0x2341", "0x0266", ENTRY["ifdFriendlyName"])] + before:
    sys.exit(f"{PATH}: edit check failed, not touching it")

tmp = PATH + ".new"
with open(tmp, "w", encoding="utf-8") as f:
    f.write(new)
os.chmod(tmp, os.stat(PATH).st_mode & 0o777)
os.replace(tmp, PATH)
print(f"{PATH}: registered. Now run: systemctl restart pcscd")
