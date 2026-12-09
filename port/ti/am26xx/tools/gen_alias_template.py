#!/usr/bin/env python3
# port/ti/am26xx/tools/gen_alias_template.py
#
# Generates the fixed DER template of the DICE alias certificate that the HSM
# builds at SEAL (tifs/wh_am26xx_dice.c, "alias certificate template"). Prints
# the C array and the field offsets. The HSM fills the placeholders and signs
# the TBSCertificate; the signature algorithm and signature follow it.
#
#   gen_alias_template.py            print the C source for wh_am26xx_dice.c
#
# The template is X.509 v3, ECDSA P-256 / SHA-256, with
#   issuer   CN=AM263Px DICE DeviceID, serialNumber=<UEID hex>   (= the subject
#            of the DeviceID certificate, byte for byte)
#   subject  CN=AM263Px DICE Alias
#   basicConstraints CA:FALSE (critical), keyUsage digitalSignature (critical),
#   authorityKeyIdentifier = first 20 bytes of SHA-256(DeviceID public point),
#   TCG DiceTcbInfo (2.23.133.5.4.1, not critical) with fwids (SHA-256) and
#   flags ([7] OperationalFlags, debug = bit 3):
#     nfw=1 (WH_AM26XX_DICE_BOOT_AS_ROM=1, P6): the boot image (app) only
#     nfw=2 (WH_AM26XX_DICE_BOOT_AS_ROM=0): wolfBoot (layer 0) and the boot image
#   The tool prints both; the HSM source selects one with the macro.
import sys


def L(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, content):
    return bytes([tag]) + L(len(content)) + content


PH = {}  # placeholder name -> (offset in the TBS TLV, length)


class Buf:
    """Builds bytes and remembers where the placeholders end up."""

    def __init__(self):
        self.parts = []

    def raw(self, b):
        self.parts.append(("raw", b))

    def ph(self, name, n):
        self.parts.append(("ph", name, n))


def build(nfw=1):
    # Placeholder values are distinct fill bytes so the offsets can be found
    # in the built bytes
    fills = {"serial": (8, 0xE1), "ueid": (66, 0xE2), "iakpub": (65, 0xE3),
             "aki": (20, 0xE4), "fw1": (32, 0xE5), "fw2": (32, 0xE6),
             "flags": (1, 0xE7)}
    ph = {k: bytes([f]) * n for k, (n, f) in fills.items()}
    if nfw != 2:
        del ph["fw2"]

    version = tlv(0xA0, tlv(0x02, b"\x02"))
    serial = tlv(0x02, ph["serial"])
    sigalg = tlv(0x30, tlv(0x06, bytes.fromhex("2a8648ce3d040302")))

    def name_attr(oid, tag, val):
        return tlv(0x31, tlv(0x30, tlv(0x06, oid) + tlv(tag, val)))

    oid_cn = bytes.fromhex("550403")
    oid_sn = bytes.fromhex("550405")
    issuer = tlv(0x30, name_attr(oid_cn, 0x0C, b"AM263Px DICE DeviceID") +
                 name_attr(oid_sn, 0x13, ph["ueid"]))
    validity = tlv(0x30, tlv(0x17, b"200101000000Z") +
                   tlv(0x18, b"99991231235959Z"))
    subject = tlv(0x30, name_attr(oid_cn, 0x0C, b"AM263Px DICE Alias"))
    spki = tlv(0x30, tlv(0x30, tlv(0x06, bytes.fromhex("2a8648ce3d0201")) +
                         tlv(0x06, bytes.fromhex("2a8648ce3d030107"))) +
               tlv(0x03, b"\x00" + ph["iakpub"]))

    def ext(oid, critical, value):
        c = tlv(0x06, oid)
        if critical:
            c += tlv(0x01, b"\xff")
        return tlv(0x30, c + tlv(0x04, value))

    bc = ext(bytes.fromhex("551d13"), True, tlv(0x30, b""))
    ku = ext(bytes.fromhex("551d0f"), True, tlv(0x03, b"\x07\x80"))
    aki = ext(bytes.fromhex("551d23"), False, tlv(0x30, tlv(0x80, ph["aki"])))
    sha256 = bytes.fromhex("608648016503040201")

    def fwid(h):
        return tlv(0x30, tlv(0x06, sha256) + tlv(0x04, h))

    fws = fwid(ph["fw1"]) + (fwid(ph["fw2"]) if nfw == 2 else b"")
    # flags: 0x87 = [7] IMPLICIT BIT STRING, 4 unused bits, placeholder byte
    tcb = tlv(0x30, tlv(0xA6, fws) + tlv(0x87, b"\x04" + ph["flags"]))
    dice = ext(bytes.fromhex("6781050504 01".replace(" ", "")), False, tcb)
    exts = tlv(0xA3, tlv(0x30, bc + ku + aki + dice))

    tbs = tlv(0x30, version + serial + sigalg + issuer + validity + subject +
              spki + exts)
    return tbs, ph, sigalg


def offsets(nfw=1):
    """-> (template TBS with zeroed placeholders, {name: (offset, length)},
    signatureAlgorithm TLV)"""
    tbs, ph, sigalg = build(nfw)
    offs = {}
    t = bytearray(tbs)
    for k, v in ph.items():
        i = tbs.find(v)
        offs[k] = (i, len(v))
        t[i:i + len(v)] = bytes(len(v))
    return bytes(t), offs, sigalg


def emit(nfw):
    tbs, ph, sigalg = build(nfw)
    assert tbs[0] == 0x30 and tbs[1] == 0x82, "TBS must use a 2 byte length"
    offs = {}
    for k, v in ph.items():
        i = tbs.find(v)
        assert i > 0 and tbs.find(v, i + 1) < 0, k
        offs[k] = i
    t = bytearray(tbs)
    for k, v in ph.items():
        t[offs[k]:offs[k] + len(v)] = bytes(len(v))
    print("#define ALIAS_TBS_LEN    %du" % len(t))
    for k in ("serial", "ueid", "iakpub", "aki", "fw1", "fw2", "flags"):
        if k in offs:
            print("#define ALIAS_OFF_%-7s %du" % (k.upper(), offs[k]))
    print("static const uint8_t g_aliasTbs[ALIAS_TBS_LEN] = {")
    for i in range(0, len(t), 12):
        print("    " + ", ".join("0x%02X" % b for b in t[i:i + 12]) + ",")
    print("};")
    return sigalg


def main():
    print("/* generated by tools/gen_alias_template.py */")
    print("#if WH_AM26XX_DICE_BOOT_AS_ROM")
    sigalg = emit(1)
    print("#else")
    emit(2)
    print("#endif")
    print("static const uint8_t g_aliasSigAlg[%d] = {%s};" % (
        len(sigalg), ", ".join("0x%02X" % b for b in sigalg)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
