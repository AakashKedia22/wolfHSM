#!/usr/bin/env python3
# port/ti/am26xx/tools/dice_leakscan.py
#
# Searches a UART log of the DICE test app built with DICE_APP_DUMP for the
# DICE secrets. It cannot know the secrets, but it can recognise them: for every
# 32 byte window of every DUMP: line it checks whether the window is
#   - the UDS:  SHA-256(window) is the UEID of the token,
#   - the IAK private key: window * G is the IAK public key,
#   - the DeviceID private key: window * G is the public key of the DeviceID
#     certificate (DICE:devcert line of the log, when present),
#   - the final CDI (or CDI_0, with the app hash): HKDF as in the HSM leads to
#     the IAK public key.
#   dice_leakscan.py --log uart.log [--app-hash HEX]
# Needs: cryptography, cbor2.
import argparse
import hashlib
import re
import sys

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def hkdf(ikm, salt, info):
    return HKDF(hashes.SHA256(), 32, salt, info).derive(ikm)


def pub_of(d32):
    d = int.from_bytes(d32, "big") % N or 1
    k = ec.derive_private_key(d, ec.SECP256R1())
    return k.public_key().public_bytes(Encoding.X962,
                                       PublicFormat.UncompressedPoint)


def iak_from_cdi(cdi):
    seed = hkdf(cdi, b"WOLFBOOT-IAK", b"WOLFBOOT-IAK")
    return hkdf(seed, b"WOLFBOOT-IAK", b"WOLFBOOT-IAK-KEY")


def devid_from_cdi0(cdi0):
    seed = hkdf(cdi0, b"WOLFBOOT-DEVICEID", b"WOLFBOOT-DEVICEID")
    return hkdf(seed, b"WOLFBOOT-DEVICEID", b"WOLFBOOT-DEVICEID-KEY")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--app-hash")
    ap.add_argument("--any-hex", action="store_true",
                    help="scan every hex string of the log, not only DUMP: lines")
    a = ap.parse_args()
    data = open(a.log, "rb").read().decode("latin-1")
    from cryptography import x509
    m = re.findall(r"DICE:pubkey:([0-9a-f]{130})", data)
    if m:
        pub = bytes.fromhex(m[-1])
    else:  # the alias certificate holds the IAK public key
        ac = re.findall(r"(?:DICE:aliascert|PROV:alias_cert):([0-9a-f]+)", data)
        pub = x509.load_der_x509_certificate(bytes.fromhex(ac[-1])) \
            .public_key().public_bytes(Encoding.X962,
                                       PublicFormat.UncompressedPoint)
    tm = re.findall(r"(?:DICE:token1|DICE:attoken|PROV:token):([0-9a-f]+)", data)
    if tm:
        tok = bytes.fromhex(tm[-1])
        claims = cbor2.loads(cbor2.loads(tok)[2])
        ueid = claims[256]
        app_hash = bytes.fromhex(a.app_hash) if a.app_hash else \
            claims[2399][-1][2]
    else:
        # P6 logs without a token: the UEID is in the alias certificate issuer
        # (serialNumber) and the app hash is its DiceTcbInfo FWID
        sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
        import dice_pki as P
        from cryptography.x509.oid import NameOID
        ac = re.findall(r"(?:DICE:aliascert|PROV:alias_cert):([0-9a-f]+)", data)
        cert = x509.load_der_x509_certificate(bytes.fromhex(ac[-1]))
        ueid = bytes.fromhex(cert.issuer.get_attributes_for_oid(NameOID.SERIAL_NUMBER)[0].value)
        fw = P.tcbinfo_parse(cert.extensions.get_extension_for_oid(P.OID_TCB).value.value)["fwids"]
        app_hash = bytes.fromhex(a.app_hash) if a.app_hash else fw[-1]
    ueid_hash = ueid[1:]
    devpub = None
    m = re.findall(r"DICE:devcert:([0-9a-f]+)", data)
    if m:
        devpub = x509.load_der_x509_certificate(bytes.fromhex(m[-1])) \
            .public_key().public_bytes(Encoding.X962,
                                       PublicFormat.UncompressedPoint)
    m = re.findall(r"PROV:devid_pub:([0-9a-f]{130})", data)
    if devpub is None and m:
        devpub = bytes.fromhex(m[-1])
    dumps = re.findall(r"DUMP:(\w+):([0-9a-f]*)", data)
    if a.any_hex:
        dumps = [("uart", h) for h in re.findall(r"[0-9a-f]{64,}", data)]
    total = 0
    seen = set()
    hits = 0
    for tag, hx in dumps:
        b = bytes.fromhex(hx)
        total += len(b)
        for i in range(0, max(0, len(b) - 31)):
            w = b[i:i + 32]
            if w in seen or w == b"\0" * 32:
                continue
            seen.add(w)
            if hashlib.sha256(w).digest() == ueid_hash:
                print("LEAK: UDS in", tag, "offset", i)
                hits += 1
            if pub_of(w) == pub:
                print("LEAK: IAK private key in", tag, "offset", i)
                hits += 1
            if devpub is not None and pub_of(w) == devpub:
                print("LEAK: DeviceID private key in", tag, "offset", i)
                hits += 1
            if pub_of(iak_from_cdi(w)) == pub:
                print("LEAK: final CDI in", tag, "offset", i)
                hits += 1
            if devpub is not None and pub_of(devid_from_cdi0(w)) == devpub:
                print("LEAK: CDI_0 in", tag, "offset", i, "(DeviceID key)")
                hits += 1
            cdi1 = hkdf(w, app_hash, b"WOLFBOOT-CDI")
            if pub_of(iak_from_cdi(cdi1)) == pub:
                print("LEAK: CDI_0 in", tag, "offset", i)
                hits += 1
    kinds = {}
    for tag, hx in dumps:
        kinds[tag] = kinds.get(tag, 0) + len(hx) // 2
    print("scanned %d dump lines, %d bytes, %d distinct 32-byte windows: %s" %
          (len(dumps), total, len(seen), kinds))
    print("RESULT:", "LEAK FOUND" if hits else "no secret found")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
