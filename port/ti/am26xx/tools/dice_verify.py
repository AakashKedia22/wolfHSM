#!/usr/bin/env python3
# port/ti/am26xx/tools/dice_verify.py
#
# Verifies the AM263Px HSM DICE attestation token (EAT, COSE_Sign1, ESP256)
# from a UART log of the DICE test app, or from files.
#
#   dice_verify.py --log uart.log [--expect-app-hash HEX] [--expect-pubkey HEX]
#   dice_verify.py --token FILE --pubkey FILE --challenge FILE
#
# Log lines (one hex string each):
#   DICE:pubkey:<130 hex>        X9.63 point
#   DICE:challenge<N>:<hex>      challenge N sent to TOKEN
#   DICE:token<N>:<hex>          COSE_Sign1 for challenge N
# Needs: cryptography, cbor2.
import argparse
import hashlib
import re
import sys

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.exceptions import InvalidSignature

CLAIMS = {10: "nonce", 256: "ueid", 2396: "implementation-id",
          2395: "lifecycle", 2399: "sw-components"}
COMP = {1: "measurement-type", 2: "measurement", 5: "signer-id",
        6: "description"}
IMPL_ID = hashlib.sha256(b"TI AM263Px wolfHSM DICE v1").digest()


def verify(token: bytes, pub: bytes, challenge: bytes):
    """Returns the decoded claims, raises ValueError on any failure."""
    msg = cbor2.loads(token)
    if isinstance(msg, cbor2.CBORTag):
        if msg.tag != 18:
            raise ValueError("not COSE_Sign1")
        msg = msg.value
    if not (isinstance(msg, list) and len(msg) == 4):
        raise ValueError("COSE_Sign1 is not a 4 element array")
    prot, unprot, payload, sig = msg
    if cbor2.loads(prot) != {1: -9}:
        raise ValueError("protected header is not {alg: ESP256}")
    if len(sig) != 64:
        raise ValueError("signature is not 64 bytes")
    sig_struct = cbor2.dumps(["Signature1", prot, b"", payload])
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                     int.from_bytes(sig[32:], "big"))
    try:
        key.verify(der, sig_struct, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise ValueError("signature does not verify with the public key")
    claims = cbor2.loads(payload)
    if claims.get(10) != challenge:
        raise ValueError("nonce does not echo the challenge")
    if claims.get(2396) != IMPL_ID:
        raise ValueError("unexpected implementation id")
    return claims


def dump(claims):
    for k, v in claims.items():
        name = CLAIMS.get(k, str(k))
        if k == 2399:
            print("  sw-components:")
            for i, c in enumerate(v):
                print("    [%d]" % i)
                for ck, cv in c.items():
                    s = cv.hex() if isinstance(cv, bytes) else cv
                    print("      %-16s %s" % (COMP.get(ck, ck), s))
        elif isinstance(v, bytes):
            print("  %-18s %s" % (name, v.hex()))
        else:
            print("  %-18s %s" % (name, hex(v) if k == 2395 else v))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log")
    ap.add_argument("--token")
    ap.add_argument("--pubkey")
    ap.add_argument("--challenge")
    ap.add_argument("--expect-app-hash")
    ap.add_argument("--expect-hsm-hash",
                    help="H_HSM, the measurement of the hsm-firmware component")
    ap.add_argument("--expect-pubkey")
    a = ap.parse_args()

    toks = {}
    pub = None
    if a.log:
        data = open(a.log, "rb").read().decode("latin-1")
        m = re.findall(r"DICE:pubkey:([0-9a-f]{130})", data)
        if m:
            pub = bytes.fromhex(m[-1])
        for kind, n, hx in re.findall(
                r"DICE:(challenge|token)(\d+):([0-9a-f]+)", data):
            toks.setdefault(n, {})[kind] = bytes.fromhex(hx)
    else:
        pub = bytes.fromhex(open(a.pubkey).read().strip())
        toks["1"] = {"token": bytes.fromhex(open(a.token).read().strip()),
                     "challenge": bytes.fromhex(open(a.challenge).read().strip())}
    if pub is None or not toks:
        print("no pubkey or token found")
        return 2
    print("pubkey", pub.hex())
    if a.expect_pubkey and a.expect_pubkey.lower() != pub.hex():
        print("PUBKEY MISMATCH, expected", a.expect_pubkey)
        return 1
    rc = 0
    for n in sorted(toks):
        t = toks[n]
        if "token" not in t or "challenge" not in t:
            print("token %s: incomplete" % n)
            rc = 1
            continue
        try:
            claims = verify(t["token"], pub, t["challenge"])
        except ValueError as e:
            print("token %s: FAIL: %s" % (n, e))
            rc = 1
            continue
        print("token %s: OK (%d bytes), nonce echoed" % (n, len(t["token"])))
        dump(claims)
        comps = claims.get(2399, [])
        names = [c.get(6) for c in comps]
        # components: [0] hsm-firmware, [1] wolfboot, [2] boot-image (absent
        # when the loader sealed without a verified image)
        if names[:2] != ["hsm-firmware", "wolfboot"] or len(comps) not in (2, 3):
            print("  FAIL: components are not hsm-firmware, wolfboot[, image]:",
                  names)
            rc = 1
        for c in comps:
            if c.get(1) != "sha-256" or len(c.get(2, b"")) != 32:
                print("  FAIL: component", c.get(6), "is not a sha-256 measurement")
                rc = 1
        if comps and comps[0].get(5) != bytes(32):
            print("  FAIL: hsm-firmware signer id is not zero")
            rc = 1
        if a.expect_hsm_hash:
            got = comps[0][2].hex() if comps else None
            if got != a.expect_hsm_hash.lower():
                print("  FAIL: hsm-firmware hash %s, expected %s" %
                      (got, a.expect_hsm_hash))
                rc = 1
            else:
                print("  hsm-firmware hash matches the expected H_HSM")
        if a.expect_app_hash:
            got = comps[2][2].hex() if len(comps) > 2 else None
            if got != a.expect_app_hash.lower():
                print("  FAIL: boot-image hash %s, expected %s" %
                      (got, a.expect_app_hash))
                rc = 1
            else:
                print("  boot-image hash matches the expected app hash")
    return rc


if __name__ == "__main__":
    sys.exit(main())
