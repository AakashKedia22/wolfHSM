#!/usr/bin/env python3
# Test certificates for the DICE host test (test_dice.c, dice_pki.py verify).
#   gen_test_pki.py OUTDIR   reads OUTDIR/devid_pub.hex, writes a throwaway
#                            root and the DeviceID cert (P6: vendor/model only,
#                            no FWID) and accepted.json (app hash)
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "tools"))
import dice_pki as P
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

out = sys.argv[1]
pub = bytes.fromhex(open(os.path.join(out, "devid_pub.hex")).read().strip())
token = bytes.fromhex(open(os.path.join(out, "token.hex")).read().strip())
claims, _ = P.token_claims(token)
ueid = claims[256].hex()
comps = P.components(claims)
DER = serialization.Encoding.DER
w = lambda n, d: open(os.path.join(out, n), "wb").write(d)

k1 = ec.generate_private_key(ec.SECP256R1())
r1 = P.make_root(k1)
w("root.der", r1.public_bytes(DER))
w("devid.der", P.issue_devid(k1, r1, pub, ueid).public_bytes(DER))
w("accepted.json", json.dumps({"boot-image": [comps["boot-image"].hex()]}).encode())
print("test PKI written to", out)
