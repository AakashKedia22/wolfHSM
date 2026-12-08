#!/usr/bin/env python3
# Test certificates for the DICE host test (test_dice.c, PROVISION checks).
#   gen_test_pki.py OUTDIR       reads OUTDIR/devid_pub.hex and the token,
#                                writes root/devid certs and bad variants
import hashlib, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "tools"))
import dice_pki as P
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509

out = sys.argv[1]
pub = bytes.fromhex(open(os.path.join(out, "devid_pub.hex")).read().strip())
token = bytes.fromhex(open(os.path.join(out, "p4_token.hex")).read().strip())
claims, _ = P.token_claims(token)
ueid = claims[256].hex()
comps = P.components(claims)
hhsm = comps["hsm-firmware"]
DER = serialization.Encoding.DER
w = lambda n, d: open(os.path.join(out, n), "wb").write(d)

k1 = ec.generate_private_key(ec.SECP256R1())
k2 = ec.generate_private_key(ec.SECP256R1())
r1, r2 = P.make_root(k1), P.make_root(k2)
w("root.der", r1.public_bytes(DER))
w("root2.der", r2.public_bytes(DER))
w("devid.der", P.issue_devid(k1, r1, pub, ueid, hhsm).public_bytes(DER))
pubb = bytes.fromhex(open(os.path.join(out, "devid_pub_b.hex")).read().strip())
w("devid_b.der", P.issue_devid(k1, r1, pubb, ueid, hhsm).public_bytes(DER))
w("devid_b_root2.der", P.issue_devid(k2, r2, pubb, ueid, hhsm).public_bytes(DER))
other = P.point_of(ec.generate_private_key(ec.SECP256R1()).public_key())
w("devid_otherkey.der", P.issue_devid(k1, r1, other, ueid, hhsm).public_bytes(DER))
# signed by another CA that carries the same subject name as the root
w("devid_otherca.der", P.issue_devid(k2, r1, pub, ueid, hhsm).public_bytes(DER))
# right key and signature, issuer name is not the root's subject
bad = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "other CA")])
b = (x509.CertificateBuilder().subject_name(P.devid_name(ueid)).issuer_name(bad)
     .public_key(P.pub_from_point(pub)).serial_number(7)
     .not_valid_before(r1.not_valid_before_utc)
     .not_valid_after(r1.not_valid_after_utc)
     .sign(k1, P.hashes.SHA256()))
w("devid_wrongissuer.der", b.public_bytes(DER))
w("accepted.json", json.dumps({
    "hsm-firmware": [hhsm.hex()],
    "wolfboot": [comps["wolfboot"].hex()],
    "boot-image": [comps["boot-image"].hex()]}).encode())
print("test PKI written to", out)
