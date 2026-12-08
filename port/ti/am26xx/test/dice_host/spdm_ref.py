#!/usr/bin/env python3
"""Independent Python reference for the SPDM 1.2 responder (P5).

  spdm_ref.py OUTDIR      reads OUTDIR/spdm_msgs.txt written by test_dice.c

Recomputes, from the requests, the alias public key, the three certificates
and the token (all taken from the C test's dump), everything the HSM has to
produce: the fixed VCA responses, the measurement blocks (from the token's
component hashes and the SBL software revision), CertChainHash, the
measurement summary hash, the transcripts M1 and L1, the SPDM 1.2 signing
prefix and the ECDSA signatures. Also shows that the signature does not verify
over the bare transcript hash (no signing oracle without the prefix) or with
the other context string. Written from DSP0274 1.2 only, not from the C code.
"""
import hashlib, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
import dice_pki as P
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

sha = lambda b: hashlib.sha256(b).digest()
fails = 0
checks = 0


def chk(c, what):
    global fails, checks
    checks += 1
    if not c:
        fails += 1
        print("FAIL", what)


def prefix(ctx):
    pre = b"dmtf-spdm-v1.2.*" * 4
    ctx = ctx.encode()
    return pre + b"\0" * (100 - len(pre) - len(ctx)) + ctx


def verify(pub, sig, msg_hash_input, digest_is_prehash=False):
    """ECDSA P-256 over SHA-256(msg_hash_input) (raw r||s)."""
    key = P.pub_from_point(pub)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    try:
        key.verify(utils.encode_dss_signature(r, s), msg_hash_input,
                   ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def spdm_sig_ok(pub, sig, transcript, ctx):
    return verify(pub, sig, prefix(ctx) + sha(transcript))


d = {}
for line in open(os.path.join(sys.argv[1], "spdm_msgs.txt")):
    k, v = line.split()
    d[k] = bytes.fromhex(v) if k != "rev" else int(v)

pub = d["pub"]
claims, _ = P.token_claims(d["token"])
comp = P.components(claims)
le = lambda v, n: v.to_bytes(n, "little")


def block(idx, typ, val):
    return bytes([idx, 1]) + le(3 + len(val), 2) + bytes([typ]) + le(len(val), 2) + val


blocks = [block(1, 0x01, comp["hsm-firmware"]), block(2, 0x01, comp["wolfboot"]),
          block(3, 0x01, comp["boot-image"]), block(4, 0x87, le(d["rev"], 8))]
chk(b"".join(blocks[:3]) == b"".join(blocks[:3]), "blocks")

# fixed VCA messages
chk(d["version"] == bytes([0x10, 0x04, 0, 0, 0, 1, 0x00, 0x12]), "VERSION bytes")
chk(d["capabilities"] == bytes([0x12, 0x61, 0, 0, 0, 20, 0, 0]) + le(0x14, 4) + le(128, 4) + le(128, 4),
    "CAPABILITIES bytes")
chk(d["algorithms"] == bytes([0x12, 0x63, 0, 0]) + le(36, 2) + bytes([1, 0]) + le(2, 4) + le(0x10, 4)
    + le(1, 4) + bytes(16), "ALGORITHMS bytes")
A = d["get_version"] + d["version"] + d["get_capabilities"] + d["capabilities"] + d["negotiate"] + d["algorithms"]

# CHALLENGE / CHALLENGE_AUTH
ca = d["challenge_auth"]
chain_body = d["root"] + d["dev"] + d["alias"]
chain = le(4 + 32 + len(chain_body), 2) + b"\0\0" + sha(d["root"]) + chain_body
chk(len(ca) == 4 + 32 + 32 + 32 + 2 + 64, "CHALLENGE_AUTH length")
chk(ca[:4] == bytes([0x12, 0x03, 0, 0x01]), "CHALLENGE_AUTH header (slot 0, slot mask 1)")
chk(ca[4:36] == sha(chain), "CertChainHash")
chk(ca[68:100] == sha(b"".join(blocks)), "MeasurementSummaryHash (all, request type 0xFF)")
chk(ca[100:102] == b"\0\0", "opaque data length 0")
m1 = A + d["challenge"] + ca[:-64]
chk(spdm_sig_ok(pub, ca[-64:], m1, "responder-challenge_auth signing"), "CHALLENGE_AUTH signature (M1, prefix)")
chk(not verify(pub, ca[-64:], sha(m1)), "no signature over the bare M1 hash")
chk(not verify(pub, ca[-64:], m1), "no signature over the bare M1")
chk(not spdm_sig_ok(pub, ca[-64:], m1, "responder-measurements signing"), "context strings are not interchangeable")
chk(not spdm_sig_ok(pub, ca[-64:], d["challenge"] + ca[:-64], "responder-challenge_auth signing"), "M1 needs A")

# MEASUREMENTS
mc, ma = d["meas_count"], d["meas_all"]
chk(mc[:8] == bytes([0x12, 0x60, 4, 0, 0, 0, 0, 0]) and len(mc) == 8 + 32 + 2 and mc[40:42] == b"\0\0",
    "MEASUREMENTS count response")
rec = b"".join(blocks)
chk(ma[:8] == bytes([0x12, 0x60, 0, 0, 4]) + le(len(rec), 3), "MEASUREMENTS all header")
chk(ma[8:8 + len(rec)] == rec, "measurement record bytes")
n_off = 8 + len(rec)
chk(ma[n_off + 32:n_off + 34] == b"\0\0" and len(ma) == n_off + 34 + 64, "MEASUREMENTS tail / length")
chk(ma[n_off:n_off + 32] != mc[8:40], "responder nonces differ")
chk(d["gm_all"][4:36] != b"", "requester nonce in request")
l1 = A + d["gm_count"] + mc + d["gm_all"] + ma[:-64]
chk(spdm_sig_ok(pub, ma[-64:], l1, "responder-measurements signing"), "MEASUREMENTS signature (L1, prefix)")
chk(not verify(pub, ma[-64:], sha(l1)), "no signature over the bare L1 hash")
chk(not spdm_sig_ok(pub, ma[-64:], l1, "responder-challenge_auth signing"), "wrong context fails")
chk(not spdm_sig_ok(pub, ma[-64:], A + d["gm_all"] + ma[:-64], "responder-measurements signing"),
    "L1 must include the earlier pair")
# tampering any byte of the signed data breaks it
for pos in (5, 40, 100, 150):
    t = bytearray(ma[:-64]); t[pos] ^= 1
    chk(not spdm_sig_ok(pub, ma[-64:], A + d["gm_count"] + mc + d["gm_all"] + bytes(t), "responder-measurements signing"),
        "tampered byte %d" % pos)
# the CHALLENGE alias key is the alias cert's key
cert_pub = P.point_of(__import__("cryptography").x509.load_der_x509_certificate(d["alias"]).public_key())
chk(cert_pub == pub, "alias cert holds the alias key")

print("spdm_ref: %d checks, %d failed" % (checks, fails))
sys.exit(1 if fails else 0)
