#!/usr/bin/env python3
# port/ti/am26xx/tools/dice_pki_test.py
#
# Tests of dice_pki.py verify. No board needed: a synthetic device (its own
# DeviceID key, alias key and token, the alias certificate built from the same
# DER template as the HSM, gen_alias_template.py) under a throwaway root CA.
# Each negative case must fail with its own reason code.
#
#   dice_pki_test.py                                  synthetic cases
#   dice_pki_test.py --log ATT.log --log2 ATT2.log --pki DIR --prov-log P.log
#       also the cases that use a real device's logs (replay, wrong root,
#       expired / not yet valid DeviceID cert, forged alias cert, hash not on
#       the accepted list). DIR holds root.der, root.key, accepted_att.json.
import argparse, datetime, hashlib, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cbor2
import dice_pki as P
import gen_alias_template as G
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

DER = serialization.Encoding.DER
fails = 0
checks = 0


def expect(name, code, fn):
    """fn() must raise PkiError(code) (code None: must pass)"""
    global fails, checks
    checks += 1
    try:
        fn()
        got = None
    except P.PkiError as e:
        got = e.code
    ok = got == code
    fails += 0 if ok else 1
    print("%-4s %-46s %s" % ("ok" if ok else "FAIL", name,
                             got if got else "accepted"))


def alias_cert(devid_key, devid_point, alias_point, ueid_hex, fw1, fw2, ext_ok=True,
               kid=None):
    """Alias cert from the HSM template, signed by devid_key (r || s -> DER)"""
    t, offs, sigalg = G.offsets()
    t = bytearray(t)

    def put(k, v):
        o, n = offs[k]
        assert len(v) == n
        t[o:o + n] = v
    ser = bytearray(hashlib.sha256(alias_point).digest()[:8])
    ser[0] = (ser[0] & 0x7F) | 0x40
    put("serial", bytes(ser))
    put("ueid", ueid_hex.encode())
    put("iakpub", alias_point)
    put("aki", kid or P.key_id(devid_point))
    put("fw1", fw1)
    put("fw2", fw2)
    sig = devid_key.sign(bytes(t), ec.ECDSA(hashes.SHA256()))
    body = bytes(t) + sigalg + P.tlv(0x03, b"\x00" + sig)
    return P.tlv(0x30, body)


def token(alias_key, nonce, ueid, comps):
    claims = {10: nonce, 256: ueid, 2396: P.IMPL_ID, 2395: 0x3000,
              2399: [{1: "sha-256", 2: h, 5: bytes(32), 6: n}
                     for n, h in comps]}
    prot = cbor2.dumps({1: -9})
    payload = cbor2.dumps(claims)
    sig = alias_key.sign(cbor2.dumps(["Signature1", prot, b"", payload]),
                         ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(sig)
    return cbor2.dumps([prot, {}, payload, r.to_bytes(32, "big") + s.to_bytes(32, "big")])


def synthetic():
    rk = ec.generate_private_key(ec.SECP256R1())
    root = P.make_root(rk)
    dk = ec.generate_private_key(ec.SECP256R1())
    ak = ec.generate_private_key(ec.SECP256R1())
    dpt = P.point_of(dk.public_key())
    apt = P.point_of(ak.public_key())
    ueid = b"\x01" + os.urandom(32)
    hhsm, hl0, happ = (os.urandom(32) for _ in range(3))
    devid = P.issue_devid(rk, root, dpt, ueid.hex(), hhsm)
    return dict(rk=rk, root=root, dk=dk, ak=ak, dpt=dpt, apt=apt, ueid=ueid,
                hhsm=hhsm, hl0=hl0, happ=happ, devid=devid)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log"); ap.add_argument("--log2"); ap.add_argument("--pki")
    ap.add_argument("--prov-log")
    a = ap.parse_args()
    now = P.now_utc()
    S = synthetic()
    nonce = os.urandom(32)
    acc = {"hsm-firmware": [S["hhsm"].hex()], "wolfboot": [S["hl0"].hex()],
           "boot-image": [S["happ"].hex()]}
    comps = [("hsm-firmware", S["hhsm"]), ("wolfboot", S["hl0"]),
             ("boot-image", S["happ"])]
    rootd = S["root"].public_bytes(DER)
    devd = S["devid"].public_bytes(DER)
    ueid = S["ueid"]
    ali = alias_cert(S["dk"], S["dpt"], S["apt"], ueid.hex(), S["hl0"], S["happ"])
    tok = token(S["ak"], nonce, ueid, comps)

    def v(root=rootd, dev=devd, alias=ali, t=tok, n=nonce, accepted=acc, at=now,
          devroot=None):
        P.verify_chain(root, devroot, dev, alias, t, n, accepted, at)

    expect("good chain", None, v)
    expect("device sends another root", "ROOT_MISMATCH",
           lambda: v(devroot=b"x" + rootd))
    other = P.make_root(ec.generate_private_key(ec.SECP256R1())).public_bytes(DER)
    expect("trusted root is another CA", "DEVID_SIG", lambda: v(root=other))
    expect("DeviceID cert expired", "EXPIRED",
           lambda: v(at=now + datetime.timedelta(days=400)))
    expect("DeviceID cert not yet valid", "NOT_YET_VALID",
           lambda: v(at=now - datetime.timedelta(days=5)))
    # DeviceID cert variants signed by the real root
    def devvar(**kw):
        return P.issue_devid(S["rk"], S["root"], S["dpt"], ueid.hex(),
                             S["hhsm"], **kw).public_bytes(DER)
    expect("DeviceID cert validity in the past", "EXPIRED",
           lambda: v(dev=devvar(days=10,
                    not_before=now - datetime.timedelta(days=100))))
    expect("DeviceID cert starts in the future", "NOT_YET_VALID",
           lambda: v(dev=devvar(not_before=now + datetime.timedelta(days=30))))
    # a leaf (CA:FALSE) as DeviceID cert
    leaf = (x509.CertificateBuilder().subject_name(P.devid_name(ueid.hex()))
            .issuer_name(S["root"].subject).public_key(S["dk"].public_key())
            .serial_number(5).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=9))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.SubjectKeyIdentifier(P.key_id(S["dpt"])), False)
            .sign(S["rk"], hashes.SHA256()))
    expect("DeviceID cert is CA:FALSE", "DEVID_BASIC_CONSTRAINTS",
           lambda: v(dev=leaf.public_bytes(DER)))
    ca1 = (x509.CertificateBuilder().subject_name(P.devid_name(ueid.hex()))
           .issuer_name(S["root"].subject).public_key(S["dk"].public_key())
           .serial_number(6).not_valid_before(now - datetime.timedelta(days=1))
           .not_valid_after(now + datetime.timedelta(days=9))
           .add_extension(x509.BasicConstraints(ca=True, path_length=1), True)
           .sign(S["rk"], hashes.SHA256()))
    expect("DeviceID cert pathlen 1", "DEVID_BASIC_CONSTRAINTS",
           lambda: v(dev=ca1.public_bytes(DER)))
    nokeyusage = (x509.CertificateBuilder().subject_name(P.devid_name(ueid.hex()))
           .issuer_name(S["root"].subject).public_key(S["dk"].public_key())
           .serial_number(8).not_valid_before(now - datetime.timedelta(days=1))
           .not_valid_after(now + datetime.timedelta(days=9))
           .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
           .sign(S["rk"], hashes.SHA256()))
    expect("DeviceID cert without keyCertSign", "DEVID_KEY_USAGE",
           lambda: v(dev=nokeyusage.public_bytes(DER)))
    # alias cert variants
    rogue = ec.generate_private_key(ec.SECP256R1())
    expect("alias signed by another key", "ALIAS_SIG",
           lambda: v(alias=alias_cert(rogue, S["dpt"], S["apt"], ueid.hex(),
                                      S["hl0"], S["happ"])))
    expect("alias cert with a wrong key id (AKI)", "ALIAS_AKI",
           lambda: v(alias=alias_cert(S["dk"], S["dpt"], S["apt"], ueid.hex(),
                                      S["hl0"], S["happ"], kid=os.urandom(20))))
    expect("alias for another UEID (issuer name)", "ALIAS_ISSUER",
           lambda: v(alias=alias_cert(S["dk"], S["dpt"], S["apt"],
                                      (b"\x01" + os.urandom(32)).hex(),
                                      S["hl0"], S["happ"])))
    expect("alias fwid != token wolfboot", "FWID_MISMATCH",
           lambda: v(alias=alias_cert(S["dk"], S["dpt"], S["apt"], ueid.hex(),
                                      os.urandom(32), S["happ"])))
    expect("alias fwid != token boot-image", "FWID_MISMATCH",
           lambda: v(alias=alias_cert(S["dk"], S["dpt"], S["apt"], ueid.hex(),
                                      S["hl0"], os.urandom(32))))
    expect("DeviceID fwid != token hsm-firmware", "FWID_MISMATCH",
           lambda: v(t=token(S["ak"], nonce, ueid,
                             [("hsm-firmware", os.urandom(32))] + comps[1:])))
    # alias cert without DiceTcbInfo: change the extension OID, re-sign
    oid = bytes.fromhex("678105050401")
    t, offs, sigalg = G.offsets()
    t = bytearray(t)
    j = bytes(t).find(oid)
    t[j + 5] ^= 0x7F
    for k, val in (("serial", b"\x41" + bytes(7)), ("ueid", ueid.hex().encode()),
                   ("iakpub", S["apt"]), ("aki", P.key_id(S["dpt"])),
                   ("fw1", S["hl0"]), ("fw2", S["happ"])):
        o, n = offs[k]
        t[o:o + n] = val
    sig = S["dk"].sign(bytes(t), ec.ECDSA(hashes.SHA256()))
    notcb = P.tlv(0x30, bytes(t) + sigalg + P.tlv(0x03, b"\x00" + sig))
    expect("alias without DiceTcbInfo", "TCBINFO_MISSING", lambda: v(alias=notcb))
    # token variants
    expect("token signed by another key", "TOKEN_SIG",
           lambda: v(t=token(rogue, nonce, ueid, comps)))
    expect("token with another nonce (replay)", "NONCE",
           lambda: v(n=os.urandom(32)))
    expect("token UEID differs", "UEID_MISMATCH",
           lambda: v(t=token(S["ak"], nonce, b"\x01" + os.urandom(32), comps)))
    expect("token not a COSE_Sign1", "TOKEN_FORMAT",
           lambda: v(t=cbor2.dumps({1: 2})))
    # accepted lists
    for k in ("hsm-firmware", "wolfboot", "boot-image"):
        bad = dict(acc); bad[k] = [os.urandom(32).hex()]
        expect("%s hash not accepted" % k, "HASH_NOT_ACCEPTED",
               lambda bad=bad: v(accepted=bad))

    if a.log:
        board(a, now)
    print("%d checks, %d failed" % (checks, fails))
    return 1 if fails else 0


def board(a, now):
    """Cases with the logs of a real device (two boots)"""
    L1 = P.parse_log(a.log); L2 = P.parse_log(a.log2)
    root = open(os.path.join(a.pki, "root.der"), "rb").read()
    rk = serialization.load_pem_private_key(
        open(os.path.join(a.pki, "root.key"), "rb").read(), None)
    rootc = x509.load_der_x509_certificate(root)
    acc = P.load_accepted(os.path.join(a.pki, "accepted_att.json"))
    dev, ali, tok, n1 = (L1["DICE:devcert"], L1["DICE:aliascert"],
                         L1["DICE:attoken"], L1["DICE:nonce"])

    def v(**kw):
        d = dict(root=root, devroot=L1["DICE:rootcert"], dev=dev, alias=ali, t=tok,
                 n=n1, accepted=acc, at=now)
        d.update(kw)
        P.verify_chain(d["root"], d["devroot"], d["dev"], d["alias"], d["t"],
                       d["n"], d["accepted"], d["at"])
    expect("board: genuine boot", None, v)
    expect("board: boot 2 genuine", None,
           lambda: P.verify_chain(root, L2["DICE:rootcert"], L2["DICE:devcert"],
                                  L2["DICE:aliascert"], L2["DICE:attoken"],
                                  L2["DICE:nonce"], acc, now))
    expect("board T2: replay of boot 1 token for the boot 2 nonce", "NONCE",
           lambda: v(n=L2["DICE:nonce"]))
    expect("board T2: token of boot 2, nonce of boot 1", "NONCE",
           lambda: v(t=L2["DICE:attoken"]))
    other = P.make_root(ec.generate_private_key(ec.SECP256R1())).public_bytes(DER)
    expect("board: wrong trusted root", "ROOT_MISMATCH", lambda: v(root=other))
    expect("board: wrong root, device root equal", "DEVID_SIG",
           lambda: v(root=other, devroot=other))
    # DeviceID certs for the device's key with other validity (same key)
    pub = P.parse_log(a.prov_log)["PROV:devid_pub"]
    ueid = P.token_claims(tok)[0][256].hex()
    hh = P.components(P.token_claims(tok)[0])["hsm-firmware"]
    old = P.issue_devid(rk, rootc, pub, ueid, hh, days=30,
                        not_before=now - datetime.timedelta(days=400))
    future = P.issue_devid(rk, rootc, pub, ueid, hh,
                           not_before=now + datetime.timedelta(days=60))
    expect("board: expired DeviceID cert", "EXPIRED",
           lambda: v(dev=old.public_bytes(DER)))
    expect("board: not yet valid DeviceID cert", "NOT_YET_VALID",
           lambda: v(dev=future.public_bytes(DER)))
    # T3: forged alias cert, same content, signed by a random key
    ac = x509.load_der_x509_certificate(ali)
    fk = ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(ac.subject)
         .issuer_name(ac.issuer).public_key(ac.public_key())
         .serial_number(ac.serial_number).not_valid_before(ac.not_valid_before_utc)
         .not_valid_after(ac.not_valid_after_utc))
    for e in ac.extensions:
        b = b.add_extension(e.value, e.critical)
    forged = b.sign(fk, hashes.SHA256()).public_bytes(DER)
    expect("board T3: forged alias cert (random signing key)", "ALIAS_SIG",
           lambda: v(alias=forged))
    # alias cert from the other boot but same content: fine; with a token of
    # a different alias key (another device's)
    expect("board: hash not on the accepted list", "HASH_NOT_ACCEPTED",
           lambda: v(accepted=P.load_accepted(os.path.join(a.pki, "accepted.json"))))


if __name__ == "__main__":
    sys.exit(main())
