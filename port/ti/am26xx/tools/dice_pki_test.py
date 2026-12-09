#!/usr/bin/env python3
# port/ti/am26xx/tools/dice_pki_test.py
#
# Tests of dice_pki.py (P6, DICE-P6-SPEC.md 6): verify rules, the factory issue
# path (proof of possession, certificate database by UEID). No board needed: a
# synthetic device (its own DeviceID key, alias key, alias certificate from the
# same DER template as the HSM, gen_alias_template.py) under a throwaway root CA.
# Each negative case must fail with its own reason code.
#
#   dice_pki_test.py
import datetime, hashlib, os, sys, tempfile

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
    print("%-4s %-52s %s" % ("ok" if ok else "FAIL", name, got if got else "accepted"))


def alias_cert(devid_key, devid_point, alias_point, ueid_hex, fw, flags=0x00, kid=None,
               ext_oid_break=False, drop_flags=False):
    """Alias cert from the HSM template (one FWID + flags), signed by devid_key"""
    t, offs, sigalg = G.offsets(1)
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
    put("fw1", fw)
    put("flags", bytes([flags]))
    if ext_oid_break:
        j = bytes(t).find(bytes.fromhex("678105050401"))
        t[j + 5] ^= 0x7F
    sig = devid_key.sign(bytes(t), ec.ECDSA(hashes.SHA256()))
    body = bytes(t) + sigalg + P.tlv(0x03, b"\x00" + sig)
    return P.tlv(0x30, body)


def token(alias_key, nonce, ueid, comps):
    claims = {10: nonce, 256: ueid, 2396: P.IMPL_ID, 2395: 0x3000,
              2399: [{1: "sha-256", 2: h, 5: bytes(32), 6: n} for n, h in comps]}
    prot = cbor2.dumps({1: -9})
    payload = cbor2.dumps(claims)
    sig = alias_key.sign(cbor2.dumps(["Signature1", prot, b"", payload]),
                         ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(sig)
    return cbor2.dumps([prot, {}, payload, r.to_bytes(32, "big") + s.to_bytes(32, "big")])


def main():
    now = P.now_utc()
    rk = ec.generate_private_key(ec.SECP256R1())
    root = P.make_root(rk)
    dk = ec.generate_private_key(ec.SECP256R1())
    ak = ec.generate_private_key(ec.SECP256R1())
    dpt, apt = P.point_of(dk.public_key()), P.point_of(ak.public_key())
    ueid = b"\x01" + os.urandom(32)
    happ = os.urandom(32)
    devid = P.issue_devid(rk, root, dpt, ueid.hex())
    nonce = os.urandom(32)
    acc = {"hsm-firmware": [], "wolfboot": [], "boot-image": [happ.hex()]}
    comps = [("boot-image", happ)]
    rootd, devd = root.public_bytes(DER), devid.public_bytes(DER)
    ali = alias_cert(dk, dpt, apt, ueid.hex(), happ)
    tok = token(ak, nonce, ueid, comps)

    def v(root=rootd, dev=devd, alias=ali, t=tok, n=nonce, accepted=acc, at=now, devroot=None):
        P.verify_chain(root, devroot, dev, alias, t, n, accepted, at)

    expect("good chain", None, v)
    expect("verify_certs alone (the SPDM path)", None,
           lambda: P.verify_certs(rootd, rootd, devd, ali, now))
    expect("device sends another root", "ROOT_MISMATCH", lambda: v(devroot=b"x" + rootd))
    other = P.make_root(ec.generate_private_key(ec.SECP256R1())).public_bytes(DER)
    expect("trusted root is another CA", "DEVID_SIG", lambda: v(root=other))
    expect("DeviceID cert expired", "EXPIRED", lambda: v(at=now + datetime.timedelta(days=400)))
    expect("DeviceID cert not yet valid", "NOT_YET_VALID", lambda: v(at=now - datetime.timedelta(days=5)))

    def devvar(**kw):
        return P.issue_devid(rk, root, dpt, ueid.hex(), **kw).public_bytes(DER)
    expect("DeviceID cert validity in the past", "EXPIRED",
           lambda: v(dev=devvar(days=10, not_before=now - datetime.timedelta(days=100))))
    expect("DeviceID cert starts in the future", "NOT_YET_VALID",
           lambda: v(dev=devvar(not_before=now + datetime.timedelta(days=30))))

    def mk(bc, ku=None, tcb=True, serial=5):
        b = (x509.CertificateBuilder().subject_name(P.devid_name(ueid.hex()))
             .issuer_name(root.subject).public_key(dk.public_key()).serial_number(serial)
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=9))
             .add_extension(bc, True))
        if ku:
            b = b.add_extension(ku, True)
        b = b.add_extension(x509.SubjectKeyIdentifier(P.key_id(dpt)), False)
        if tcb:
            b = b.add_extension(P.tcb_ext("TI", "AM263Px", None), False)
        return b.sign(rk, hashes.SHA256()).public_bytes(DER)
    kcs = x509.KeyUsage(False, False, False, False, False, True, False, False, False)
    expect("DeviceID cert is CA:FALSE", "DEVID_BASIC_CONSTRAINTS",
           lambda: v(dev=mk(x509.BasicConstraints(ca=False, path_length=None), kcs)))
    expect("DeviceID cert pathlen 1", "DEVID_BASIC_CONSTRAINTS",
           lambda: v(dev=mk(x509.BasicConstraints(ca=True, path_length=1), kcs)))
    expect("DeviceID cert without keyCertSign", "DEVID_KEY_USAGE",
           lambda: v(dev=mk(x509.BasicConstraints(ca=True, path_length=0))))
    # P6: the DeviceID cert must not carry a FWID
    withfw = (x509.CertificateBuilder().subject_name(P.devid_name(ueid.hex()))
              .issuer_name(root.subject).public_key(dk.public_key()).serial_number(9)
              .not_valid_before(now - datetime.timedelta(days=1))
              .not_valid_after(now + datetime.timedelta(days=9))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
              .add_extension(kcs, True)
              .add_extension(x509.SubjectKeyIdentifier(P.key_id(dpt)), False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()), False)
              .add_extension(P.tcb_ext("TI", "AM263Px", [os.urandom(32)]), False)
              .sign(rk, hashes.SHA256()).public_bytes(DER))
    expect("DeviceID cert carries a FWID (boot is ROM)", "TCBINFO_FORMAT", lambda: v(dev=withfw))
    rogue = ec.generate_private_key(ec.SECP256R1())
    expect("alias signed by another key", "ALIAS_SIG",
           lambda: v(alias=alias_cert(rogue, dpt, apt, ueid.hex(), happ)))
    expect("alias cert with a wrong key id (AKI)", "ALIAS_AKI",
           lambda: v(alias=alias_cert(dk, dpt, apt, ueid.hex(), happ, kid=os.urandom(20))))
    expect("alias for another UEID (issuer name)", "ALIAS_ISSUER",
           lambda: v(alias=alias_cert(dk, dpt, apt, (b"\x01" + os.urandom(32)).hex(), happ)))
    expect("alias fwid != token boot-image", "FWID_MISMATCH",
           lambda: v(alias=alias_cert(dk, dpt, apt, ueid.hex(), os.urandom(32))))
    expect("token reports boot components too", "FWID_MISMATCH",
           lambda: v(t=token(ak, nonce, ueid, [("hsm-firmware", os.urandom(32))] + comps)))
    expect("alias flags.debug set (debug open at boot)", "DEBUG_OPEN",
           lambda: v(alias=alias_cert(dk, dpt, apt, ueid.hex(), happ, flags=0x10)))
    expect("alias flags other bits set, debug clear", None,
           lambda: v(alias=alias_cert(dk, dpt, apt, ueid.hex(), happ, flags=0x60)))
    expect("alias without DiceTcbInfo", "TCBINFO_MISSING",
           lambda: v(alias=alias_cert(dk, dpt, apt, ueid.hex(), happ, ext_oid_break=True)))
    expect("token signed by another key", "TOKEN_SIG", lambda: v(t=token(rogue, nonce, ueid, comps)))
    expect("token with another nonce (replay)", "NONCE", lambda: v(n=os.urandom(32)))
    expect("token UEID differs", "UEID_MISMATCH",
           lambda: v(t=token(ak, nonce, b"\x01" + os.urandom(32), comps)))
    expect("token not a COSE_Sign1", "TOKEN_FORMAT", lambda: v(t=cbor2.dumps({1: 2})))
    bad = dict(acc); bad["boot-image"] = [os.urandom(32).hex()]
    expect("app hash not on the accepted list", "HASH_NOT_ACCEPTED", lambda: v(accepted=bad))
    expect("no accepted list given: not checked", None, lambda: v(accepted=None))

    # factory path: proof of possession, certificate database by UEID
    expect("PoP: alias signed by the DeviceID key", None,
           lambda: P.check_possession(dpt, ali, tok, nonce, ueid.hex()))
    expect("PoP: alias not signed by the claimed key", "POSSESSION",
           lambda: P.check_possession(P.point_of(rogue.public_key()), ali, tok, nonce, ueid.hex()))
    expect("PoP: alias issuer carries another UEID", "UEID_MISMATCH",
           lambda: P.check_possession(dpt, ali, tok, nonce, (b"\x01" + os.urandom(32)).hex()))
    expect("PoP: token nonce differs", "NONCE",
           lambda: P.check_possession(dpt, ali, tok, os.urandom(32), ueid.hex()))
    d = tempfile.mkdtemp()
    open(d + "/root.der", "wb").write(rootd)
    open(d + "/root.key", "wb").write(rk.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(d + "/alias.in", "w").write("PROV:devid_pub:%s\nPROV:alias_cert:%s\n" % (dpt.hex(), ali.hex()))
    import subprocess
    r = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "dice_pki.py"),
                        "issue-devid", "--dir", d, "--log", d + "/alias.in", "--certdb", d + "/db",
                        "--out", d + "/devid.der"], capture_output=True, text=True)
    global checks, fails
    checks += 1
    ok = r.returncode == 0 and os.path.exists("%s/db/%s.der" % (d, ueid.hex()))
    fails += 0 if ok else 1
    print("%-4s %-52s %s" % ("ok" if ok else "FAIL", "issue-devid: PoP, cert issued, certdb entry by UEID", r.returncode))
    r = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "dice_pki.py"),
                        "fetch-devid", "--certdb", d + "/db", "--ueid", ueid.hex(), "--out", d + "/got.der"],
                       capture_output=True, text=True)
    checks += 1
    ok = r.returncode == 0 and open(d + "/got.der", "rb").read() == open(d + "/devid.der", "rb").read()
    fails += 0 if ok else 1
    print("%-4s %-52s %s" % ("ok" if ok else "FAIL", "fetch-devid returns the issued certificate", r.returncode))
    r = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "dice_pki.py"),
                        "fetch-devid", "--certdb", d + "/db", "--ueid", "00" * 33, "--out", d + "/x.der"],
                       capture_output=True, text=True)
    checks += 1
    ok = r.returncode != 0 and "NOT_FOUND" in r.stdout
    fails += 0 if ok else 1
    print("%-4s %-52s %s" % ("ok" if ok else "FAIL", "fetch-devid: unknown UEID is refused", r.returncode))
    print("%d checks, %d failed" % (checks, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
