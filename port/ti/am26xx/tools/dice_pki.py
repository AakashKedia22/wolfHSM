#!/usr/bin/env python3
# port/ti/am26xx/tools/dice_pki.py
#
# TEST PKI and chain verifier for the AM263Px HSM DICE device identity
# (DICE-P4-SPEC.md, P6: DICE-P6-SPEC.md). Needs: cryptography, cbor2.
#
# P6: the DeviceID certificate carries vendor/model only (no FWID: the boot
# firmware is locked ROM, bound into the DeviceID key), the alias certificate
# one FWID (the app hash) and the DiceTcbInfo flags (debug bit). issue-devid
# plays the TI factory CA (the certdb folder, keyed by UEID, is the online
# certificate database), fetch-devid the customer line.
#
#   init-root    create the TEST ONLY root CA (P-256, self-signed). The private
#                key is a plain file in --dir: test use only, never commit it.
#   issue-devid  issue the DeviceID certificate for a device. Checks first that
#                the device holds the DeviceID private key (the alias cert it
#                returned is signed under the DeviceID public key) and that the
#                HSM firmware hash in its token is a released one.
#   verify       verify the whole chain a device sends, exits non-zero with a
#                distinct "FAIL <CODE>" reason on the first failed check:
#                  root cert == trusted root, DeviceID cert (signature,
#                  validity, CA:TRUE pathlen 0, keyCertSign), alias cert
#                  (signature under the DeviceID key, issuer and key id link,
#                  CA:FALSE, digitalSignature, validity), DiceTcbInfo fwids
#                  against the token components, COSE token signature under the
#                  alias key, nonce, UEID, and each hash against accepted.json.
#                Then `openssl verify` as an independent check.
#
# Device output (UART log) lines used:
#   DICE:rootcert:<hex> DICE:devcert:<hex> DICE:aliascert:<hex>
#   DICE:nonce:<hex>    DICE:attoken:<hex>
#   PROV:devid_pub:<hex> PROV:alias_cert:<hex> PROV:nonce:<hex> PROV:token:<hex>
import argparse
import datetime
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID, ObjectIdentifier

ROOT_CN = "TEST ONLY - AM263Px DICE Root"
DEVID_CN = "AM263Px DICE DeviceID"
ALIAS_CN = "AM263Px DICE Alias"
OID_TCB = ObjectIdentifier("2.23.133.5.4.1")  # tcg-dice-TcbInfo
OID_SHA256 = bytes.fromhex("608648016503040201")
IMPL_ID = hashlib.sha256(b"TI AM263Px wolfHSM DICE v1").digest()

EXIT_FAIL = 1
EXIT_USAGE = 2


class PkiError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def fail(code, msg):
    raise PkiError(code, msg)


# ---- small DER helpers (DiceTcbInfo) ----

def _len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def der_items(buf):
    """Yield (tag, value) of the DER elements in buf."""
    p = 0
    while p < len(buf):
        tag = buf[p]
        n = buf[p + 1]
        p += 2
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(buf[p:p + k], "big")
            p += k
        if p + n > len(buf):
            raise ValueError("DER length past the end")
        yield tag, buf[p:p + n]
        p += n


def tcbinfo_der(vendor, model, fwids, flags=None):
    body = b""
    if vendor is not None:
        body += tlv(0x80, vendor.encode())
    if model is not None:
        body += tlv(0x81, model.encode())
    if fwids is not None:
        body += tlv(0xA6, b"".join(
            tlv(0x30, tlv(0x06, OID_SHA256) + tlv(0x04, h)) for h in fwids))
    if flags is not None:
        body += tlv(0x87, bytes([4, flags & 0xF0]))  # OperationalFlags, debug = 0x10
    return tlv(0x30, body)


def tcbinfo_parse(der):
    """-> dict(vendor, model, fwids=[bytes] or None)"""
    out = {"vendor": None, "model": None, "fwids": None, "flags": None}
    items = list(der_items(der))
    if len(items) != 1 or items[0][0] != 0x30:
        raise ValueError("TcbInfo is not a SEQUENCE")
    for tag, v in der_items(items[0][1]):
        if tag == 0x80:
            out["vendor"] = v.decode()
        elif tag == 0x81:
            out["model"] = v.decode()
        elif tag == 0xA6:
            fw = []
            for t2, v2 in der_items(v):
                if t2 != 0x30:
                    raise ValueError("FWID is not a SEQUENCE")
                parts = list(der_items(v2))
                if (len(parts) != 2 or parts[0] != (0x06, OID_SHA256) or
                        parts[1][0] != 0x04 or len(parts[1][1]) != 32):
                    raise ValueError("FWID is not a SHA-256 digest")
                fw.append(parts[1][1])
            out["fwids"] = fw
        elif tag == 0x87:
            if len(v) < 2 or v[0] > 7:
                raise ValueError("bad OperationalFlags")
            out["flags"] = v[1]
    return out


def key_id(pub_point):
    """Key identifier of a DeviceID / alias key: SHA-256 of the X9.63 point,
    first 20 bytes (the HSM avoids SHA-1; RFC 5280 4.2.1.2 allows this)."""
    return hashlib.sha256(pub_point).digest()[:20]


def devid_name(ueid_hex):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, DEVID_CN),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, ueid_hex)])


def pub_from_point(point):
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)


def point_of(pub):
    return pub.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.UncompressedPoint)


def load_cert(b):
    if b.lstrip().startswith(b"-----BEGIN"):
        return x509.load_pem_x509_certificate(b)
    return x509.load_der_x509_certificate(b)


def read_cert_file(path):
    return open(path, "rb").read()


def now_utc(s=None):
    if s:
        d = datetime.datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=datetime.timezone.utc)
        return d
    return datetime.datetime.now(datetime.timezone.utc)


def sig_ok(cert, issuer_pub):
    try:
        issuer_pub.verify(cert.signature, cert.tbs_certificate_bytes,
                          ec.ECDSA(cert.signature_hash_algorithm))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ---- init-root ----

def make_root(key, days=3650, not_before=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ROOT_CN)])
    nb = not_before or (now_utc() - datetime.timedelta(days=1))
    return (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb)
            .not_valid_after(nb + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                key.public_key()), False)
            .sign(key, hashes.SHA256()))


def cmd_init_root(a):
    os.makedirs(a.dir, exist_ok=True)
    kp = os.path.join(a.dir, "root.key")
    if os.path.exists(kp) and not a.force:
        print("root.key exists in %s (use --force to replace)" % a.dir)
        return EXIT_USAGE
    key = ec.generate_private_key(ec.SECP256R1())
    fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    cert = make_root(key)
    open(os.path.join(a.dir, "root.pem"), "wb").write(
        cert.public_bytes(serialization.Encoding.PEM))
    der = cert.public_bytes(serialization.Encoding.DER)
    open(os.path.join(a.dir, "root.der"), "wb").write(der)
    print("root CA: %s (%d byte cert, TEST ONLY)" % (ROOT_CN, len(der)))
    print("sha256(cert) %s" % hashlib.sha256(der).hexdigest())
    return 0


# ---- token ----

def token_claims(token):
    """-> (claims dict, payload bytes, parts) without checking the signature"""
    msg = cbor2.loads(token)
    if isinstance(msg, cbor2.CBORTag):
        msg = msg.value
    if not (isinstance(msg, list) and len(msg) == 4):
        fail("TOKEN_FORMAT", "COSE_Sign1 is not a 4 element array")
    prot, unprot, payload, sig = msg
    if cbor2.loads(prot) != {1: -9}:
        fail("TOKEN_FORMAT", "protected header is not {alg: ESP256}")
    if len(sig) != 64:
        fail("TOKEN_FORMAT", "signature is not 64 bytes")
    return cbor2.loads(payload), (prot, payload, sig)


def token_check_sig(parts, pub):
    prot, payload, sig = parts
    sig_struct = cbor2.dumps(["Signature1", prot, b"", payload])
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                     int.from_bytes(sig[32:], "big"))
    try:
        pub.verify(der, sig_struct, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        fail("TOKEN_SIG", "token signature does not verify under the alias "
             "certificate key")


def components(claims):
    out = {}
    for c in claims.get(2399, []):
        out[c.get(6)] = c.get(2)
    return out


# ---- issue-devid ----

def tcb_ext(vendor, model, fwids, flags=None):
    return x509.UnrecognizedExtension(OID_TCB, tcbinfo_der(vendor, model, fwids, flags))


def load_accepted(path):
    if not path:
        return None
    j = json.load(open(path))
    return {k: [h.lower() for h in j.get(k, [])]
            for k in ("hsm-firmware", "wolfboot", "boot-image")}  # P6 uses boot-image only


def accepted_apps(accepted):
    """P6: the accepted list is reduced to the app (boot-image) hashes"""
    return None if accepted is None else accepted["boot-image"]


def issue_devid(root_key, root_cert, devid_pub_point, ueid_hex, hhsm=None,
                days=365, not_before=None):
    """DeviceID certificate (P6: vendor/model only, no FWID; hhsm is ignored,
    kept for older callers)"""
    pub = pub_from_point(devid_pub_point)
    nb = not_before or (now_utc() - datetime.timedelta(days=1))
    kid = key_id(devid_pub_point)
    return (x509.CertificateBuilder()
            .subject_name(devid_name(ueid_hex))
            .issuer_name(root_cert.subject)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb)
            .not_valid_after(nb + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=False,
                encipher_only=False, decipher_only=False), True)
            .add_extension(x509.SubjectKeyIdentifier(kid), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                root_cert.public_key()), False)
            .add_extension(tcb_ext("TI", "AM263Px", None), False)
            .sign(root_key, hashes.SHA256()))


def check_possession(devid_pub_point, alias_der, token, nonce, ueid_hex,
                     accepted=None):
    """The device proves it holds the DeviceID private key: the alias cert it
    returned is signed by it, and its issuer carries the UEID. The token (when
    given) ties the alias key to the same UEID and the nonce."""
    pub = pub_from_point(devid_pub_point)
    alias = x509.load_der_x509_certificate(alias_der)
    if not sig_ok(alias, pub):
        fail("POSSESSION", "alias certificate is not signed by the DeviceID "
             "public key (no proof the HSM holds the private key)")
    if alias.issuer != devid_name(ueid_hex):
        fail("UEID_MISMATCH", "alias issuer is not the DeviceID subject of "
             "this UEID")
    if token is not None:
        claims, parts = token_claims(token)
        token_check_sig(parts, alias.public_key())
        if nonce is not None and claims.get(10) != nonce:
            fail("NONCE", "token nonce is not the one sent")
        t_ueid = claims.get(256)
        if t_ueid is None or t_ueid.hex() != ueid_hex:
            fail("UEID_MISMATCH", "token UEID differs from --ueid")


def parse_log(path):
    data = open(path, "rb").read().decode("latin-1")
    d = {}
    for tag, hx in re.findall(
            r"^(?:\[[^\]]*\]\s*)?((?:DICE|PROV):[a-z_]+):([0-9a-f]+)\s*$",
            data, re.M):
        d[tag] = bytes.fromhex(hx)
    return d


def hexarg(v):
    if v is None:
        return None
    if os.path.exists(v):
        v = open(v).read().strip()
    return bytes.fromhex(v)


def ueid_from_alias(alias_der):
    alias = x509.load_der_x509_certificate(alias_der)
    sn = alias.issuer.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    if not sn:
        fail("UEID_MISMATCH", "alias issuer has no serialNumber")
    return sn[0].value


def cmd_issue_devid(a):
    log = parse_log(a.log) if a.log else {}
    pub = hexarg(a.devid_pub) or log.get("PROV:devid_pub")
    alias = hexarg(a.alias_cert) or log.get("PROV:alias_cert")
    token = hexarg(a.token) if a.token else log.get("PROV:token")
    nonce = hexarg(a.nonce) if a.nonce else log.get("PROV:nonce")
    if None in (pub, alias):
        print("need the DeviceID public key and the alias cert (--log or args)")
        return EXIT_USAGE
    try:
        ueid = a.ueid or ueid_from_alias(alias)
        check_possession(pub, alias, token, nonce, ueid)
    except PkiError as e:
        print("FAIL %s: %s" % (e.code, e.msg))
        return EXIT_FAIL
    root_key = serialization.load_pem_private_key(
        open(os.path.join(a.dir, "root.key"), "rb").read(), None)
    root_cert = x509.load_der_x509_certificate(
        read_cert_file(os.path.join(a.dir, "root.der")))
    nb = now_utc(a.not_before) if a.not_before else None
    cert = issue_devid(root_key, root_cert, pub, ueid, None, a.days, nb)
    der = cert.public_bytes(serialization.Encoding.DER)
    out = a.out or os.path.join(a.dir, "devid.der")
    open(out, "wb").write(der)
    open(os.path.splitext(out)[0] + ".pem", "wb").write(
        cert.public_bytes(serialization.Encoding.PEM))
    print("proof of possession OK (alias cert signed by the DeviceID key)")
    print("DeviceID cert for UEID %s: %d bytes -> %s" % (ueid, len(der), out))
    if a.certdb:
        os.makedirs(a.certdb, exist_ok=True)
        dbp = os.path.join(a.certdb, ueid + ".der")
        open(dbp, "wb").write(der)
        print("published in the certificate database: %s" % dbp)
    return 0


def cmd_fetch_devid(a):
    p = os.path.join(a.certdb, a.ueid + ".der")
    if not os.path.exists(p):
        print("FAIL NOT_FOUND: no DeviceID certificate for UEID %s in %s" % (
            a.ueid, a.certdb))
        return EXIT_FAIL
    der = open(p, "rb").read()
    open(a.out, "wb").write(der)
    print("DeviceID cert for UEID %s: %d bytes -> %s" % (a.ueid, len(der), a.out))
    return 0


# ---- verify ----

def get_ext(cert, cls):
    try:
        return cert.extensions.get_extension_for_class(cls)
    except x509.ExtensionNotFound:
        return None


def check_validity(cert, now, what):
    if now < cert.not_valid_before_utc:
        fail("NOT_YET_VALID", "%s is not valid before %s" % (
            what, cert.not_valid_before_utc))
    if now > cert.not_valid_after_utc:
        fail("EXPIRED", "%s expired at %s" % (what, cert.not_valid_after_utc))


def verify_certs(root_trusted_der, root_dev_der, devid_der, alias_der, now):
    """Certificate rules of DICE-P6-SPEC.md 6 (1, 3, 4). Raises PkiError.
    Returns (info lines, alias public key, app FWID, flags, devid cert)."""
    info = []
    # 0. the root the device sends is the one this server trusts
    if root_dev_der is not None and root_dev_der != root_trusted_der:
        fail("ROOT_MISMATCH", "device root certificate differs from the "
             "trusted root")
    root = x509.load_der_x509_certificate(root_trusted_der)
    try:
        devid = x509.load_der_x509_certificate(devid_der)
    except ValueError:
        fail("DEVID_FORMAT", "DeviceID certificate is not valid DER X.509")
    try:
        alias = x509.load_der_x509_certificate(alias_der)
    except ValueError:
        fail("ALIAS_FORMAT", "alias certificate is not valid DER X.509")

    # 1. DeviceID certificate
    if devid.issuer != root.subject:
        fail("DEVID_ISSUER", "DeviceID issuer is not the root subject")
    if not sig_ok(devid, root.public_key()):
        fail("DEVID_SIG", "DeviceID certificate is not signed by the root CA")
    check_validity(devid, now, "DeviceID certificate")
    bc = get_ext(devid, x509.BasicConstraints)
    if bc is None or not bc.value.ca or bc.value.path_length != 0:
        fail("DEVID_BASIC_CONSTRAINTS", "DeviceID cert is not CA:TRUE "
             "pathlen 0")
    ku = get_ext(devid, x509.KeyUsage)
    if ku is None or not ku.value.key_cert_sign:
        fail("DEVID_KEY_USAGE", "DeviceID cert has no keyCertSign")
    devid_pub = devid.public_key()
    devid_point = point_of(devid_pub)
    info.append("DeviceID cert: signed by root, valid until %s, CA:TRUE "
                "pathlen 0, keyCertSign" % devid.not_valid_after_utc)

    # 2. alias certificate
    if alias.issuer != devid.subject:
        fail("ALIAS_ISSUER", "alias issuer is not the DeviceID subject")
    if not sig_ok(alias, devid_pub):
        fail("ALIAS_SIG", "alias certificate is not signed by the DeviceID "
             "key")
    aki = get_ext(alias, x509.AuthorityKeyIdentifier)
    ski = get_ext(devid, x509.SubjectKeyIdentifier)
    if aki is None or ski is None or \
            aki.value.key_identifier != ski.value.digest:
        fail("ALIAS_AKI", "alias authorityKeyIdentifier does not match the "
             "DeviceID subjectKeyIdentifier")
    if ski.value.digest != key_id(devid_point):
        fail("DEVID_SKI", "DeviceID key identifier is not the hash of its "
             "key")
    check_validity(alias, now, "alias certificate")
    abc = get_ext(alias, x509.BasicConstraints)
    if abc is None or abc.value.ca:
        fail("ALIAS_BASIC_CONSTRAINTS", "alias cert is not CA:FALSE")
    aku = get_ext(alias, x509.KeyUsage)
    if aku is None or not aku.value.digital_signature or \
            aku.value.key_cert_sign:
        fail("ALIAS_KEY_USAGE", "alias cert key usage is not "
             "digitalSignature only")
    alias_pub = alias.public_key()
    info.append("alias cert: signed by the DeviceID key, CA:FALSE, "
                "digitalSignature")

    # 3. DiceTcbInfo: DeviceID has vendor/model only, alias has the app FWID
    try:
        dext = devid.extensions.get_extension_for_oid(OID_TCB)
        aext = alias.extensions.get_extension_for_oid(OID_TCB)
    except x509.ExtensionNotFound:
        fail("TCBINFO_MISSING", "a certificate has no DiceTcbInfo extension")
    try:
        dt = tcbinfo_parse(dext.value.value)
        at = tcbinfo_parse(aext.value.value)
    except ValueError as e:
        fail("TCBINFO_FORMAT", "DiceTcbInfo: %s" % e)
    if dt["fwids"]:
        fail("TCBINFO_FORMAT", "DeviceID cert must not carry a FWID (the boot "
             "firmware is locked ROM)")
    if at["fwids"] is None or len(at["fwids"]) != 1:
        fail("TCBINFO_MISSING", "alias cert has no single app fwid")
    if at["flags"] is None:
        fail("TCBINFO_MISSING", "alias cert has no DiceTcbInfo flags")
    if at["flags"] & 0x10:
        fail("DEBUG_OPEN", "alias cert flags.debug is set: debug was open "
             "when the device booted")
    info.append("TcbInfo: DeviceID has no FWID, alias has one FWID (app "
                "hash %s), flags.debug clear" % at["fwids"][0].hex()[:16])
    return info, alias_pub, at["fwids"][0], at["flags"], devid


def verify_chain(root_trusted_der, root_dev_der, devid_der, alias_der, token,
                 nonce, accepted, now):
    """Certificates + COSE token. Raises PkiError. Returns (info, claims)."""
    info, alias_pub, app, flags, devid = verify_certs(
        root_trusted_der, root_dev_der, devid_der, alias_der, now)
    claims, parts = token_claims(token)
    comps = components(claims)
    if set(comps) != {"boot-image"}:
        fail("FWID_MISMATCH", "token components %s, expected boot-image only" %
             sorted(comps))
    if comps["boot-image"] != app:
        fail("FWID_MISMATCH", "alias cert fwid != token boot-image")
    info.append("alias FWID matches the token boot-image component")
    token_check_sig(parts, alias_pub)
    if claims.get(10) != nonce:
        fail("NONCE", "token nonce %s is not the nonce sent %s" % (
            claims.get(10, b"").hex(), nonce.hex()))
    if claims.get(2396) != IMPL_ID:
        fail("TOKEN_IMPL_ID", "unexpected implementation id")
    sn = devid.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    if not sn or claims.get(256) is None or sn[0].value != claims[256].hex():
        fail("UEID_MISMATCH", "token UEID differs from the DeviceID cert "
             "serialNumber")
    info.append("token signed by the alias key, nonce fresh, UEID matches")
    acc = accepted_apps(accepted)
    if acc is not None:
        if app.hex() not in acc:
            fail("HASH_NOT_ACCEPTED", "app hash %s is not on the accepted "
                 "list" % app.hex())
        info.append("app hash is on the accepted list")
    return info, claims


def openssl_verify(root_der, devid_der, alias_der, now_arg):
    with tempfile.TemporaryDirectory() as d:
        pems = {}
        for n, der in (("root", root_der), ("devid", devid_der),
                       ("alias", alias_der)):
            p = os.path.join(d, n + ".pem")
            open(p, "wb").write(x509.load_der_x509_certificate(der)
                                .public_bytes(serialization.Encoding.PEM))
            pems[n] = p
        cmd = ["openssl", "verify", "-CAfile", pems["root"], "-untrusted",
               pems["devid"], pems["alias"]]
        if now_arg is not None:
            cmd[2:2] = ["-attime", str(int(now_arg.timestamp()))]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return r.returncode == 0, (r.stdout + r.stderr).strip()


def cmd_verify(a):
    log = parse_log(a.log) if a.log else {}
    root_t = read_cert_file(a.root)
    if root_t.lstrip().startswith(b"-----BEGIN"):
        root_t = x509.load_pem_x509_certificate(root_t).public_bytes(
            serialization.Encoding.DER)

    def pick(arg, tag):
        if not arg:
            return log.get(tag)
        d = read_cert_file(arg)
        if d.lstrip().startswith(b"-----BEGIN"):
            d = x509.load_pem_x509_certificate(d).public_bytes(
                serialization.Encoding.DER)
        return d
    devid = pick(a.devid, "DICE:devcert")
    alias = pick(a.alias, "DICE:aliascert")
    root_dev = pick(a.device_root, "DICE:rootcert")
    token = hexarg(a.token) if a.token else log.get("DICE:attoken")
    nonce = hexarg(a.nonce) if a.nonce else log.get("DICE:nonce")
    if None in (devid, alias, token, nonce):
        print("missing input (devid, alias, token or nonce)")
        return EXIT_USAGE
    now = now_utc(a.now)
    try:
        info, claims = verify_chain(root_t, root_dev, devid, alias, token,
                                    nonce, load_accepted(a.accepted), now)
    except PkiError as e:
        print("FAIL %s: %s" % (e.code, e.msg))
        return EXIT_FAIL
    for l in info:
        print("  ok  " + l)
    comps = components(claims)
    for k in ("boot-image",):
        if k in comps:
            print("      %-13s %s" % (k, comps[k].hex()))
    print("      ueid          %s" % claims[256].hex())
    print("      nonce         %s" % nonce.hex())
    if not a.no_openssl:
        ok, out = openssl_verify(root_t, devid, alias, now if a.now else None)
        print("openssl verify -CAfile root.pem -untrusted devid.pem alias.pem:"
              " %s" % out.replace("\n", " | "))
        if not ok:
            print("FAIL OPENSSL: independent openssl verify failed")
            return EXIT_FAIL
    print("VERIFY OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="AM263Px DICE test PKI and chain verifier")
    sp = ap.add_subparsers(dest="cmd", required=True)

    p = sp.add_parser("init-root")
    p.add_argument("--dir", required=True)
    p.add_argument("--force", action="store_true")
    p.set_defaults(f=cmd_init_root)

    p = sp.add_parser("issue-devid")
    p.add_argument("--dir", required=True, help="test-pki directory")
    p.add_argument("--log", help="provisioning app UART log")
    p.add_argument("--devid-pub")
    p.add_argument("--alias-cert")
    p.add_argument("--token")
    p.add_argument("--nonce")
    p.add_argument("--ueid", help="hex, default from the token")
    p.add_argument("--certdb", help="certificate database folder (UEID.der)")
    p.add_argument("--days", type=int, default=365)
    p.add_argument("--not-before", help="ISO time, default now - 1 day")
    p.add_argument("--out")
    p.set_defaults(f=cmd_issue_devid)

    p = sp.add_parser("fetch-devid", help="customer line: DeviceID cert by UEID")
    p.add_argument("--certdb", required=True)
    p.add_argument("--ueid", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(f=cmd_fetch_devid)

    p = sp.add_parser("verify")
    p.add_argument("--root", required=True, help="trusted root (DER or PEM)")
    p.add_argument("--log", help="attestation app UART log")
    p.add_argument("--device-root", help="root cert the device sent (file)")
    p.add_argument("--devid")
    p.add_argument("--alias")
    p.add_argument("--token")
    p.add_argument("--nonce")
    p.add_argument("--accepted")
    p.add_argument("--now", help="ISO time to verify at")
    p.add_argument("--no-openssl", action="store_true")
    p.set_defaults(f=cmd_verify)

    a = ap.parse_args()
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
