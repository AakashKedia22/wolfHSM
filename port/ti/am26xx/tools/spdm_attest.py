#!/usr/bin/env python3
"""SPDM 1.2 attestation of an AM263Px DICE device (P6, DICE-P6-SPEC.md 6).

The device runs libspdm on the R5F (UART lines `SPDM> <hex>` / `SPDM< <hex>`).
The verifier takes everything from SPDM and trusts only its own root:

  1. VCA: GET_VERSION, GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, fields checked.
  2. GET_DIGESTS, GET_CERTIFICATE (slot 0, all portions): the chain in SPDM
     format (length, reserved, root hash, DER certificates root, DeviceID,
     alias). Rule 1: the root is byte-identical to --root, the root hash of
     the chain header matches, DeviceID is signed by the root, alias by
     DeviceID (dice_pki.verify_certs, plus openssl verify), DiceTcbInfo shape.
  3. CHALLENGE (fresh nonce, MeasurementSummaryHashType all): CertChainHash ==
     DIGESTS == hash of the received chain, signature under the alias key over
     the SPDM 1.2 transcript (A || B || C), responder nonce new.
  4. GET_MEASUREMENTS: count, then all blocks, signed, with a second fresh
     nonce; signature over A || M (rule 2); responder nonce new.
  5. Rule 3 (mandatory): measurement block 1 == the alias certificate's
     DiceTcbInfo FWID, even if every signature is valid. Rule 4: flags.debug
     set = reject. Rule 5: the app hash is on the accepted list
     (--accepted, the boot-image entries). MeasurementSummaryHash == hash of the
     blocks.
  6. verdict PASS or FAIL with one reason per failed check; exit 0 PASS,
     1 FAIL, 2 usage or transport error.

  spdm_attest.py --root test-pki/root.der --accepted test-pki/accepted_att.json \\
      [--boot-sbl wolfboot.hs.tiimage | --port /dev/cu.usbmodem...] --log run.log
  --boot-sbl IMG   POR + XMODEM send of IMG (UART boot), retried when it hangs
  --record/--replay  store / replay the signed MEASUREMENTS exchange (negative test)
  --tamper-meas, --tamper-challenge, --tamper-chain  flip one bit in transit
  --history FILE   responder nonces seen so far
Needs python `cryptography` (and `cbor2` through dice_pki.py).
"""
import argparse
import hashlib
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dice_pki as P  # noqa: E402
import p6link as L  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: E402

EXIT_PASS, EXIT_FAIL, EXIT_USAGE = 0, 1, 2

# DSP0274 1.2 codes (public protocol constants)
REQ_VER, REQ_CAPS, REQ_NEG, REQ_DIG, REQ_CERT, REQ_CHAL, REQ_MEAS = \
    0x84, 0xE1, 0xE3, 0x81, 0x82, 0x83, 0xE0
RSP_VER, RSP_CAPS, RSP_ALGO, RSP_DIG, RSP_CERT, RSP_CHAL, RSP_MEAS, RSP_ERR = \
    0x04, 0x61, 0x63, 0x01, 0x02, 0x03, 0x60, 0x7F
ERR_NAMES = {1: "InvalidRequest", 3: "Busy", 4: "UnexpectedRequest",
             5: "Unspecified", 7: "UnsupportedRequest", 0x0D: "ResponseTooLarge",
             0x0E: "RequestTooLarge", 0x41: "VersionMismatch"}
CTX_CHAL = "responder-challenge_auth signing"
CTX_MEAS = "responder-measurements signing"
SIG_LEN = 64
H = 32
CERT_PORTION = 512


def sha(b):
    return hashlib.sha256(b).digest()


def le(b):
    return int.from_bytes(b, "little")


def prefix(ctx):
    """combined_spdm_prefix of SPDM 1.2: 4 x "dmtf-spdm-v1.2.*", zero pad,
    context string, 100 bytes in all."""
    p = b"dmtf-spdm-v1.2.*" * 4
    c = ctx.encode()
    return p + b"\0" * (100 - len(p) - len(c)) + c


def spdm_verify(pub_point, sig, transcript, ctx):
    """ECDSA P-256 over SHA-256(combined_spdm_prefix || SHA-256(transcript))."""
    key = P.pub_from_point(pub_point)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    try:
        key.verify(utils.encode_dss_signature(r, s),
                   prefix(ctx) + sha(transcript), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


class Report:
    """Collects checks; every failed check has its own reason code."""

    def __init__(self, log):
        self.ok_lines, self.fails, self.log = [], [], log

    def ok(self, what):
        self.ok_lines.append(what)
        self.log("  ok    " + what)

    def fail(self, code, what):
        self.fails.append((code, what))
        self.log("  FAIL  %s: %s" % (code, what))

    def check(self, cond, code, what_ok, what_fail=None):
        if cond:
            self.ok(what_ok)
        else:
            self.fail(code, what_fail or what_ok)
        return cond


class Abort(Exception):
    """The exchange cannot continue (transport or unusable response)."""

    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


def split_certs(buf):
    """DER certificates back to back -> list (DER SEQUENCE lengths)"""
    out, p = [], 0
    while p < len(buf):
        if buf[p] != 0x30 or p + 2 > len(buf):
            raise ValueError("not a DER certificate sequence at %d" % p)
        l = buf[p + 1]
        hl = 2
        if l & 0x80:
            n = l & 0x7F
            l = int.from_bytes(buf[p + 2:p + 2 + n], "big")
            hl = 2 + n
        if p + hl + l > len(buf):
            raise ValueError("certificate overruns the chain")
        out.append(buf[p:p + hl + l])
        p += hl + l
    return out


class Session:
    def __init__(self, link, a, rep, log):
        self.link, self.a, self.rep, self.log = link, a, rep, log
        self.A = b""
        self.B = b""
        self.stats = []   # (what, seconds)
        self.msgs = []    # (what, request, response) for --dump
        self.vt = {}      # host verify times (T1): name -> seconds

    def exchange(self, req, what):
        """One SPDM request/response over the line protocol."""
        t0 = time.time()
        self.link.send_line("SPDM> " + req.hex())
        end = time.time() + self.a.timeout
        while time.time() < end:
            l = self.link.readline(max(0.1, end - time.time()))
            if l is None:
                break
            if l.startswith("SPDM< "):
                try:
                    r = bytes.fromhex(l[6:])
                except ValueError:
                    raise Abort("TRANSPORT", "%s: malformed SPDM< line" % what)
                self.stats.append((what, time.time() - t0))
                self.msgs.append((what, req.hex(), r.hex()))
                return r
            if l.startswith("SPDM!"):
                raise Abort("TRANSPORT", "%s: device refused: %s" % (what, l))
        raise Abort("TRANSPORT", "%s: no response within %.0f s" %
                    (what, self.a.timeout))

    def get(self, req, code, what):
        rsp = self.exchange(req, what)
        if len(rsp) >= 4 and rsp[1] == RSP_ERR:
            name = ERR_NAMES.get(rsp[2], "0x%02x" % rsp[2])
            raise Abort("SPDM_ERROR", "%s answered ERROR %s (data 0x%02x)" %
                        (what, name, rsp[3]))
        if len(rsp) < 4 or rsp[1] != code:
            raise Abort("RESPONSE_CODE", "%s: unexpected response code 0x%02x" %
                        (what, rsp[1] if len(rsp) > 1 else 0))
        return rsp

    # --- VCA
    def vca(self):
        r = self.rep
        q1 = bytes([0x10, REQ_VER, 0, 0])
        v = self.get(q1, RSP_VER, "GET_VERSION")
        r.check(len(v) == 8 and v[0] == 0x10 and v[5] == 1 and
                v[6:8] == b"\x00\x12", "VERSION",
                "VERSION: exactly one entry, 1.2.0.0",
                "VERSION response fields wrong: %s" % v.hex())
        q2 = bytes([0x12, REQ_CAPS, 0, 0, 0, 0, 0, 0]) + bytes(4) + \
            (1024).to_bytes(4, "little") + (1024).to_bytes(4, "little")
        c = self.get(q2, RSP_CAPS, "GET_CAPABILITIES")
        flags = le(c[8:12]) if len(c) == 20 else 0
        # DSP0274 1.2 responder flags: bit1 CERT_CAP, bit2 CHAL_CAP, bits3-4
        # MEAS_CAP (10b = with signature), bit5 MEAS_FRESH_CAP
        r.check(len(c) == 20 and c[0] == 0x12 and (flags & 0x02) and
                (flags & 0x04) and ((flags >> 3) & 3) == 2 and
                not (flags & 0x20) and le(c[12:16]) >= 42 and
                le(c[16:20]) >= le(c[12:16]), "CAPABILITIES",
                "CAPABILITIES: CERT_CAP, CHAL_CAP, MEAS_CAP=10b (signed), no "
                "MEAS_FRESH_CAP, DataTransferSize %d, MaxSPDMmsgSize %d" %
                (le(c[12:16]) if len(c) == 20 else 0,
                 le(c[16:20]) if len(c) == 20 else 0),
                "CAPABILITIES response fields wrong (flags 0x%x): %s" %
                (flags, c.hex()))
        q3 = bytes([0x12, REQ_NEG, 0, 0, 32, 0, 1, 0]) + \
            (0x10).to_bytes(4, "little") + (1).to_bytes(4, "little") + \
            bytes(12) + bytes(4)
        al = self.get(q3, RSP_ALGO, "NEGOTIATE_ALGORITHMS")
        r.check(len(al) == 36 and al[0] == 0x12 and
                le(al[4:6]) == 36 and al[6] == 1 and
                le(al[8:12]) == 2 and le(al[12:16]) == 0x10 and
                le(al[16:20]) == 1, "ALGORITHMS",
                "ALGORITHMS: DMTF measurements, SHA-256 measurement hash, "
                "ECDSA P-256, SHA-256",
                "ALGORITHMS response fields wrong: %s" % al.hex())
        self.A = q1 + v + q2 + c + q3 + al

    # --- DIGESTS / CERTIFICATE
    def chain(self):
        r = self.rep
        q = bytes([0x12, REQ_DIG, 0, 0])
        d = self.get(q, RSP_DIG, "GET_DIGESTS")
        r.check(len(d) == 4 + H and d[3] == 0x01, "DIGESTS",
                "DIGESTS: slot 0 provisioned, one digest",
                "DIGESTS fields wrong: %s" % d.hex())
        self.B = q + d
        digest = d[4:4 + H]
        chain, off, total = b"", 0, None
        while total is None or off < total:
            q = bytes([0x12, REQ_CERT, 0, 0]) + off.to_bytes(2, "little") + \
                CERT_PORTION.to_bytes(2, "little")
            c = self.get(q, RSP_CERT, "GET_CERTIFICATE")
            if len(c) < 8 or c[2] & 0x0F != 0:
                raise Abort("CERT_FORMAT", "CERTIFICATE header wrong: %s" %
                            c[:8].hex())
            portion, remainder = le(c[4:6]), le(c[6:8])
            if len(c) != 8 + portion or portion == 0:
                raise Abort("CERT_FORMAT", "CERTIFICATE portion length")
            part = c[8:]
            if self.a.tamper_chain and off == 0:
                t = bytearray(part)
                t[60] ^= 1
                part = bytes(t)
                self.log("  (tamper: one bit of the certificate chain flipped)")
            chain += part
            off += portion
            if total is None:
                total = off + remainder
            elif off + remainder != total:
                raise Abort("CERT_FORMAT", "inconsistent RemainderLength")
            self.B += q + c
        return chain, digest

    # --- CHALLENGE
    def challenge(self, pub, chain_hash, nonce):
        r = self.rep
        q = bytes([0x12, REQ_CHAL, 0, 0xFF]) + nonce
        ca = self.get(q, RSP_CHAL, "CHALLENGE")
        want = 4 + H + 32 + H + 2 + SIG_LEN
        if len(ca) != want:
            raise Abort("CHALLENGE_FORMAT", "CHALLENGE_AUTH length %d, "
                        "expected %d" % (len(ca), want))
        if self.a.tamper_challenge:
            t = bytearray(ca)
            t[-5] ^= 1
            ca = bytes(t)
            self.log("  (tamper: one bit of the CHALLENGE_AUTH signature flipped)")
        r.check(ca[0] == 0x12 and (ca[2] & 0x8F) == 0 and ca[3] == 0x01,
                "CHALLENGE_FORMAT", "CHALLENGE_AUTH: slot 0, slot mask 0x01",
                "CHALLENGE_AUTH header/slot fields wrong: %s" % ca[:4].hex())
        r.check(ca[4:4 + H] == chain_hash, "CERT_CHAIN_HASH",
                "CertChainHash == SHA-256 of the verified chain",
                "CertChainHash %s != hash of the received chain %s" %
                (ca[4:4 + H].hex(), chain_hash.hex()))
        r.check(ca[-SIG_LEN - 2:-SIG_LEN] == b"\0\0", "CHALLENGE_FORMAT",
                "OpaqueDataLength 0")
        m2 = self.A + self.B + q + ca[:-SIG_LEN]
        _t = time.perf_counter()
        _ok = spdm_verify(pub, ca[-SIG_LEN:], m2, CTX_CHAL)
        self.vt["challenge_sig_verify"] = time.perf_counter() - _t
        r.check(_ok, "SIG_CHALLENGE",
                "CHALLENGE_AUTH signature valid over A||B||C with the alias key "
                "(SPDM prefix, 'responder-challenge_auth signing')",
                "CHALLENGE_AUTH signature does not verify over A||B||C")
        return ca[4 + H:4 + H + 32], ca[4 + H + 32:4 + H + 32 + H]

    # --- GET_MEASUREMENTS
    def measurements(self, pub, nonce, replay):
        r = self.rep
        q0 = bytes([0x12, REQ_MEAS, 0, 0])
        m0 = self.get(q0, RSP_MEAS, "GET_MEASUREMENTS(count)")
        r.check(len(m0) == 8 + 32 + 2 and m0[0] == 0x12 and m0[2] == 1 and
                m0[4] == 0 and m0[5:8] == b"\0\0\0" and
                m0[40:42] == b"\0\0", "MEAS_FORMAT",
                "measurement count response: 1 index, empty record, nonce, no "
                "opaque data", "count response fields wrong: %s" % m0.hex())
        q1 = bytes([0x12, REQ_MEAS, 0x01, 0xFF]) + nonce + b"\x00"
        if replay is None:
            m1 = self.get(q1, RSP_MEAS, "GET_MEASUREMENTS(all, signed)")
        else:
            self.get(q1, RSP_MEAS, "GET_MEASUREMENTS(all, signed)")
            m1 = replay
            self.log("  (replay: the recorded old response is used instead)")
        if self.a.tamper_meas and len(m1) > 20:
            t = bytearray(m1)
            t[8 + 9] ^= 1
            m1 = bytes(t)
            self.log("  (tamper: one bit of a measurement flipped in transit)")
        if self.a.record:
            json.dump({"request": q1.hex(), "response": m1.hex()},
                      open(self.a.record, "w"))
        if len(m1) < 8 + 32 + 2 + SIG_LEN or m1[0] != 0x12 or \
                m1[1] != RSP_MEAS:
            raise Abort("MEAS_FORMAT", "signed MEASUREMENTS malformed")
        nblk, rl = m1[4], le(m1[5:8])
        if len(m1) != 8 + rl + 32 + 2 + SIG_LEN:
            raise Abort("MEAS_FORMAT", "MEASUREMENTS length %d does not fit "
                        "record length %d" % (len(m1), rl))
        rec = m1[8:8 + rl]
        rnonce = m1[8 + rl:8 + rl + 32]
        r.check(m1[2] & 0xCF == 0 and m1[3] == 0 and
                m1[8 + rl + 32:8 + rl + 34] == b"\0\0", "MEAS_FORMAT",
                "signed response: slot 0, no opaque data",
                "signed response header/opaque fields wrong")
        L2 = self.A + q0 + m0 + q1 + m1[:-SIG_LEN]
        _t = time.perf_counter()
        _ok = spdm_verify(pub, m1[-SIG_LEN:], L2, CTX_MEAS)
        self.vt["measurements_sig_verify"] = time.perf_counter() - _t
        r.check(_ok, "SIG_MEASUREMENTS",
                "MEASUREMENTS signature valid over A||M with the alias key; "
                "the fresh requester nonce is part of the signed transcript",
                "MEASUREMENTS signature does not verify (changed data, old "
                "response replayed for a new nonce, or foreign key)")
        blocks, p = [], 0
        while p < rl:
            if p + 7 > rl:
                break
            idx, spec, size = rec[p], rec[p + 1], le(rec[p + 2:p + 4])
            if p + 4 + size > rl or size < 3:
                break
            typ = rec[p + 4]
            vsz = le(rec[p + 5:p + 7])
            if vsz != size - 3:
                break
            blocks.append({"index": idx, "spec": spec, "type": typ,
                           "value": rec[p + 7:p + 4 + size],
                           "raw": rec[p:p + 4 + size]})
            p += 4 + size
        okb = (p == rl and len(blocks) == nblk == 1 and
               blocks[0]["index"] == 1 and blocks[0]["spec"] == 1 and
               blocks[0]["type"] == 0x01 and len(blocks[0]["value"]) == 32)
        if not r.check(okb, "BLOCK_FORMAT",
                       "1 DMTF measurement block: index 1, SHA-256 digest of "
                       "mutable firmware (the app hash)",
                       "measurement block layout wrong"):
            raise Abort("BLOCK_FORMAT", "cannot interpret the measurement "
                        "record")
        return blocks, rnonce, m1


def load_history(path):
    try:
        return set(json.load(open(path)))
    except (OSError, ValueError):
        return set()


def run(a, log):
    rep = Report(log)
    hist = load_history(a.history)
    seen = set()
    logf = open(a.log, "w") if a.log else None
    a.logf = logf
    link = None
    ses = None
    try:
        if getattr(a, "link_factory", None):
            link = a.link_factory(logf)
        elif a.boot_sbl:
            link = L.boot_board(a.boot_sbl, a.port, logf, log, a.sdk)
        else:
            link = L.Link(a.port, logf)
        root_t = P.read_cert_file(a.root)
        if root_t.lstrip().startswith(b"-----BEGIN"):
            root_t = x509.load_pem_x509_certificate(root_t).public_bytes(
                P.serialization.Encoding.DER)
        accepted = P.load_accepted(a.accepted)
        accepted_apps = P.accepted_apps(accepted)

        log("0. wait for SPDM:READY")
        m = link.expect(r"SPDM:READY chain=(\w+)", a.boot_wait)
        if not m:
            raise Abort("NO_SPDM_READY", "no SPDM:READY from the app within "
                        "%.0f s" % a.boot_wait)
        if m.group(1) != "ok":
            raise Abort("NO_CHAIN", "the app has no certificate chain (not "
                        "provisioned, or the DeviceID cert does not match): %s"
                        % m.group(0))
        ses = Session(link, a, rep, log)
        replay = None
        if a.replay:
            replay = bytes.fromhex(json.load(open(a.replay))["response"])
        log("1. VCA")
        ses.vca()
        log("2. GET_DIGESTS, GET_CERTIFICATE (slot 0)")
        chain, digest = ses.chain()
        chain_hash = sha(chain)
        rep.check(chain_hash == digest, "DIGEST_MISMATCH",
                  "DIGESTS entry == SHA-256 of the received chain",
                  "DIGESTS %s != hash of the received chain %s" %
                  (digest.hex(), chain_hash.hex()))
        if len(chain) < 4 + H or le(chain[:2]) != len(chain) or chain[2:4] != b"\0\0":
            raise Abort("CHAIN_FORMAT", "chain header: length %d, got %d bytes" %
                        (le(chain[:2]) if len(chain) >= 2 else -1, len(chain)))
        try:
            certs = split_certs(chain[4 + H:])
        except ValueError as e:
            raise Abort("CHAIN_FORMAT", str(e))
        if len(certs) != 3:
            raise Abort("CHAIN_FORMAT", "chain holds %d certificates, "
                        "expected root, DeviceID, alias" % len(certs))
        root_d, devid_d, alias_d = certs
        rep.check(chain[4:4 + H] == sha(root_d), "ROOT_HASH",
                  "chain header root hash == SHA-256 of the root certificate",
                  "chain header root hash does not match the root certificate")
        try:
            _t = time.perf_counter()
            info, alias_pub_obj, app_fwid, flags, devid = P.verify_certs(
                root_t, root_d, devid_d, alias_d, P.now_utc(None))
            ses.vt["chain_verify_python"] = time.perf_counter() - _t
        except P.PkiError as e:
            rep.fail("CHAIN_" + e.code, e.msg)
            raise Abort("CHAIN", "the certificate chain is not accepted, stopping")
        for l in info:
            rep.ok("chain: " + l)
        _t = time.perf_counter()
        ok, out = P.openssl_verify(root_t, devid_d, alias_d, None)
        ses.vt["chain_verify_openssl"] = time.perf_counter() - _t
        rep.check(ok, "OPENSSL", "openssl verify of the chain: OK",
                  "openssl verify failed: %s" % out)
        pub = P.point_of(alias_pub_obj)
        log("   alias key %s..., app FWID %s" % (pub.hex()[:16], app_fwid.hex()))
        if a.hook is not None:
            a.hook(ses)
        log("3. CHALLENGE (slot 0)")
        nonce1 = secrets.token_bytes(32)
        rn1, msh = ses.challenge(pub, chain_hash, nonce1)
        log("4. GET_MEASUREMENTS")
        nonce2 = secrets.token_bytes(32)
        blocks, rn2, m1 = ses.measurements(pub, nonce2, replay)
        for who, n in (("CHALLENGE_AUTH", rn1), ("MEASUREMENTS", rn2)):
            dup = n in seen or n.hex() in hist
            rep.check(not dup, "NONCE_REPLAY",
                      "%s responder nonce %s... is new" % (who, n.hex()[:12]),
                      "%s responder nonce %s... was seen before (replay)" %
                      (who, n.hex()[:12]))
            seen.add(n)
        rep.check(rn1 != rn2, "NONCE_REPLAY", "the two responder nonces differ")
        log("5. values")
        v1 = blocks[0]["value"]
        rep.check(msh == sha(blocks[0]["raw"]), "SUMMARY_HASH",
                  "MeasurementSummaryHash (all) == SHA-256 of the block",
                  "MeasurementSummaryHash does not match the block")
        # rule 3 (mandatory): block 1 == alias cert FWID
        rep.check(v1 == app_fwid, "BLOCK_VS_ALIAS_FWID",
                  "rule 3: block 1 == alias certificate DiceTcbInfo FWID (%s...)" %
                  v1.hex()[:16],
                  "rule 3: block 1 %s != alias cert FWID %s: the reported "
                  "measurement is not what the HSM certified" %
                  (v1.hex(), app_fwid.hex()))
        # rule 4 is part of P.verify_certs (flags.debug)
        if accepted_apps is not None:
            rep.check(app_fwid.hex() in accepted_apps, "APP_NOT_ACCEPTED",
                      "rule 5: app hash %s... is on the accepted list" %
                      app_fwid.hex()[:16],
                      "rule 5: app hash %s is not on the accepted list" %
                      app_fwid.hex())
        if rep.fails:
            raise Abort("DONE", "")
        json.dump(sorted(hist | {n.hex() for n in seen}), open(a.history, "w"))
        log("   block 1 type 0x%02x %s" % (blocks[0]["type"], v1.hex()))
        if getattr(a, "timing", False):
            # unsigned GET_MEASUREMENTS (all blocks), for comparison with the signed one
            mq = bytes([0x12, REQ_MEAS, 0x00, 0xFF])
            mr = ses.get(mq, RSP_MEAS, "GET_MEASUREMENTS(all, unsigned)")
            log("   unsigned GET_MEASUREMENTS: %d bytes response" % len(mr))
        if a.stats:
            # device side counters (R10): HSM IPC calls and hash calls
            link.send_line("SPDM:STATS")
            m = link.expect(r"SPDM:STATS .*", 5)
            log("   device " + (m.group(0) if m else "SPDM:STATS: no answer"))
        if a.hook_after is not None:
            a.hook_after(ses)
    except Abort as e:
        if e.code != "DONE":
            rep.fail(e.code, e.msg)
    finally:
        if ses is not None and getattr(a, "timing_json", None):
            def wire(n):  # 115200 8N1: 10 bit times per character; line = "SPDM> " + hex + "\n"
                return (6 + 2 * n + 1) * 10.0 / 115200
            rows = []
            for (w, q, r), (_, t) in zip(ses.msgs, ses.stats):
                rows.append({"msg": w, "req_bytes": len(q) // 2, "rsp_bytes": len(r) // 2,
                             "wall_s": t, "uart_req_s": wire(len(q) // 2), "uart_rsp_s": wire(len(r) // 2)})
            json.dump({"messages": rows, "host_verify_s": ses.vt, "baud": 115200}, open(a.timing_json, "w"), indent=1)
        if ses is not None and getattr(a, "dump", None):
            json.dump([{"msg": w, "request": q, "response": r, "seconds": t}
                       for (w, q, r), (_, t) in zip(ses.msgs, ses.stats)],
                      open(a.dump, "w"), indent=1)
        if ses is not None:
            log("timing (s): " + ", ".join("%s %.2f" % (w, t) for w, t in ses.stats))
        if link is not None:
            link.close()
        if logf:
            logf.close()
    if rep.fails:
        try:
            json.dump(sorted(hist | {n.hex() for n in seen}), open(a.history, "w"))
        except OSError:
            pass
        log("SPDM ATTEST FAIL")
        for code, what in rep.fails:
            log("  reason %s: %s" % (code, what))
        return EXIT_FAIL if not any(c in ("TRANSPORT", "NO_SPDM_READY")
                                    for c, _ in rep.fails) else EXIT_USAGE
    log("SPDM ATTEST PASS")
    return EXIT_PASS


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", required=True, help="trusted test root (DER/PEM)")
    ap.add_argument("--accepted", help="accepted.json ({\"boot-image\": [app hash hex, ...]})")
    ap.add_argument("--port", default=L.PORT)
    ap.add_argument("--boot-sbl", help="wolfBoot .hs.tiimage: reset and send it")
    ap.add_argument("--sdk", default=L.SDK)
    ap.add_argument("--history", default="spdm_nonces.json")
    ap.add_argument("--record")
    ap.add_argument("--replay")
    ap.add_argument("--tamper-meas", action="store_true")
    ap.add_argument("--tamper-challenge", action="store_true")
    ap.add_argument("--tamper-chain", action="store_true")
    ap.add_argument("--timing", action="store_true", help="also time an unsigned GET_MEASUREMENTS")
    ap.add_argument("--timing-json", help="write per message wall time, wire time and host verify times")
    ap.add_argument("--dump", help="write every request/response (hex) and its time to this JSON file")
    ap.add_argument("--stats", action="store_true", help="ask the app for its HSM call counters at the end")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--boot-wait", type=float, default=90.0)
    ap.add_argument("--log")
    a = ap.parse_args()
    a.hook = None
    a.hook_after = None
    try:
        return run(a, lambda s: print(s, flush=True))
    except (OSError, ValueError, KeyError) as e:
        print("error: %r" % (e,))
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
