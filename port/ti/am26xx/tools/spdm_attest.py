#!/usr/bin/env python3
"""SPDM 1.2 measurement attestation of an AM263Px DICE device (P5).

The HSM of the device is the SPDM responder, the DICE app is only a UART
transport (`SPDM> <hex>` in, `SPDM< <hex>` out). One run does:

  1. identity: the boot-time attestation output of the app (nonce, token and
     the three certificates, the P4 path) is checked with the P4 full chain
     check (dice_pki.verify_chain) against the trusted test root; the alias
     public key comes from the verified chain.
  2. VCA: GET_VERSION, GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, every response
     field checked.
  3. CHALLENGE (slot 0, fresh nonce): CertChainHash against the verified chain
     in SPDM chain format, signature over M2, responder nonce recorded.
  4. GET_MEASUREMENTS: count (op 0), then all (op 0xFF) with signature and a
     second fresh nonce: signature over L2, requester nonce part of the signed
     transcript (replay of an old response fails), responder nonce never seen
     before (this run and the history file).
  5. values: every block on the accepted list, blocks 1-3 equal to the TcbInfo
     of the DeviceID and alias certificates and to the components of the DICE
     token (made with a third fresh nonce), MeasurementSummaryHash equal to the
     hash of the blocks.
  6. verdict: PASS, or FAIL with one reason per failed check; the exit code is
     non-zero on any failure.

  Exit codes: 0 PASS, 1 attestation FAIL, 2 usage or transport error.

Usage (the board must run the DICE app with the SPDM loop; the app prints
DICE:READY after each reset and waits 1.5 s for the nonce, so the tool must be
listening from the reset on):

  spdm_attest.py --root test-pki/root.der --accepted test-pki/accepted_att.json \\
      --port /dev/cu.usbmodemS26E00161 --boot-sbl wolfboot_p5.hs.tiimage

  --boot-sbl IMG   reset the board (TA port, UART boot) and XMODEM-send IMG
                   in this process (needs the MCU+ SDK python environment:
                   pyserial and xmodem), retrying a hung send up to 5 times.
                   Without it the tool just listens on --port (reset the board
                   yourself right before).
  --record FILE    store the signed MEASUREMENTS response (and its request)
  --replay FILE    answer the signed GET_MEASUREMENTS with the response
                   recorded in FILE instead of the device's (negative test)
  --tamper-meas    flip one bit of the measurement record in transit
  --tamper-challenge  flip one bit of the CHALLENGE_AUTH signature
  --history FILE   responder nonces seen so far (default spdm_nonces.json)
  --log FILE       all UART lines and messages
Needs python `cryptography` (and `cbor2` through dice_pki.py).
"""
import argparse
import hashlib
import json
import os
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dice_pki as P  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: E402

EXIT_PASS, EXIT_FAIL, EXIT_USAGE = 0, 1, 2

# DSP0274 1.2 codes (public protocol constants)
REQ_VER, REQ_CAPS, REQ_NEG, REQ_CHAL, REQ_MEAS = 0x84, 0xE1, 0xE3, 0x83, 0xE0
RSP_VER, RSP_CAPS, RSP_ALGO, RSP_CHAL, RSP_MEAS, RSP_ERR = \
    0x04, 0x61, 0x63, 0x03, 0x60, 0x7F
ERR_NAMES = {1: "InvalidRequest", 3: "Busy", 4: "UnexpectedRequest",
             5: "Unspecified", 7: "UnsupportedRequest", 0x0D: "ResponseTooLarge",
             0x0E: "RequestTooLarge", 0x41: "VersionMismatch"}
CTX_CHAL = "responder-challenge_auth signing"
CTX_MEAS = "responder-measurements signing"
SIG_LEN = 64
H = 32

sha = lambda b: hashlib.sha256(b).digest()
le = lambda b: int.from_bytes(b, "little")


def prefix(ctx):
    """combined_spdm_prefix of SPDM 1.2: 4 x "dmtf-spdm-v1.2.*", zero pad,
    context string, 100 bytes in all."""
    p = b"dmtf-spdm-v1.2.*" * 4
    c = ctx.encode()
    return p + b"\0" * (100 - len(p) - len(c)) + c


def spdm_verify(pub_point, sig, transcript, ctx):
    """ECDSA P-256 over SHA-256(combined_spdm_prefix || SHA-256(transcript))."""
    key = P.pub_from_point(pub_point)
    r, s = le_be(sig[:32]), le_be(sig[32:])
    try:
        key.verify(utils.encode_dss_signature(r, s),
                   prefix(ctx) + sha(transcript), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def le_be(b):
    return int.from_bytes(b, "big")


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


# ---------------------------------------------------------------- UART link

TA = os.path.expanduser("~/.claude/skills/ta-port/scripts/ta.py")


class Link:
    def __init__(self, port, logf=None):
        self.logf = logf
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        a = termios.tcgetattr(self.fd)
        a[0] = 0
        a[1] = 0
        a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        a[3] = 0
        a[4] = a[5] = termios.B115200
        a[6][termios.VMIN] = 0
        a[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, a)
        self.buf = b""
        self.t0 = time.time()

    def close(self):
        os.close(self.fd)

    def _log(self, line):
        if self.logf:
            self.logf.write("[%7.2f] %s\n" % (time.time() - self.t0, line))
            self.logf.flush()

    def readline(self, timeout):
        """Next non-empty line, or None after timeout seconds of silence."""
        end = time.time() + timeout
        while True:
            while b"\n" in self.buf:
                l, self.buf = self.buf.split(b"\n", 1)
                s = l.decode("utf-8", "replace").strip("\r \t")
                if s:
                    self._log(s)
                    return s
            left = end - time.time()
            if left <= 0:
                return None
            r, _, _ = select.select([self.fd], [], [], min(left, 0.2))
            if r:
                try:
                    d = os.read(self.fd, 4096)
                except BlockingIOError:
                    continue
                self.buf += d.replace(b"\x00", b"")

    def write(self, data, delay=0.0004):
        for i in range(0, len(data), 16):
            os.write(self.fd, data[i:i + 16])
            time.sleep(delay * 16)

    def send_line(self, text):
        self._log(">> " + text)
        self.write((text + "\n").encode())

    def drain(self, secs=0.3):
        while self.readline(secs) is not None:
            pass


class Hang(Exception):
    pass


def _alarm(sig, frm):
    raise Hang("xmodem send hung")


def boot_board(a, log):
    """POR + XMODEM send of the wolfBoot image, retrying a hung send.
    Returns an open Link."""
    sdk = a.sdk
    sys.path.insert(0, os.path.join(sdk, "tools", "boot"))
    try:
        import uart_bootloader as u
    except Exception as e:  # pragma: no cover
        raise Abort("USAGE", "uart_bootloader (MCU+ SDK, needs pyserial and "
                    "xmodem): %r" % (e,))
    for attempt in range(1, 6):
        subprocess.run([sys.executable, TA, "por"], capture_output=True,
                       timeout=30)
        time.sleep(3)
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(100)
        try:
            st, t = u.xmodem_send_receive_file(a.boot_sbl, a.port,
                                               get_response=False)
        except Exception as e:
            log("retry %d (send failed: %r)" % (attempt, e))
            continue
        finally:
            signal.alarm(0)
        log("sent %s: %s %s" % (a.boot_sbl, st, t))
        return Link(a.port, a.logf)
    raise Abort("USAGE", "XMODEM send failed 5 times")


# ------------------------------------------------------------ attestation

class Session:
    def __init__(self, link, a, rep, log):
        self.link, self.a, self.rep, self.log = link, a, rep, log
        self.transcript_a = b""

    def exchange(self, req, what):
        """One SPDM request/response over the line protocol."""
        self.link.send_line("SPDM> " + req.hex())
        end = time.time() + self.a.timeout
        while time.time() < end:
            l = self.link.readline(max(0.1, end - time.time()))
            if l is None:
                break
            if l.startswith("SPDM< "):
                try:
                    return bytes.fromhex(l[6:])
                except ValueError:
                    raise Abort("TRANSPORT", "%s: malformed SPDM< line" % what)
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
            raise Abort("RESPONSE_CODE", "%s: unexpected response code" % what)
        return rsp

    # --- VCA
    def vca(self):
        r = self.rep
        q1 = bytes([0x10, REQ_VER, 0, 0])
        v = self.get(q1, RSP_VER, "GET_VERSION")
        r.check(len(v) == 8 and v[0] == 0x10 and v[2:5] == b"\0\0\0" and
                v[5] == 1 and v[6:8] == b"\x00\x12", "VERSION",
                "VERSION: 1.0 header, exactly one entry, 1.2.0.0",
                "VERSION response fields wrong: %s" % v.hex())
        q2 = bytes([0x12, REQ_CAPS, 0, 0, 0, 10, 0, 0]) + bytes(4) + \
            (1024).to_bytes(4, "little") + (1024).to_bytes(4, "little")
        c = self.get(q2, RSP_CAPS, "GET_CAPABILITIES")
        flags = le(c[8:12]) if len(c) == 20 else 0
        r.check(len(c) == 20 and c[0] == 0x12 and c[2:5] == b"\0\0\0" and
                c[6:8] == b"\0\0" and (flags & 0x04) and
                ((flags >> 3) & 3) == 2 and not (flags & 0x20) and
                le(c[12:16]) >= 42 and le(c[16:20]) >= le(c[12:16]),
                "CAPABILITIES",
                "CAPABILITIES: CHAL_CAP, MEAS_CAP=10b (signed), no "
                "MEAS_FRESH_CAP, CERT_CAP=%d (chain comes from the DICE "
                "path), DataTransferSize %d" % (bool(flags & 2),
                                                le(c[12:16]) if len(c) == 20 else 0),
                "CAPABILITIES response fields wrong (flags 0x%x)" % flags)
        q3 = bytes([0x12, REQ_NEG, 0, 0, 32, 0, 1, 0]) + \
            (0x10).to_bytes(4, "little") + (1).to_bytes(4, "little") + \
            bytes(12) + bytes(4)
        al = self.get(q3, RSP_ALGO, "NEGOTIATE_ALGORITHMS")
        r.check(len(al) == 36 and al[0] == 0x12 and al[2] == 0 and
                le(al[4:6]) == 36 and al[6] == 1 and al[7] == 0 and
                le(al[8:12]) == 2 and le(al[12:16]) == 0x10 and
                le(al[16:20]) == 1 and al[20:36] == bytes(16),
                "ALGORITHMS",
                "ALGORITHMS: DMTF measurements, SHA-256 measurement hash, "
                "ECDSA P-256, SHA-256, nothing extended",
                "ALGORITHMS response fields wrong: %s" % al.hex())
        self.transcript_a = q1 + v + q2 + c + q3 + al
        return q1 + v + q2 + c + q3 + al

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
                "CHALLENGE_FORMAT",
                "CHALLENGE_AUTH: slot 0, slot mask 0x01",
                "CHALLENGE_AUTH header/slot fields wrong: %s" % ca[:4].hex())
        r.check(ca[4:4 + H] == chain_hash, "CERT_CHAIN_HASH",
                "CertChainHash == SHA-256 of the verified chain "
                "(SPDM chain format, slot 0)",
                "CertChainHash %s != hash of the verified chain %s" %
                (ca[4:4 + H].hex(), chain_hash.hex()))
        r.check(ca[-SIG_LEN - 2:-SIG_LEN] == b"\0\0", "CHALLENGE_FORMAT",
                "OpaqueDataLength 0")
        m2 = self.transcript_a + q + ca[:-SIG_LEN]
        r.check(spdm_verify(pub, ca[-SIG_LEN:], m2, CTX_CHAL), "SIG_CHALLENGE",
                "CHALLENGE_AUTH signature valid over M2 with the alias key "
                "(SPDM prefix, 'responder-challenge_auth signing')",
                "CHALLENGE_AUTH signature does not verify over M2")
        return ca[4 + H:4 + H + 32], ca[4 + H + 32:4 + H + 32 + H]

    # --- GET_MEASUREMENTS
    def measurements(self, pub, nonce, replay):
        r = self.rep
        a_ = self.transcript_a
        q0 = bytes([0x12, REQ_MEAS, 0, 0])
        m0 = self.get(q0, RSP_MEAS, "GET_MEASUREMENTS(count)")
        r.check(len(m0) == 8 + 32 + 2 and m0[0] == 0x12 and m0[2] == 4 and
                m0[3] == 0 and m0[4] == 0 and m0[5:8] == b"\0\0\0" and
                m0[40:42] == b"\0\0", "MEAS_FORMAT",
                "measurement count response: 4 indices, empty record, "
                "nonce, no opaque data",
                "count response fields wrong: %s" % m0[:8].hex())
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
        r.check(m1[2] == 0 and m1[3] == 0 and
                m1[8 + rl + 32:8 + rl + 34] == b"\0\0", "MEAS_FORMAT",
                "signed response: slot 0, no content-change claim, no opaque "
                "data", "signed response header/opaque fields wrong")
        L = a_ + q0 + m0 + q1 + m1[:-SIG_LEN]
        sig_ok = spdm_verify(pub, m1[-SIG_LEN:], L, CTX_MEAS)
        r.check(sig_ok, "SIG_MEASUREMENTS",
                "MEASUREMENTS signature valid over L2 (VCA, both "
                "GET_MEASUREMENTS pairs) with the alias key; the fresh "
                "requester nonce is part of the signed transcript",
                "MEASUREMENTS signature does not verify over L2 (changed "
                "data, old response replayed for a new nonce, or foreign key)")
        # blocks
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
        okb = (p == rl and len(blocks) == nblk == 4 and
               [b["index"] for b in blocks] == [1, 2, 3, 4] and
               all(b["spec"] == 1 for b in blocks) and
               [b["type"] for b in blocks] == [0x01, 0x01, 0x01, 0x87] and
               [len(b["value"]) for b in blocks] == [32, 32, 32, 8])
        if not r.check(okb, "BLOCK_FORMAT",
                       "4 DMTF measurement blocks: 1-3 SHA-256 digests of "
                       "mutable firmware, 4 secure version number (raw, 8 "
                       "bytes)", "measurement block layout wrong"):
            raise Abort("BLOCK_FORMAT", "cannot interpret the measurement "
                        "record")
        return blocks, rnonce, m1


def load_history(path):
    try:
        return set(json.load(open(path)))
    except (OSError, ValueError):
        return set()


def read_attestation(link, a, log):
    """Wait for the boot-time attestation output (the P4 path), answering
    DICE:READY with a fresh nonce. Returns dict of the attestation lines."""
    nonce = secrets.token_bytes(32)
    got, sent, end = {}, False, time.time() + a.boot_wait
    spdm_ready = False
    while time.time() < end:
        l = link.readline(1.0)
        if l is None:
            continue
        if l.startswith("DICE:READY") and not sent:
            sent = True
            link.write(("DICE:NONCE:%s\n" % nonce.hex()).encode())
        if l.startswith("DICE: no nonce from the host"):
            raise Abort("NONCE_NOT_RECEIVED", "the app did not take the DICE "
                        "nonce in time (it used the HSM RNG)")
        for tag in ("DICE:nonce", "DICE:attoken", "DICE:rootcert",
                    "DICE:devcert", "DICE:aliascert"):
            if l.startswith(tag + ":"):
                try:
                    got[tag] = bytes.fromhex(l[len(tag) + 1:])
                except ValueError:
                    raise Abort("IDENTITY", "malformed %s line" % tag)
        if l.startswith("DICE:RESULT:FAIL"):
            raise Abort("APP_FAIL", "the DICE app reported FAIL")
        if l.startswith("SPDM:READY"):
            spdm_ready = True
            break
    if not spdm_ready:
        raise Abort("NO_SPDM_READY", "no SPDM:READY from the app within "
                    "%.0f s (is the SPDM app flashed?)" % a.boot_wait)
    return got, nonce


def run(a, log):
    rep = Report(log)
    hist = load_history(a.history)
    seen = set()
    logf = open(a.log, "w") if a.log else None
    a.logf = logf
    if not hasattr(a, "hook"):
        a.hook = None
    link = None
    try:
        if a.boot_sbl:
            link = boot_board(a, log)
        else:
            link = Link(a.port, logf)
        root_t = P.read_cert_file(a.root)
        if root_t.lstrip().startswith(b"-----BEGIN"):
            root_t = x509.load_pem_x509_certificate(root_t).public_bytes(
                P.serialization.Encoding.DER)
        accepted = P.load_accepted(a.accepted)
        accepted_raw = json.load(open(a.accepted)) if a.accepted else {}

        # 1. identity (P4 path)
        log("1. identity")
        att, nonce3 = read_attestation(link, a, log)
        miss = [k for k in ("DICE:nonce", "DICE:attoken", "DICE:rootcert",
                            "DICE:devcert", "DICE:aliascert") if k not in att]
        if miss:
            raise Abort("IDENTITY", "attestation output incomplete: %s" %
                        ", ".join(miss))
        try:
            info, claims = P.verify_chain(root_t, att["DICE:rootcert"],
                                          att["DICE:devcert"],
                                          att["DICE:aliascert"],
                                          att["DICE:attoken"], nonce3,
                                          None, P.now_utc(None))
            for l in info:
                rep.ok("P4 chain: " + l)
        except P.PkiError as e:
            rep.fail("IDENTITY_" + e.code, e.msg)
            raise Abort("IDENTITY", "identity not established, stopping")
        if att["DICE:nonce"] != nonce3:
            rep.fail("NONCE", "app reported another DICE nonce")
        devid = x509.load_der_x509_certificate(att["DICE:devcert"])
        alias = x509.load_der_x509_certificate(att["DICE:aliascert"])
        pub = P.point_of(alias.public_key())
        comps = P.components(claims)
        dfw = P.tcbinfo_parse(devid.extensions.get_extension_for_oid(
            P.OID_TCB).value.value)["fwids"]
        afw = P.tcbinfo_parse(alias.extensions.get_extension_for_oid(
            P.OID_TCB).value.value)["fwids"]
        chain_body = root_t + att["DICE:devcert"] + att["DICE:aliascert"]
        chain = (4 + H + len(chain_body)).to_bytes(2, "little") + b"\0\0" + \
            sha(root_t) + chain_body
        chain_hash = sha(chain)
        log("   alias key %s..." % pub.hex()[:16])

        ses = Session(link, a, rep, log)
        replay = None
        if a.replay:
            replay = bytes.fromhex(json.load(open(a.replay))["response"])
        if a.hook is not None:  # bench tests (negative messages) run here
            a.hook(ses)
        # 2. VCA
        log("2. VCA")
        ses.vca()
        # 3. CHALLENGE
        log("3. CHALLENGE (slot 0)")
        nonce1 = secrets.token_bytes(32)
        rn1, msh = ses.challenge(pub, chain_hash, nonce1)
        # 4. GET_MEASUREMENTS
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
        # 5. values
        log("5. values")
        v = [b["value"] for b in blocks]
        rep.check(msh == sha(b"".join(b["raw"] for b in blocks)),
                  "SUMMARY_HASH",
                  "MeasurementSummaryHash (all) == SHA-256 of the blocks",
                  "MeasurementSummaryHash does not match the blocks")
        for i, (key, name) in enumerate((("hsm-firmware", "H_HSM"),
                                         ("wolfboot", "H_L0"),
                                         ("boot-image", "app hash"))):
            if accepted is not None:
                rep.check(v[i].hex() in accepted[key], "BLOCK_NOT_ACCEPTED",
                          "block %d %s on the accepted list (%s)" %
                          (i + 1, name, key),
                          "block %d %s %s is not on the accepted list (%s)" %
                          (i + 1, name, v[i].hex(), key))
        rev = le(v[3])
        if "sw-rev" in accepted_raw:
            rep.check(rev in accepted_raw["sw-rev"], "BLOCK_NOT_ACCEPTED",
                      "block 4 SBL security version %d on the accepted list" %
                      rev, "block 4 SBL security version %d not accepted" % rev)
        else:
            rep.ok("block 4 SBL security version %d (no sw-rev list given)" %
                   rev)
        rep.check(v[0] == dfw[0] and v[1] == afw[0] and v[2] == afw[1],
                  "BLOCK_VS_TCBINFO",
                  "blocks 1-3 == TcbInfo fwids (DeviceID cert: H_HSM, alias "
                  "cert: H_L0, app hash)",
                  "blocks 1-3 differ from the certificate TcbInfo fwids")
        rep.check(v[0] == comps.get("hsm-firmware") and
                  v[1] == comps.get("wolfboot") and
                  v[2] == comps.get("boot-image"), "BLOCK_VS_TOKEN",
                  "blocks 1-3 == DICE token components (hsm-firmware, "
                  "wolfboot, boot-image; token nonce %s...)" % nonce3.hex()[:12],
                  "blocks 1-3 differ from the DICE token components")
        if rep.fails:
            raise Abort("DONE", "")
        json.dump(sorted(hist | {n.hex() for n in seen}), open(a.history, "w"))
        for b in blocks:
            log("   block %d type 0x%02x %s" % (b["index"], b["type"],
                                                b["value"].hex()))
    except Abort as e:
        if e.code != "DONE":
            rep.fail(e.code, e.msg)
    finally:
        if link is not None:
            link.close()
        if logf:
            logf.close()
    if rep.fails:
        # keep nonces of failed runs too: they were issued by the device
        try:
            json.dump(sorted(hist | seen_hex(seen)), open(a.history, "w"))
        except OSError:
            pass
        log("SPDM ATTEST FAIL")
        for code, what in rep.fails:
            log("  reason %s: %s" % (code, what))
        return EXIT_FAIL if not any(c in ("TRANSPORT", "NO_SPDM_READY")
                                    for c, _ in rep.fails) else EXIT_USAGE
    log("SPDM ATTEST PASS")
    return EXIT_PASS


def seen_hex(seen):
    return {n.hex() for n in seen}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", required=True, help="trusted test root (DER/PEM)")
    ap.add_argument("--accepted", help="accepted.json (hsm-firmware, wolfboot, "
                    "boot-image, optional sw-rev lists)")
    ap.add_argument("--port", default="/dev/cu.usbmodemS26E00161")
    ap.add_argument("--boot-sbl", help="wolfBoot .hs.tiimage: reset and send it")
    ap.add_argument("--sdk", default=os.path.abspath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "..",
        "mcu_plus_sdk_am263px")))
    ap.add_argument("--history", default="spdm_nonces.json")
    ap.add_argument("--record")
    ap.add_argument("--replay")
    ap.add_argument("--tamper-meas", action="store_true")
    ap.add_argument("--tamper-challenge", action="store_true")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--boot-wait", type=float, default=90.0)
    ap.add_argument("--log")
    a = ap.parse_args()
    a.hook = None
    try:
        return run(a, lambda s: print(s, flush=True))
    except (OSError, ValueError, KeyError) as e:
        print("error: %r" % (e,))
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
