#!/usr/bin/env python3
"""Host reference test of the R5F SPDM responder (DICE-P6-SPEC.md 7, host tests).

Runs the responder code of the R5F app (test-app/ti_am263px_dice/spdm/spdm_glue.c
with libspdm and the same configuration) on the host, with a software model of
the HSM services (labeled signing, measurements, RNG, SHA-256), and drives it with
the P6 verifier (tools/spdm_attest.py) over a pipe. The certificate chain is made
here: test root, DeviceID certificate (dice_pki.issue_devid), alias certificate
from the HSM template (tools/gen_alias_template.py) signed by the DeviceID key.

  spdm_ref.py <responder binary> [<forged responder binary>] [outdir]

Cases: PASS; wrong root; chain bit flip; replay; measurement bit flip; challenge
bit flip; forged block (needs the forged binary, built with -DSPDM_TEST_FORGE_BLOCK);
app not on the accepted list; debug flag in the alias cert; alias cert signed by
another key; stored-signature-corrupted alias cert.
"""
import json, os, secrets, subprocess, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, "..", "..", "tools")
sys.path.insert(0, TOOLS)
import dice_pki as P  # noqa: E402
import gen_alias_template as G  # noqa: E402
import spdm_attest as A  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: E402
import hashlib, select, time  # noqa: E402


class PipeLink:
    """same interface as p6link.Link, over a child process"""

    def __init__(self, cmd, logf):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        self.buf = b""
        self.logf = logf
        self.lines = []

    def _log(self, l):
        self.lines.append(l)
        if self.logf:
            self.logf.write(l + "\n")

    def readline(self, timeout):
        end = time.time() + timeout
        while True:
            if b"\n" in self.buf:
                l, self.buf = self.buf.split(b"\n", 1)
                s = l.decode().strip()
                if s:
                    self._log(s)
                    return s
                continue
            left = end - time.time()
            if left <= 0:
                return None
            r, _, _ = select.select([self.p.stdout], [], [], min(left, 0.2))
            if r:
                d = os.read(self.p.stdout.fileno(), 65536)
                if not d:
                    return None
                self.buf += d

    def expect(self, pattern, timeout=30):
        import re
        end = time.time() + timeout
        rx = re.compile(pattern)
        while time.time() < end:
            l = self.readline(max(0.1, end - time.time()))
            if l is None:
                break
            m = rx.search(l)
            if m:
                return m
        return None

    def send_line(self, text):
        self._log(">> " + text[:60])
        self.p.stdin.write((text + "\n").encode())
        self.p.stdin.flush()

    def write(self, d):
        self.p.stdin.write(d)

    def drain(self, s=0.3):
        pass

    def close(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        self.p.terminate()


def make_chain(out, app_hash, debug=False, alias_signer=None, corrupt_sig=False):
    D = serialization.Encoding.DER
    rk = ec.generate_private_key(ec.SECP256R1())
    root = P.make_root(rk)
    dk = ec.generate_private_key(ec.SECP256R1())
    ik = ec.generate_private_key(ec.SECP256R1())
    dpt, ipt = P.point_of(dk.public_key()), P.point_of(ik.public_key())
    ueid = bytes([1]) + hashlib.sha256(b"ref-uds").digest()
    devid = P.issue_devid(rk, root, dpt, ueid.hex())
    tbs, offs, sigalg = G.offsets(1)
    t = bytearray(tbs)
    def put(name, val):
        o, n = offs[name]
        assert len(val) == n, name
        t[o:o + n] = val
    serial = bytearray(hashlib.sha256(ipt).digest()[:8]); serial[0] = (serial[0] & 0x7F) | 0x40
    put("serial", bytes(serial))
    put("ueid", ueid.hex().encode())
    put("iakpub", ipt)
    put("aki", hashlib.sha256(dpt).digest()[:20])
    put("fw1", app_hash)
    put("flags", bytes([0x10 if debug else 0]))
    signer = alias_signer or dk
    sig = signer.sign(bytes(t), ec.ECDSA(hashes.SHA256()))
    bs = b"\x00" + sig
    body = bytes(t) + sigalg + P.tlv(0x03, bs)
    alias = P.tlv(0x30, body)
    if corrupt_sig:
        b = bytearray(alias); b[-3] ^= 0x55; alias = bytes(b)
    w = lambda n, d: open(os.path.join(out, n), "wb").write(d)
    w("root.der", root.public_bytes(D)); w("devid.der", devid.public_bytes(D)); w("alias.der", alias)
    iak = ik.private_numbers().private_value.to_bytes(32, "big")
    return iak


def case(name, binary, out, app, accepted, expect_rc, expect_code, **kw):
    chainkw = {k: kw.pop(k) for k in list(kw) if k in ("debug", "alias_signer", "corrupt_sig")}
    root_over = kw.pop("root_over", None)
    forge = kw.pop("forge", None)
    d = os.path.join(out, name)
    os.makedirs(d, exist_ok=True)
    iak = make_chain(d, app, **chainkw)
    acc = os.path.join(d, "accepted.json")
    json.dump({"boot-image": accepted}, open(acc, "w"))
    cmd = [binary, "--root", d + "/root.der", "--devid", d + "/devid.der", "--alias", d + "/alias.der",
           "--iak", iak.hex(), "--app", app.hex()]
    if forge:
        cmd += ["--forge", forge.hex()]
    rootfile = root_over or (d + "/root.der")
    logs = []
    a = types.SimpleNamespace(root=rootfile, accepted=acc, port=None, boot_sbl=None, sdk=None,
                              history=os.path.join(d, "nonces.json"), record=kw.get("record"),
                              replay=kw.get("replay"), tamper_meas=kw.get("tamper_meas", False),
                              tamper_challenge=kw.get("tamper_challenge", False),
                              tamper_chain=kw.get("tamper_chain", False), timeout=10.0, boot_wait=10.0,
                              log=os.path.join(d, "link.log"), hook=None, hook_after=None, stats=True,
                              dump=os.path.join(d, "exchange.json"))
    a.link_factory = lambda logf: PipeLink(cmd, logf)
    rc = A.run(a, lambda s: logs.append(s))
    text = "\n".join(logs)
    open(os.path.join(d, "tool.log"), "w").write(text + "\n")
    ok = rc == expect_rc and (expect_code is None or expect_code in text)
    print("%-28s %s (rc=%d, expected %d%s)" % (name, "ok  " if ok else "FAIL", rc, expect_rc,
                                              ", " + expect_code if expect_code else ""))
    if not ok:
        print(text[-1500:])
    return ok


def main():
    binary = sys.argv[1]
    forged = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] != "-" else None
    out = sys.argv[3] if len(sys.argv) > 3 else tempfile.mkdtemp()
    app = hashlib.sha256(b"app image").digest()
    other = hashlib.sha256(b"other app").digest()
    ok = True
    ok &= case("pass", binary, out, app, [app.hex()], 0, "SPDM ATTEST PASS")
    ok &= case("pass_no_accepted_list", binary, out, app, [], 1, "APP_NOT_ACCEPTED")
    ok &= case("app_not_accepted", binary, out, app, [other.hex()], 1, "APP_NOT_ACCEPTED")
    ok &= case("tamper_challenge", binary, out, app, [app.hex()], 1, "SIG_CHALLENGE", tamper_challenge=True)
    ok &= case("tamper_meas", binary, out, app, [app.hex()], 1, "SIG_MEASUREMENTS", tamper_meas=True)
    ok &= case("tamper_chain", binary, out, app, [app.hex()], 1, None, tamper_chain=True)
    ok &= case("debug_flag", binary, out, app, [app.hex()], 1, "DEBUG_OPEN", debug=True)
    ok &= case("alias_signed_by_other", binary, out, app, [app.hex()], 1, "CHAIN_ALIAS_SIG",
               alias_signer=ec.generate_private_key(ec.SECP256R1()))
    ok &= case("alias_corrupt_signature", binary, out, app, [app.hex()], 1, "CHAIN_ALIAS_SIG", corrupt_sig=True)
    # wrong trusted root
    d2 = os.path.join(out, "other_root"); os.makedirs(d2, exist_ok=True)
    rk2 = ec.generate_private_key(ec.SECP256R1())
    open(d2 + "/root.der", "wb").write(P.make_root(rk2).public_bytes(serialization.Encoding.DER))
    ok &= case("wrong_root", binary, out, app, [app.hex()], 1, "ROOT_MISMATCH", root_over=d2 + "/root.der")
    # replay: record from one run, replay into another (fresh nonces)
    rec = os.path.join(out, "rec.json")
    ok &= case("record", binary, out, app, [app.hex()], 0, "SPDM ATTEST PASS", record=rec)
    ok &= case("replay", binary, out, app, [app.hex()], 1, "SIG_MEASUREMENTS", replay=rec)
    if forged:
        ok &= case("forged_block", forged, out, app, [app.hex()], 1, "BLOCK_VS_ALIAS_FWID",
                   forge=hashlib.sha256(b"forged").digest())
    print("spdm_ref: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
