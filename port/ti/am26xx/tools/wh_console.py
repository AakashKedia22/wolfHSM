#!/usr/bin/env python3
# Copyright (C) 2026 wolfSSL Inc.
#
# This file is part of wolfHSM.
#
# wolfHSM is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfHSM is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with wolfHSM.  If not, see <http://www.gnu.org/licenses/>.
"""Host side of the AM263Px wolfHSM UART console (WOLFHSM_TEST=console).

Library (WhConsole, run_all) used by wh_console_web.py, and a CLI:

  wh_console.py -p PORT caps                 list the board's commands
  wh_console.py -p PORT cmd hash sha256 616263
  wh_console.py -p PORT shell                interactive prompt
  wh_console.py -p PORT run-all [--persist]  known-answer test of every feature

Protocol: see mcu/wh_am26xx_console.c. Needs pyserial.
"""

import argparse
import shlex
import subprocess
import sys
import threading
import time

import serial

DEFAULT_TIMEOUT = 15.0
SLOW_TIMEOUT = 60.0  # kr-persist: up to 3 erases of ~5 s each


def crc16(data: bytes) -> int:
    """CRC-16/CCITT-FALSE"""
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


class ConsoleError(Exception):
    pass


class Response:
    def __init__(self, seq, status, fields, raw, caps=None):
        self.seq = seq
        self.status = status  # OK, ERR, READY
        self.fields = fields
        self.raw = raw
        self.caps = caps or []

    @property
    def ok(self):
        return self.status == "OK"

    def __getitem__(self, k):
        return self.fields[k]

    def get(self, k, d=None):
        return self.fields.get(k, d)

    def __repr__(self):
        return self.raw


def parse_line(line: str):
    """'@seq STATUS k=v ... *crc' -> (seq, status, fields, rest) or None"""
    if not line.startswith("@"):
        return None
    star = line.rfind(" *")
    if star < 0 or len(line) - star != 6:
        raise ConsoleError("no crc: " + line)
    body, crc = line[:star], line[star + 2:]
    if int(crc, 16) != crc16(body.encode()):
        raise ConsoleError("crc mismatch: " + line)
    parts = body[1:].split(" ", 2)
    seq, status = int(parts[0]), parts[1]
    rest = parts[2] if len(parts) > 2 else ""
    fields = {}
    if status in ("OK", "ERR", "READY"):
        for tok in rest.split(" "):
            if "=" in tok:
                k, v = tok.split("=", 1)
                fields[k] = v
    return seq, status, fields, rest


class Cap:
    """One command from 'caps': name group flags params help"""

    def __init__(self, rest: str):
        head, _, self.help = rest.partition(" :")
        name, group, flags, params = head.split(" ", 3)
        self.name, self.group, self.flags = name, group, flags
        self.params = []  # (name, type, default or None)
        if params != "-":
            for p in params.split(" "):
                pname, _, ptype = p.partition(":")
                ptype, _, dflt = ptype.partition("=")
                self.params.append((pname, ptype, dflt if _ else None))

    @property
    def persist(self):
        return "p" in self.flags

    @property
    def test_only(self):
        return "t" in self.flags

    @property
    def slow(self):
        return "s" in self.flags


class WhConsole:
    def __init__(self, port, baud=115200, log=None):
        self.ser = serial.Serial(port, baud, timeout=0.1)
        self.seq = 0
        self.log = log or (lambda s: None)
        self.lock = threading.Lock()
        self._buf = b""

    def close(self):
        try:
            self.ser.close()
        except Exception:
            pass

    def _readline(self, deadline):
        while True:
            nl = self._buf.find(b"\n")
            if nl >= 0:
                line, self._buf = self._buf[:nl], self._buf[nl + 1:]
                return line.replace(b"\r", b"").replace(b"\x00", b"").decode(errors="replace")
            if time.time() > deadline:
                return None
            self._buf += self.ser.read(4096)

    def wait_ready(self, timeout=60.0):
        """Wait for '@0 READY' (after a reset). Returns the Response."""
        deadline = time.time() + timeout
        while True:
            line = self._readline(deadline)
            if line is None:
                raise ConsoleError("no READY within %.0f s" % timeout)
            r = None
            try:
                r = parse_line(line)
            except ConsoleError:
                pass
            if r and r[1] == "READY":
                return Response(r[0], r[1], r[2], line)
            if line:
                self.log(line)

    def call(self, cmd, *args, timeout=None):
        """Send one command, return its Response (status OK or ERR)."""
        with self.lock:
            self.seq = self.seq % 60000 + 1
            seq = self.seq
            parts = [str(seq), cmd] + [str(a) if str(a) != "" else "-" for a in args]
            line = " ".join(parts)
            if timeout is None:
                timeout = SLOW_TIMEOUT if cmd in ("kr-persist",) else DEFAULT_TIMEOUT
            self.ser.reset_input_buffer()
            self._buf = b""
            self.ser.write((line + "\n").encode())
            deadline = time.time() + timeout
            caps = []
            while True:
                rl = self._readline(deadline)
                if rl is None:
                    raise ConsoleError("timeout waiting for '%s'" % cmd)
                r = parse_line(rl)
                if r is None:
                    if rl:
                        self.log(rl)
                    continue
                rseq, status, fields, rest = r
                if rseq == 0 and status == "ERR":
                    rseq = seq  # error before the board could read the seq
                if rseq != seq:
                    self.log(rl)
                    continue
                if status == "CAP":
                    caps.append(Cap(rest))
                    continue
                return Response(rseq, status, fields, rl, caps)

    def caps(self):
        r = self.call("caps")
        if not r.ok:
            raise ConsoleError("caps failed: " + r.raw)
        return r.caps


# ---------------------------------------------------------------- run-all ----

ABC = b"abc".hex()
KAT = {
    "sha224": "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "sha384": "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
              "8086072ba1e7cc2358baeca134c825a7",
    "sha512": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
}
AES_K = "2b7e151628aed2a6abf7158809cf4f3c"            # SP 800-38A
AES_P = "6bc1bee22e409f96e93d7e117393172a"
FIPS197_K = "000102030405060708090a0b0c0d0e0f"
FIPS197_P = "00112233445566778899aabbccddeeff"
FIPS197_C = "69c4e0d86a7b0430d8cdb78070b4c55a"


KEY_NOT_AVAILABLE = "-2201"  # WH_SHE_ERC_KEY_NOT_AVAILABLE
SEQUENCE_ERROR = "-2200"     # WH_SHE_ERC_SEQUENCE_ERROR
SHE_TEST_KEY = "0f0e0d0c0b0a09080706050403020100"


def _she_provision(c, slot, made):
    """Test image only: put a test key into an empty SHE slot (0 SECRET_KEY,
    15 PRNG_SEED) so the commands that need it can run. True if added."""
    if slot in made:
        return False
    r = c("she-preprogram", slot, SHE_TEST_KEY)
    if r.ok:
        made.append(slot)
    return r.ok


class Check:
    def __init__(self, group, name, ok, detail=""):
        self.group, self.name, self.ok, self.detail = group, name, ok, detail

    def __str__(self):
        st = {True: "PASS", False: "FAIL", None: "INFO"}[self.ok]
        return "%-4s %-8s %-30s %s" % (st, self.group, self.name, self.detail)


def run_all(con: WhConsole, persist=False, she=True):
    """Generator of Check results covering every console command."""
    cleanup = []

    def c(cmd, *a, **kw):
        return con.call(cmd, *a, **kw)

    def chk(group, name, cond, r=None, detail=""):
        if r is not None and not r.ok:
            return Check(group, name, False, r.raw)
        return Check(group, name, bool(cond), detail)

    # system
    r = c("ping"); yield chk("system", "ping", r.get("pong") == "1", r)
    data = "00112233445566778899aabbccddeeff" * 8
    r = c("echo", data); yield chk("system", "echo 128 B", r.get("data") == data, r)
    r = c("info"); yield chk("system", "comm info", "version" in r.fields, r, r.raw.split(" ", 2)[2][:90])
    r = c("version"); yield chk("system", "version", "wolfhsm" in r.fields, r, "wolfHSM " + r.get("wolfhsm", "?"))
    r = c("uid"); yield chk("system", "device UID", len(r.get("uid", "")) == 128, r)
    r = c("devkey")
    yield chk("system", "devkey status", r.get("flags") == "0x7", r,
              "load_state=%s seq=%s" % (r.get("load_state"), r.get("load_seq")))
    r = c("otp-info"); yield chk("system", "OTP info", int(r.get("rows", "0")) > 0, r, "%s rows" % r.get("rows"))
    r = c("otp-read", 0); yield chk("system", "OTP read row 0", "data" in r.fields, r, r.get("data", ""))
    r = c("swrev-read", 0); yield Check("system", "SW revision 0", True if r.ok else None, r.raw.split(" ", 1)[1][:60])
    reg = [i for i in range(8) if c("customcb", i).get("registered") == "1"]
    yield Check("system", "custom callbacks registered", None, "ids " + (",".join(map(str, reg)) or "none"))
    r = c("kr-status"); yield chk("keyring", "keyring status", "generation" in r.fields, r,
                                  "seq=%s objects=%s" % (r.get("seq"), r.get("objects")))

    # rng, hashes, mac
    r = c("rng", 64); yield chk("crypto", "RNG 64 B", len(r.get("data", "")) == 128 and r.get("data") != "00" * 64, r)
    for alg, dg in KAT.items():
        r = c("hash", alg, ABC); yield chk("crypto", alg.upper() + " KAT", r.get("digest") == dg, r)
    r = c("hmac", "sha256", "4a656665", b"what do ya want for nothing?".hex())
    yield chk("crypto", "HMAC-SHA256 RFC 4231 #2",
              r.get("mac") == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", r)

    # AES
    r = c("aes", "ecb", "enc", FIPS197_K, "-", FIPS197_P); yield chk("aes", "ECB FIPS-197", r.get("out") == FIPS197_C, r)
    r = c("aes", "ecb", "dec", FIPS197_K, "-", FIPS197_C); yield chk("aes", "ECB decrypt", r.get("out") == FIPS197_P, r)
    r = c("aes", "cbc", "enc", AES_K, FIPS197_K, AES_P)
    yield chk("aes", "CBC SP800-38A", r.get("out") == "7649abac8119b246cee98e9b12e9197d", r)
    r = c("aes", "cbc", "dec", AES_K, FIPS197_K, "7649abac8119b246cee98e9b12e9197d")
    yield chk("aes", "CBC decrypt", r.get("out") == AES_P, r)
    r = c("aes", "ctr", "enc", AES_K, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", AES_P)
    yield chk("aes", "CTR SP800-38A", r.get("out") == "874d6191b620e3261bef6864990db6ce", r)
    z16 = "00" * 16
    r = c("aes-gcm", "enc", z16, "00" * 12, "-", z16)
    yield chk("aes", "GCM test case 2",
              r.get("out") == "0388dace60b6a392f328c2b971b2fe78" and r.get("tag") == "ab6e47d42cec13bdf53a67b21257bddf", r)
    r = c("aes-gcm", "dec", z16, "00" * 12, "-", "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf")
    yield chk("aes", "GCM decrypt + tag", r.get("out") == z16, r)
    r = c("aes-gcm", "dec", z16, "00" * 12, "-", "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bdde")
    yield chk("aes", "GCM bad tag rejected", not r.ok, None, r.raw)
    r = c("cmac", AES_K, AES_P); yield chk("aes", "CMAC RFC 4493 #2", r.get("mac") == "070a16b46b4d4144f79bdd9dd04a287c", r)
    r = c("cmac", AES_K, "-"); yield chk("aes", "CMAC RFC 4493 #1 (empty)", r.get("mac") == "bb1d6929e95937287fa37d129b756746", r)

    # KDF
    r = c("hkdf", "sha256", "0b" * 22, "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9", 42)
    yield chk("kdf", "HKDF RFC 5869 #1", r.get("okm") ==
              "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", r)
    r = c("cmac-kdf", "2051af34762ebe556f72a5c6edc7771eb9245fad76f034be",
          "ae8e93c9c991cf896a491a8907df4e4be5186ae496cd340dc19b237821db7b60",
          "a259cae2c4a36b89563cb148c78251343bbfabdc13ca7ac2171c2eb6021f4477fea33b28724da721ee087bffd794a1563754b425a8d09b3e0da5ffed",
          40)
    yield chk("kdf", "CMAC two-step KDF", r.get("out") ==
              "b40c32be012793bafdf778c5f45443f4c97123931763d83a592707bff2d36059502729cab88b2938", r)

    # KDF into the key cache, read back
    r = c("hkdf-cache", "sha256", "0b" * 22, "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9", 42, "derive", "console_hkdf")
    if r.ok:
        r2 = c("key-export", r["id"]); yield chk("kdf", "HKDF into cache", r2.get("key") == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", r2)
        c("key-evict", r["id"])
    else:
        yield chk("kdf", "HKDF into cache", False, r)
    r = c("cmac-kdf-cache", "2051af34762ebe556f72a5c6edc7771eb9245fad76f034be", "ae8e93c9c991cf896a491a8907df4e4be5186ae496cd340dc19b237821db7b60", "a259cae2c4a36b89563cb148c78251343bbfabdc13ca7ac2171c2eb6021f4477fea33b28724da721ee087bffd794a1563754b425a8d09b3e0da5ffed", 40, "derive", "console_ckdf")
    if r.ok:
        r2 = c("key-export", r["id"]); yield chk("kdf", "CMAC KDF into cache", r2.get("key") == "b40c32be012793bafdf778c5f45443f4c97123931763d83a592707bff2d36059502729cab88b2938", r2)
        c("key-evict", r["id"])
    else:
        yield chk("kdf", "CMAC KDF into cache", False, r)

    # key cache: AES with a cached key matches the client key
    r = c("key-cache", "any", "console_aes", AES_K)
    yield chk("keys", "key-cache AES key", "id" in r.fields, r, "id=%s" % r.get("id"))
    if r.ok:
        kid = "id:" + r["id"]
        cleanup.append(("key-evict", r["id"]))
        r2 = c("aes", "cbc", "enc", kid, FIPS197_K, AES_P)
        yield chk("keys", "AES-CBC with cached key", r2.get("out") == "7649abac8119b246cee98e9b12e9197d", r2)
        r2 = c("cmac", kid, AES_P)
        yield chk("keys", "CMAC with cached key", r2.get("mac") == "070a16b46b4d4144f79bdd9dd04a287c", r2)
        r2 = c("key-export", r["id"])
        yield chk("keys", "key-export", r2.get("key") == AES_K and r2.get("label") == "console_aes", r2)
        r2 = c("key-evict", r["id"]); yield chk("keys", "key-evict", r2.ok, r2)
        cleanup.pop()
        r2 = c("key-export", r["id"]); yield chk("keys", "evicted key gone", not r2.ok, None, r2.raw)
    r = c("key-cache", "enc,dec,noexport", "console_ne", AES_K)
    if r.ok:
        r2 = c("key-export", r["id"]); yield chk("keys", "non-exportable refused", not r2.ok, None, r2.raw)
        c("key-evict", r["id"])
    else:
        yield chk("keys", "non-exportable key", False, r)
    r = c("key-random", "any", "console_rnd", 32)
    yield chk("keys", "key-random", "id" in r.fields, r)
    if r.ok:
        r2 = c("key-export", r["id"]); yield chk("keys", "random key 32 B", len(r2.get("key", "")) == 64, r2)
        c("key-evict", r["id"])

    # commit to NVM, reload, erase
    r = c("key-cache", "any", "console_nvm", AES_K)
    if r.ok:
        kid = r["id"]
        r2 = c("key-commit", kid); yield chk("keys", "key-commit", r2.ok, r2)
        c("key-evict", kid)
        r2 = c("key-export", kid); yield chk("keys", "committed key reloads", r2.get("key") == AES_K, r2)
        r2 = c("key-erase", kid); yield chk("keys", "key-erase", r2.ok, r2)
        r2 = c("key-export", kid); yield chk("keys", "erased key gone", not r2.ok, None, r2.raw)
    else:
        yield chk("keys", "key-cache for commit", False, r)
    # revoke a cache-only key (a revoked NVM key can never be erased)
    r = c("key-cache", "any", "console_rev", AES_K)
    if r.ok:
        kid = r["id"]
        r2 = c("key-revoke", kid); yield chk("keys", "key-revoke (cache only)", r2.ok, r2)
        r2 = c("aes", "ecb", "enc", "id:" + kid, "-", FIPS197_P); yield chk("keys", "revoked key unusable", not r2.ok, None, r2.raw)
        c("key-evict", kid)

    # ECC P-256
    r = c("ecc-gen", "sign,verify,derive", "console_ecc")
    yield chk("ecc", "P-256 keygen (cached)", "id" in r.fields and len(r.get("pub", "")) == 130, r)
    if r.ok:
        ida, puba = r["id"], r["pub"]
        h = KAT["sha256"]
        r2 = c("ecc-sign", "id:" + ida, h); yield chk("ecc", "ECDSA sign", "sig" in r2.fields, r2)
        sig = r2.get("sig", "")
        r2 = c("ecc-verify", "id:" + ida, h, sig); yield chk("ecc", "ECDSA verify (key id)", r2.get("valid") == "1", r2)
        r2 = c("ecc-verify", puba, h, sig); yield chk("ecc", "ECDSA verify (public key)", r2.get("valid") == "1", r2)
        bad = ("0" if h[0] != "0" else "1") + h[1:]
        r2 = c("ecc-verify", puba, bad, sig); yield chk("ecc", "ECDSA wrong hash rejected", r2.get("valid") == "0", r2)
        r2 = c("ecc-export", ida); yield chk("ecc", "ecc-export", r2.get("pub") == puba and len(r2.get("priv", "")) == 64, r2)
        r2 = c("ecc-export-pub", ida); yield chk("ecc", "ecc-export-pub", r2.get("pub") == puba and "priv" not in r2.fields, r2)
        r2 = c("ecc-make-pub", "id:" + ida); yield chk("ecc", "ecc-make-pub", r2.get("pub") == puba, r2)
        r2 = c("ecc-check-pub", "id:" + ida, puba); yield chk("ecc", "check-pub accepts own key", r2.get("valid") == "1", r2)
        r2 = c("key-export-pub", ida, "ecc"); yield chk("ecc", "key-export-pub (DER)", len(r2.get("der", "")) > 130, r2)
        r = c("ecc-gen", "derive", "console_ecc2")
        if r.ok:
            idb, pubb = r["id"], r["pub"]
            s1 = c("ecdh", "id:" + ida, pubb); s2 = c("ecdh", "id:" + idb, puba)
            yield chk("ecc", "ECDH both sides equal", s1.ok and s2.ok and s1["secret"] == s2["secret"], s1 if not s1.ok else s2)
            r3 = c("ecdh-cache", "id:" + ida, pubb, "any", "console_ecdh")
            if r3.ok:
                r4 = c("key-export", r3["id"]); yield chk("ecc", "ECDH into cache", r4.get("key") == s2.get("secret"), r4)
                c("key-evict", r3["id"])
            else:
                yield chk("ecc", "ECDH into cache", False, r3)
            r3 = c("ecc-check-pub", "id:" + ida, pubb); yield chk("ecc", "check-pub rejects other key", r3.get("valid") == "0", r3)
            c("key-evict", idb)
        c("key-evict", ida)
    r = c("ecc-gen-export")
    yield chk("ecc", "P-256 keygen (exported)", len(r.get("priv", "")) == 64, r)
    if r.ok:
        r2 = c("ecc-import", r["priv"], r["pub"], "sign", "console_imp")
        yield chk("ecc", "import private key", "id" in r2.fields, r2)
        if r2.ok:
            r3 = c("ecc-sign", "id:" + r2["id"], KAT["sha256"])
            r4 = c("ecc-verify", r["pub"], KAT["sha256"], r3.get("sig", "-"))
            yield chk("ecc", "imported key signs", r4.get("valid") == "1", r3 if not r3.ok else r4)
            c("key-evict", r2["id"])

    # Curve25519
    ra = c("x25519-gen", "derive", "console_x1"); rb = c("x25519-gen", "derive", "console_x2")
    yield chk("ecc", "X25519 keygen x2", ra.ok and rb.ok and len(ra.get("pub", "")) == 64, ra if not ra.ok else rb)
    if ra.ok and rb.ok:
        s1 = c("x25519-shared", "id:" + ra["id"], rb["pub"]); s2 = c("x25519-shared", "id:" + rb["id"], ra["pub"])
        yield chk("ecc", "X25519 both sides equal", s1.ok and s2.ok and s1["secret"] == s2["secret"], s1 if not s1.ok else s2)
    if ra.ok and rb.ok:
        r3 = c("x25519-shared-cache", "id:" + ra["id"], rb["pub"], "any", "console_xs")
        if r3.ok:
            r4 = c("key-export", r3["id"]); yield chk("ecc", "X25519 into cache", r4.get("key") == s2.get("secret"), r4)
            c("key-evict", r3["id"])
        else:
            yield chk("ecc", "X25519 into cache", False, r3)
        r3 = c("x25519-export", ra["id"]); yield chk("ecc", "x25519-export", r3.get("pub") == ra["pub"] and len(r3.get("priv", "")) == 64, r3)
        r3 = c("x25519-export-pub", ra["id"]); yield chk("ecc", "x25519-export-pub", r3.get("pub") == ra["pub"] and "priv" not in r3.fields, r3)
        r3 = c("key-export-pub", ra["id"], "x25519"); yield chk("ecc", "key-export-pub X25519", len(r3.get("der", "")) > 64, r3)
        rx = c("x25519-gen-export"); yield chk("ecc", "X25519 keygen (exported)", len(rx.get("priv", "")) == 64, rx)
        if rx.ok:
            ri = c("x25519-import", rx["priv"], rx["pub"], "derive", "console_ximp")
            yield chk("ecc", "x25519-import", "id" in ri.fields, ri)
            if ri.ok:
                s3 = c("x25519-shared", "id:" + ri["id"], rb["pub"]); s4 = c("x25519-shared", "id:" + rb["id"], rx["pub"])
                yield chk("ecc", "imported X25519 key agrees", s3.ok and s4.ok and s3["secret"] == s4["secret"], s3 if not s3.ok else s4)
                c("key-evict", ri["id"])
    for rr in (ra, rb):
        if rr.ok:
            c("key-evict", rr["id"])

    # key wrap with the device key
    r = c("key-wrap", 7, AES_K, "enc,dec", "console_wrap")
    yield chk("wrap", "key-wrap", len(r.get("blob", "")) > 64, r)
    if r.ok:
        blob = r["blob"]
        r2 = c("key-unwrap", blob); yield chk("wrap", "key-unwrap", r2.get("key") == AES_K and r2.get("label") == "console_wrap", r2)
        r2 = c("key-unwrap-cache", blob); yield chk("wrap", "key-unwrap-cache", "id" in r2.fields, r2)
        if r2.ok:
            r3 = c("aes", "cbc", "enc", "id:" + r2["id"], FIPS197_K, AES_P)
            yield chk("wrap", "unwrapped key works", r3.get("out") == "7649abac8119b246cee98e9b12e9197d", r3)
            c("key-evict", r2["id"])
        t = blob[:40] + ("0" if blob[40] != "0" else "1") + blob[41:]
        r2 = c("key-unwrap", t); yield chk("wrap", "tampered blob rejected", not r2.ok, None, r2.raw)
    r = c("key-cache", "any", "console_wid", AES_K)
    if r.ok:
        r2 = c("key-wrap-id", r["id"]); yield chk("wrap", "key-wrap-id (cached key)", "blob" in r2.fields, r2)
        if r2.ok:
            r3 = c("key-unwrap", r2["blob"]); yield chk("wrap", "wrapped cached key unwraps", r3.get("key") == AES_K, r3)
        c("key-evict", r["id"])
    r = c("data-wrap", data); yield chk("wrap", "data-wrap", "blob" in r.fields, r)
    if r.ok:
        r2 = c("data-unwrap", r["blob"]); yield chk("wrap", "data-unwrap", r2.get("data") == data, r2)

    # NVM objects and counters (RAM NVM; persisted only by kr-persist)
    nid, nlabel, ndata = 0xF1, "console_obj", "deadbeef" * 8
    c("nvm-destroy", nid)
    r = c("nvm-avail"); yield chk("nvm", "nvm-avail", "free_bytes" in r.fields, r,
                                  "free %s B, %s objects" % (r.get("free_bytes"), r.get("free_objects")))
    r = c("nvm-add", nid, nlabel, ndata); yield chk("nvm", "nvm-add", r.ok, r)
    r = c("nvm-list"); yield chk("nvm", "nvm-list has it", str(nid) in r.get("ids", "").split(","), r, "ids=" + r.get("ids", ""))
    r = c("nvm-meta", nid); yield chk("nvm", "nvm-meta", r.get("label") == nlabel and r.get("len") == "32", r)
    r = c("nvm-read", nid); yield chk("nvm", "nvm-read", r.get("data") == ndata, r)
    r = c("nvm-destroy", nid); yield chk("nvm", "nvm-destroy", r.ok, r)
    r = c("nvm-read", nid); yield chk("nvm", "destroyed object gone", not r.ok, None, r.raw)
    cid = 0xF2
    c("ctr-destroy", cid)
    r = c("ctr-init", cid, 5); yield chk("nvm", "counter init 5", r.get("value") == "5", r)
    r = c("ctr-inc", cid); yield chk("nvm", "counter increment", r.get("value") == "6", r)
    r = c("ctr-read", cid); yield chk("nvm", "counter read", r.get("value") == "6", r)
    r = c("ctr-reset", cid); yield chk("nvm", "counter reset", r.get("value") == "0", r)
    r = c("ctr-destroy", cid); yield chk("nvm", "counter destroy", r.ok, r)
    r = c("nvm-destroy"); yield chk("nvm", "NVM compaction", r.ok, r)

    # SHE
    if she:
        she_made = []  # slots provisioned here with test keys, removed at the end
        r = c("she-status"); yield chk("she", "SHE status", "sreg" in r.fields, r, "sreg=" + r.get("sreg", "?"))
        r = c("she-set-uid", "000000000000000000000000000001")
        yield Check("she", "set UID (test image, once/boot)", None, r.raw.split(" ", 1)[1][:60])
        r = c("she-getid", z16); yield chk("she", "CMD_GET_ID", len(r.get("uid", "")) == 30, r)
        # SHE commands need a successful secure boot in this boot; run it only
        # when needed (a repeated secure boot blocks SHE until the next one)
        r = c("she-load-plain", FIPS197_K)
        if r.get("rc") == SEQUENCE_ERROR:
            sb = c("she-secure-boot", "00" * 16)
            yield Check("she", "secure boot", None, "result=" + sb.get("result", sb.raw))
            r = c("she-load-plain", FIPS197_K)
        else:
            yield Check("she", "secure boot", None, "already done in this boot")
        yield chk("she", "load plain RAM key", r.ok, r)
        if r.ok:
            r2 = c("she-enc", "ecb", 14, "-", FIPS197_P); yield chk("she", "RAM key ECB FIPS-197", r2.get("out") == FIPS197_C, r2)
            r2 = c("she-dec", "ecb", 14, "-", FIPS197_C); yield chk("she", "RAM key ECB decrypt", r2.get("out") == FIPS197_P, r2)
            r2 = c("she-enc", "cbc", 14, FIPS197_K, FIPS197_P); yield chk("she", "RAM key CBC", "out" in r2.fields, r2)
            if r2.ok:
                r3 = c("she-dec", "cbc", 14, FIPS197_K, r2["out"]); yield chk("she", "RAM key CBC round trip", r3.get("out") == FIPS197_P, r3)
            r2 = c("she-mac", 14, FIPS197_P); yield chk("she", "RAM key CMAC", "mac" in r2.fields, r2)
            if r2.ok:
                r3 = c("she-mac-verify", 14, FIPS197_P, r2["mac"]); yield chk("she", "CMAC verify", r3.get("valid") == "1", r3)
                r3 = c("she-mac-verify", 14, FIPS197_C, r2["mac"]); yield chk("she", "CMAC wrong data rejected", r3.get("valid") == "0", r3)
            r2 = c("she-export-ram")
            if r2.get("rc") == KEY_NOT_AVAILABLE and _she_provision(c, 0, she_made):
                r2 = c("she-export-ram")
            yield chk("she", "export RAM key (M1-M5)", len(r2.get("m2", "")) == 64, r2)
            if r2.ok:
                r3 = c("she-load-key", r2["m1"], r2["m2"], r2["m3"])
                yield chk("she", "CMD_LOAD_KEY (M1-M3 -> M4 M5)", r3.get("m4") == r2["m4"] and r3.get("m5") == r2["m5"], r3)
        r = c("she-init-rnd")
        if r.get("rc") == SEQUENCE_ERROR and int(c("she-status").get("sreg", "0"), 16) & 0x20:
            yield Check("she", "CMD_INIT_RNG", None, "already initialized in this boot")
            r = c("ping")  # continue with CMD_RND
        elif r.get("rc") == KEY_NOT_AVAILABLE and _she_provision(c, 0, she_made) | _she_provision(c, 15, she_made):
            r = c("she-init-rnd")
        if r.get("pong") is None:
            yield chk("she", "CMD_INIT_RNG", r.ok, r)
        if r.ok:
            r2 = c("she-rnd"); yield chk("she", "CMD_RND", len(r2.get("rnd", "")) == 32, r2)
            r2 = c("she-extend-seed", "11" * 16)
            if r2.get("rc") == KEY_NOT_AVAILABLE and _she_provision(c, 15, she_made):
                r2 = c("she-extend-seed", "11" * 16)
            yield chk("she", "CMD_EXTEND_SEED", r2.ok, r2)
        for slot in she_made:
            r2 = c("she-destroy", slot)
            yield chk("she", "remove test key slot %d" % slot, r2.ok, r2)

    for cmd, arg in cleanup:
        c(cmd, arg)

    if persist:
        r = c("kr-persist", 1); yield chk("keyring", "persist to OSPI", r.get("written") == "1", r,
                                          "seq=%s %s ms" % (r.get("seq"), r.get("ms")))


# -------------------------------------------------------------------- CLI ----

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-p", "--port", required=True, help="board UART, e.g. /dev/cu.usbmodemXXXX1")
    ap.add_argument("-b", "--baud", type=int, default=115200)
    ap.add_argument("--reset-cmd", help="shell command that resets the board; then wait for READY")
    ap.add_argument("-v", "--verbose", action="store_true", help="print board log lines")
    sub = ap.add_subparsers(dest="op", required=True)
    sub.add_parser("caps")
    p = sub.add_parser("cmd"); p.add_argument("args", nargs="+")
    sub.add_parser("shell")
    p = sub.add_parser("run-all")
    p.add_argument("--persist", action="store_true", help="also write the keyring to OSPI")
    p.add_argument("--no-she", action="store_true")
    a = ap.parse_args()

    con = WhConsole(a.port, a.baud, log=(lambda s: print("  | " + s)) if a.verbose else None)
    try:
        if a.reset_cmd:
            subprocess.run(a.reset_cmd, shell=True, check=False, capture_output=True)
            r = con.wait_ready()
            print(r.raw)
        if a.op == "caps":
            for cap in con.caps():
                params = " ".join("<%s%s>" % (n, "=" + d if d is not None else "") for n, t, d in cap.params)
                print("%-8s %-17s %-3s %s\n%30s %s" % (cap.group, cap.name, cap.flags, params, "", cap.help))
        elif a.op == "cmd":
            r = con.call(a.args[0], *a.args[1:])
            print(r.raw)
            return 0 if r.ok else 1
        elif a.op == "shell":
            print("wolfHSM console, 'caps' lists commands, Ctrl-D quits")
            while True:
                try:
                    line = input("whsm> ").strip()
                except EOFError:
                    break
                if line:
                    toks = shlex.split(line)
                    try:
                        print(con.call(toks[0], *toks[1:]).raw)
                    except ConsoleError as e:
                        print("error:", e)
        elif a.op == "run-all":
            t0 = time.time()
            res = []
            for chk in run_all(con, persist=a.persist, she=not a.no_she):
                print(chk)
                res.append(chk)
            npass = sum(1 for r in res if r.ok is True)
            nfail = sum(1 for r in res if r.ok is False)
            print("%d passed, %d failed, %d info, %.1f s" % (npass, nfail, len(res) - npass - nfail, time.time() - t0))
            return 1 if nfail else 0
    finally:
        con.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
