#!/usr/bin/env python3
"""UART link and board boot helpers shared by spdm_attest.py and the P6 bench
scripts (DICE-P6-SPEC.md 7).

  Link         raw UART port, line reader, logs every line with a time stamp
  boot_board   POR over the TA port + XMODEM send of the wolfBoot image
               (UART boot, mode 0001), retrying a hung send up to 5 times;
               returns an open Link
  Link.expect  read lines until a regex matches (or timeout)

No crypto here, so nothing in this file can leak a key.
"""
import os
import re
import select
import signal
import subprocess
import sys
import termios
import time

TA = os.path.expanduser("~/.claude/skills/ta-port/scripts/ta.py")
SDK = os.environ.get("AM263PX_SDK", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "..",
    "mcu_plus_sdk_am263px"))
PORT = os.environ.get("AM263PX_UART", "/dev/cu.usbmodemS26E00161")


class Link:
    def __init__(self, port=PORT, logf=None):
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
        self.lines = []

    def close(self):
        os.close(self.fd)

    def _log(self, line):
        self.lines.append(line)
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

    def expect(self, pattern, timeout=30):
        """Read lines until one matches the regex; returns the match, or None
        on timeout. Every line read is logged."""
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

    def write(self, data, delay=0.0004):
        for i in range(0, len(data), 16):
            os.write(self.fd, data[i:i + 16])
            time.sleep(delay * 16)

    def send_line(self, text):
        self._log(">> " + (text if len(text) < 160 else text[:150] + "...(%d chars)" % len(text)))
        self.write((text + "\n").encode())

    def drain(self, secs=0.3):
        while self.readline(secs) is not None:
            pass


class Hang(Exception):
    pass


def _alarm(sig, frm):
    raise Hang("xmodem send hung")


def por():
    subprocess.run([sys.executable, TA, "por"], capture_output=True, timeout=30)
    time.sleep(3)


def boot_board(sbl, port=PORT, logf=None, log=print, sdk=SDK, tries=5):
    """POR + XMODEM send of the wolfBoot image, retrying a hung send. Returns
    an open Link (listening from the end of the transfer on)."""
    sys.path.insert(0, os.path.join(sdk, "tools", "boot"))
    import uart_bootloader as u
    for attempt in range(1, tries + 1):
        por()
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(100)
        try:
            st, t = u.xmodem_send_receive_file(sbl, port, get_response=False)
        except Exception as e:
            log("retry %d (send failed: %r)" % (attempt, e))
            continue
        finally:
            signal.alarm(0)
        log("sent %s: %s %s" % (os.path.basename(sbl), st, t))
        return Link(port, logf)
    raise RuntimeError("XMODEM send failed %d times" % tries)
