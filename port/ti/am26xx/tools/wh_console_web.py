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
"""Local web bridge for the wolfHSM console (React UI in web/).

  python3 wh_console_web.py [--port-uart /dev/cu.usbmodemXXXX1]
                            [--reset-cmd "<shell command that resets the board>"]
                            [--http 8765] [--no-browser]

Serves web/dist and a small JSON API on 127.0.0.1 only; talks to the board
with wh_console.WhConsole. Python standard library plus pyserial.
"""

import argparse
import json
import os
import queue
import re
import subprocess
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import serial.tools.list_ports

from wh_console import ConsoleError, WhConsole, run_all

HERE = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(HERE, "web", "dist")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css",
         ".svg": "image/svg+xml", ".woff2": "font/woff2", ".woff": "font/woff", ".json": "application/json",
         ".png": "image/png", ".ico": "image/x-icon"}


BOOT_CACHE = os.path.expanduser("~/.cache/wolfhsm-console/boot.json")
KPI = re.compile(r"KPI_DATA: \[BOOTLOADER[_ ]PROFILE\]\s*(.+?)\s*:\s*(.*?)\s*$")
# SBL stages in the order they run, as the SBL names them
STAGES = ["System_init", "Drivers_open", "LoadHsmRtFw", "Board_driversOpen", "CPU load", "SBL End"]


def parse_boot(lines, ready_line):
    """SBL KPI lines + the console READY line -> boot timeline"""
    kv, stages = {}, []
    for ln in lines:
        m = KPI.search(ln)
        if not m:
            continue
        name, val = m.group(1).strip(), m.group(2).strip()
        us = re.fullmatch(r"(\d+)\s*us", val)
        if us and name in STAGES:
            stages.append({"name": name, "us": int(us.group(1))})
        elif us and name.startswith("SBL Total"):
            kv["sblTotalUs"] = int(us.group(1))
        elif val:
            kv[name] = val
    app = re.search(r"app_us=(\d+)", ready_line or "")
    if not stages:
        return None
    sbl = kv.get("sblTotalUs", sum(s["us"] for s in stages))
    app_us = int(app.group(1)) if app else None
    return {
        "stages": stages,
        "sblTotalUs": sbl,
        "appUs": app_us,
        "totalUs": sbl + (app_us or 0),
        "media": kv.get("Boot Media", ""),
        "mediaClock": kv.get("Boot Media Clock", ""),
        "imageSize": kv.get("Boot Image Size", ""),
        "cpuClock": kv.get("CPU Clock", ""),
        "measuredAt": time.time(),
    }


def parse_map(path):
    """MEMORY CONFIGURATION of a TI linker map -> regions, plus section sizes"""
    if not path or not os.path.isfile(path):
        return None
    txt = open(path, errors="ignore").read()
    m = re.search(r"MEMORY CONFIGURATION(.*?)SEGMENT ALLOCATION MAP", txt, re.S)
    regions = []
    for ln in (m.group(1).splitlines() if m else []):
        f = ln.split()
        if len(f) >= 5 and re.fullmatch(r"[0-9a-fA-F]{8}", f[1] or ""):
            regions.append({"name": f[0], "origin": int(f[1], 16), "length": int(f[2], 16),
                            "used": int(f[3], 16)})
    sections = {}
    for name in ("text", "rodata", "data", "bss", "sysmem", "stack"):
        s = re.search(r"^\.%s\s+0\s+([0-9a-f]{8})\s+([0-9a-f]{8})" % name, txt, re.M)
        if s:
            sections[name] = {"addr": int(s.group(1), 16), "size": int(s.group(2), 16)}
    probe = re.search(r"^\s+([0-9a-f]{8})\s+[0-9a-f]{8}\s+wh_am26xx_console\.obj \(\.text\._CmdMemInfo\)", txt, re.M)
    return {"path": path, "mtime": os.path.getmtime(path), "regions": regions, "sections": sections,
            "probe": int(probe.group(1), 16) if probe else None}


class Bridge:
    def __init__(self, reset_cmd, map_path=None):
        self.map_path = map_path
        self.capture = None       # boot log lines while a reset runs
        self.rl2_prev = None      # last RL2 counters, for the interval rate
        self.meminfo = {}
        try:
            self.boot = json.load(open(BOOT_CACHE))
        except Exception:
            self.boot = None
        self.con = None
        self.port = None
        self.caps = []
        self.info = {}
        self.reset_cmd = reset_cmd or os.environ.get("WH_RESET_CMD", "")
        self.busy = None          # name of the running job, or None
        self.lock = threading.Lock()
        self.clients = []         # SSE queues
        self.backlog = []         # last log lines for new clients

    # ---- events
    def emit(self, kind, data):
        ev = {"type": kind, "t": time.time(), **data}
        if kind == "log":
            self.backlog = (self.backlog + [ev])[-300:]
        for q in list(self.clients):
            q.put(ev)

    def log(self, line, src="board"):
        if self.capture is not None and src == "board":
            self.capture.append(line)
        self.emit("log", {"line": line, "src": src})

    # ---- board
    @staticmethod
    def ports():
        out = []
        xds = sorted(p.device for p in serial.tools.list_ports.comports() if "XDS110" in (p.description or ""))
        boards = {}
        for d in xds:
            boards.setdefault(d[:-1], []).append(d)
        uarts = {sorted(v)[0] for v in boards.values()}
        for p in serial.tools.list_ports.comports():
            if p.device.startswith("/dev/cu.") or os.name == "nt":
                out.append({"device": p.device, "description": p.description or "",
                            "boardUart": p.device in uarts})
        return sorted(out, key=lambda x: (not x["boardUart"], x["device"]))

    def state(self):
        return {"connected": self.con is not None, "port": self.port, "busy": self.busy,
                "info": self.info, "resetCmd": self.reset_cmd,
                "caps": [{"name": c.name, "group": c.group, "flags": c.flags, "help": c.help,
                          "params": [{"name": n, "type": t, "default": d} for n, t, d in c.params]}
                         for c in self.caps]}

    def _load(self):
        self.caps = self.con.caps()
        r = self.con.call("info")
        self.info = dict(r.fields) if r.ok else {}
        rr = self.con.call("meminfo")
        if rr.ok:
            self.info["xip"] = rr.fields.get("xip", "0")
            self.info["text"] = rr.fields.get("text", "")
        for cmd, key in (("version", "wolfhsm"), ("kr-status", "seq"), ("uid", "uid")):
            rr = self.con.call(cmd)
            if rr.ok and key in rr.fields:
                self.info[{"wolfhsm": "wolfhsm", "seq": "keyringSeq", "uid": "uid"}[key]] = rr.fields[key]

    def connect(self, port):
        self.disconnect()
        self.con = WhConsole(port, log=self.log)
        self.port = port
        try:
            self._load()
        except Exception:
            self.disconnect()
            raise
        self.emit("state", {})

    def disconnect(self):
        if self.con:
            self.con.close()
        self.con, self.port, self.caps, self.info = None, None, [], {}
        self.emit("state", {})

    def job(self, name, fn):
        with self.lock:
            if self.busy:
                raise RuntimeError("busy: %s is running" % self.busy)
            if self.con is None:
                raise RuntimeError("not connected")
            self.busy = name
        self.emit("state", {})
        try:
            return fn()
        finally:
            self.busy = None
            self.emit("state", {})

    def call(self, cmd, args):
        def f():
            t0 = time.time()
            r = self.con.call(cmd, *args)
            ms = round((time.time() - t0) * 1000)
            self.log(("> " + " ".join([cmd] + list(args)))[:400], "host")
            self.log(r.raw[:400], "reply")
            if cmd in ("kr-persist", "key-commit", "key-erase", "nvm-destroy") and r.ok:
                rr = self.con.call("kr-status")
                if rr.ok:
                    self.info["keyringSeq"] = rr.fields.get("seq")
            return {"status": r.status, "fields": r.fields, "raw": r.raw, "ms": ms}
        return self.job(cmd, f)

    def reset(self, cmd):
        cmd = cmd or self.reset_cmd
        if not cmd:
            raise RuntimeError("no reset command set")
        self.reset_cmd = cmd

        def f():
            self.log("reset: " + cmd, "host")
            self.capture = []
            try:
                subprocess.run(cmd, shell=True, capture_output=True)
                r = self.con.wait_ready(timeout=60)
            finally:
                lines, self.capture = self.capture, None
            self.log(r.raw, "reply")
            boot = parse_boot(lines, r.raw)
            if boot:
                self.boot = boot
                try:
                    os.makedirs(os.path.dirname(BOOT_CACHE), exist_ok=True)
                    json.dump(boot, open(BOOT_CACHE, "w"))
                except OSError:
                    pass
            self.rl2_prev = None
            self._load()
            mi = self.con.call("meminfo")
            if mi.ok:
                self.meminfo = dict(mi.fields)
                if mi.fields.get("rl2") == "1":
                    self.rl2_prev = (int(mi.fields["rl2_hits"]), int(mi.fields["rl2_miss"]))
            return {"ready": r.raw, "boot": self.boot}
        return self.job("reset", f)

    def overview(self, refresh=True):
        """boot timeline, R5F memory use from the map, RL2 counters"""
        if refresh and self.con and not self.busy:
            try:
                r = self.job("meminfo", lambda: self.con.call("meminfo"))
                if r.ok:
                    f = dict(r.fields)
                    if f.get("rl2") == "1":
                        h, m = int(f["rl2_hits"]), int(f["rl2_miss"])
                        if self.rl2_prev and h >= self.rl2_prev[0] and m >= self.rl2_prev[1]:
                            f["rl2_dhits"], f["rl2_dmiss"] = str(h - self.rl2_prev[0]), str(m - self.rl2_prev[1])
                        self.rl2_prev = (h, m)
                    self.meminfo = f
            except Exception as e:
                self.log("overview: %s" % e, "host")
        mp = parse_map(self.map_path)
        match = None
        if mp and mp["probe"] and self.meminfo.get("text"):
            match = mp["probe"] == int(self.meminfo["text"], 16)
        return {"boot": self.boot, "map": mp, "mapMatches": match, "meminfo": self.meminfo}

    def start_runall(self, she, persist):
        def f():
            n = {"pass": 0, "fail": 0, "info": 0}
            t0 = time.time()
            self.emit("runall", {"phase": "start"})
            try:
                for i, chk in enumerate(run_all(self.con, persist=persist, she=she)):
                    st = {True: "pass", False: "fail", None: "info"}[chk.ok]
                    n[st] += 1
                    self.emit("runall", {"phase": "check", "i": i, "group": chk.group, "name": chk.name,
                                         "status": st, "detail": chk.detail})
            except Exception as e:
                self.emit("runall", {"phase": "error", "error": str(e)})
            self.emit("runall", {"phase": "done", "counts": n, "seconds": round(time.time() - t0, 1)})

        with self.lock:
            if self.busy:
                raise RuntimeError("busy: %s is running" % self.busy)
            if self.con is None:
                raise RuntimeError("not connected")
            self.busy = "run all"
        self.emit("state", {})

        def run():
            try:
                f()
            finally:
                self.busy = None
                self.emit("state", {})
        threading.Thread(target=run, daemon=True).start()


def make_handler(bridge):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/api/state":
                return self._json(200, bridge.state())
            if path == "/api/ports":
                return self._json(200, bridge.ports())
            if path == "/api/overview":
                try:
                    return self._json(200, bridge.overview("cached" not in self.path))
                except Exception as e:
                    return self._json(500, {"error": repr(e)})
            if path == "/api/events":
                return self._events()
            return self._static(path)

        def do_POST(self):
            path = self.path.split("?")[0]
            # only same-origin requests: refuse cross-site form posts
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._json(415, {"error": "JSON only"})
            try:
                b = self._body()
                if path == "/api/connect":
                    bridge.connect(b["port"])
                    return self._json(200, bridge.state())
                if path == "/api/disconnect":
                    bridge.disconnect()
                    return self._json(200, bridge.state())
                if path == "/api/call":
                    return self._json(200, bridge.call(b["cmd"], [str(a) for a in b.get("args", [])]))
                if path == "/api/reset":
                    return self._json(200, bridge.reset(b.get("cmd", "")))
                if path == "/api/runall":
                    bridge.start_runall(bool(b.get("she", True)), bool(b.get("persist", False)))
                    return self._json(200, {"started": True})
            except (ConsoleError, RuntimeError, KeyError, OSError) as e:
                return self._json(409, {"error": str(e)})
            except Exception as e:
                return self._json(500, {"error": repr(e)})
            return self._json(404, {"error": "unknown endpoint"})

        def _events(self):
            q = queue.Queue()
            bridge.clients.append(q)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                for ev in bridge.backlog:
                    self.wfile.write(b"data: " + json.dumps(ev).encode() + b"\n\n")
                self.wfile.flush()
                while True:
                    try:
                        ev = q.get(timeout=15)
                        self.wfile.write(b"data: " + json.dumps(ev).encode() + b"\n\n")
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                bridge.clients.remove(q)

        def _static(self, path):
            if path == "/":
                path = "/index.html"
            f = os.path.normpath(os.path.join(DIST, path.lstrip("/")))
            if not f.startswith(DIST) or not os.path.isfile(f):
                f = os.path.join(DIST, "index.html")
            if not os.path.isfile(f):
                return self._json(500, {"error": "web/dist missing: run 'npm install && npm run build' in web/"})
            with open(f, "rb") as fh:
                body = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", TYPES.get(os.path.splitext(f)[1], "application/octet-stream"))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return H


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port-uart", help="connect to this board UART at start")
    ap.add_argument("--reset-cmd", help="shell command that resets the board")
    ap.add_argument("--map", help="linker map of the flashed image (R5F memory use)")
    ap.add_argument("--http", type=int, default=8765, help="local HTTP port (default 8765)")
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    bridge = Bridge(a.reset_cmd, a.map)
    if a.port_uart:
        try:
            bridge.connect(a.port_uart)
        except Exception as e:
            print("connect failed:", e)
    srv = ThreadingHTTPServer(("127.0.0.1", a.http), make_handler(bridge))
    srv.daemon_threads = True
    url = "http://127.0.0.1:%d/" % a.http
    print("wolfHSM console on", url, "(Ctrl-C to stop)")
    if not a.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        bridge.disconnect()


if __name__ == "__main__":
    main()
