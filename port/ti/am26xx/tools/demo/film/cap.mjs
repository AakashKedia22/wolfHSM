// Footage capture for the film: real GUI driven against the real board.
// usage: node cap.mjs <outdir=src>   (wh_console_web.py running on 127.0.0.1:8765, connected,
//        started with --reset-cmd so the board can be reset for a fresh boot)
// Clips = DevTools screencast frames (4K, timestamped) + a log of element rects.
import { chromium } from "playwright-core";
import fs from "node:fs";
import path from "node:path";

const OUT = process.argv[2];
fs.mkdirSync(OUT, { recursive: true });
const W = 1920, H = 1080;
const b = await chromium.launch({ channel: "chrome", headless: true });
const ctx = await b.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
const p = await ctx.newPage();
const cdp = await ctx.newCDPSession(p);
const now = () => Date.now() / 1000;
const wait = (ms) => p.waitForTimeout(ms);

let clip = null; // {name, frames:[], marks:[]}
cdp.on("Page.screencastFrame", async (f) => {
  if (clip) {
    const file = path.join(OUT, clip.name, String(clip.frames.length).padStart(5, "0") + ".jpg");
    fs.writeFileSync(file, Buffer.from(f.data, "base64"));
    clip.frames.push({ f: path.basename(file), t: f.metadata.timestamp });
  }
  try { await cdp.send("Page.screencastFrameAck", { sessionId: f.sessionId }); } catch {}
});
async function startClip(name) {
  fs.rmSync(path.join(OUT, name), { recursive: true, force: true });
  fs.mkdirSync(path.join(OUT, name), { recursive: true });
  clip = { name, t0: now(), frames: [], marks: [] };
  await cdp.send("Page.startScreencast", { format: "jpeg", quality: 90, maxWidth: W * 2, maxHeight: H * 2, everyNthFrame: 1 });
  await wait(400);
}
async function stopClip() {
  await snap(); await wait(300);
  await cdp.send("Page.stopScreencast");
  const c = clip; clip = null;
  c.frames.sort((a, b) => a.t - b.t);
  const t0 = c.frames[0]?.t ?? c.t0;
  const meta = {
    name: c.name,
    frames: c.frames.map((x) => ({ f: x.f, t: +(x.t - t0).toFixed(3) })),
    marks: c.marks.map((m) => ({ ...m, t: +(m.t - t0).toFixed(3) })),
  };
  fs.writeFileSync(path.join(OUT, c.name + ".json"), JSON.stringify(meta, null, 1));
  console.log(c.name, meta.frames.length, "frames", meta.frames.at(-1)?.t, "s");
}
async function rect(sel) {
  const loc = typeof sel === "string" ? p.locator(sel).first() : sel;
  const bb = await loc.boundingBox();
  return bb ? { x: +bb.x.toFixed(1), y: +bb.y.toFixed(1), w: +bb.width.toFixed(1), h: +bb.height.toFixed(1) } : null;
}
async function mark(name, sel) {
  const r = await rect(sel);
  (clip ? clip.marks : stills.marks).push({ name, t: now(), r });
  if (clip) await snap();
}
// explicit full-resolution frame of the current state (the screencast can miss the last change)
async function snap() {
  const t = now();
  const file = path.join(OUT, clip.name, "s" + String(clip.frames.length).padStart(5, "0") + ".jpg");
  await p.screenshot({ path: file, type: "jpeg", quality: 90 });
  clip.frames.push({ f: path.basename(file), t });
}

// cursor overlay (film style: cyan ring)
async function cursor() {
  await p.addStyleTag({ content: `#fc{position:fixed;z-index:100;width:22px;height:22px;margin:-11px 0 0 -11px;border-radius:50%;
    border:2.5px solid #22d3ee;background:rgba(34,211,238,.18);box-shadow:0 0 12px rgba(34,211,238,.6);pointer-events:none;transition:transform .08s}
    #fc.d{transform:scale(.72);background:rgba(34,211,238,.5)}` });
  await p.evaluate(() => {
    const c = document.createElement("div"); c.id = "fc"; c.style.left = "960px"; c.style.top = "700px"; document.body.appendChild(c);
    addEventListener("mousemove", (e) => { c.style.left = e.clientX + "px"; c.style.top = e.clientY + "px"; });
    addEventListener("mousedown", () => c.classList.add("d")); addEventListener("mouseup", () => c.classList.remove("d"));
    const k = document.createElement("div"); k.style.cssText = "position:fixed;left:0;top:0;width:1px;height:1px;z-index:1;animation:fcpulse 0.5s linear infinite alternate";
    document.body.appendChild(k);
    const st = document.createElement("style"); st.textContent = "@keyframes fcpulse{from{opacity:.01}to{opacity:.02}}"; document.head.appendChild(st);
  });
}
async function moveTo(loc) {
  const bb = await loc.boundingBox();
  await p.mouse.move(bb.x + Math.min(bb.width / 2, 70), bb.y + bb.height / 2, { steps: 16 });
  await wait(120);
}
async function click(sel) {
  const loc = typeof sel === "string" ? p.locator(sel).first() : sel;
  await loc.scrollIntoViewIfNeeded(); await moveTo(loc);
  await p.mouse.down(); await wait(80); await p.mouse.up(); await wait(220);
}
async function typeInto(sel, text, delay = 14) {
  await click(sel); await p.locator(sel).fill(""); await p.locator(sel).pressSequentially(text, { delay }); await wait(150);
}
const cmd = (n) => p.locator(".cmd", { has: p.locator(".cmdname", { hasText: new RegExp(`^${n}$`) }) });
async function run(n) {
  await click(`button:has-text('Run ${n}')`);
  await p.waitForSelector(".result.ok, .result.err, .result.no", { timeout: 60000 });
  await wait(300);
}
const api = (path, body) => p.evaluate(async ([u, bd]) => (await fetch(u, bd ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(bd) } : {})).json(), [path, body]);

const stills = { marks: [] };
async function still(name) {
  await p.screenshot({ path: path.join(OUT, name + ".png") });
  stills[name] = stills.marks; stills.marks = [];
  console.log("still", name);
}

// ---------------------------------------------------------------- capture
// reset first, before any page holds the board
const st = await (await fetch("http://127.0.0.1:8765/api/state")).json();
if (!st.connected) throw new Error("bridge not connected");
const rs = await (await fetch("http://127.0.0.1:8765/api/reset", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cmd: st.resetCmd }) })).json();
console.log("reset:", rs.ready || rs.error);
if (!rs.ready) throw new Error("reset failed");
await p.goto("http://127.0.0.1:8765/");
await p.waitForSelector(".rl2bar"); await wait(1200);
await cursor();
await p.mouse.move(1500, 900);

// stills: overview top (boot) and lower (memory, RL2 cold)
await mark("ovhead", ".ov-head"); await mark("xipline", ".ov-head p"); await mark("topdevice", ".device");
await mark("xipbadge", ".xipbadge"); await mark("bootpanel", ".panel.boot"); await mark("bigtime", ".bigtime");
await mark("timeline", ".timeline"); await mark("stages", ".stages"); await mark("hsmrow", ".stages li:nth-child(3)");
await mark("approw", ".stages li:nth-child(7)"); await mark("bootfacts", ".bootfacts");
await still("ov_top");
await p.locator(".stage").evaluate((e) => e.scrollTo({ top: 99999 }));
await wait(500);
await mark("mempanel", ".ov-grid > .panel:first-child"); await mark("totals", ".totals"); await mark("flashbar", ".usebar:first-child");
await mark("rambar", ".usebar:nth-child(2)"); await mark("regions", ".regions"); await mark("rl2panel", ".ov-grid > .panel:nth-child(2)");
await mark("rl2since", ".rl2bar >> nth=0");
await still("ov_low_cold");

// clip: AES-GCM known answer
await click("button[role=tab]:has-text('Commands')");
await startClip("aes");
await click(cmd("aes-gcm"));
await mark("form", ".composer");
await typeInto("#f-key", "00000000000000000000000000000000", 10);
await typeInto("#f-iv", "000000000000000000000000", 10);
await typeInto("#f-data", "00000000000000000000000000000000", 10);
await mark("fields", ".fields");
await mark("runbtn", "button:has-text('Run aes-gcm')");
await run("aes-gcm");
await mark("result", ".result");
await mark("out", ".fieldtable tr:nth-child(1)");
await mark("tag", ".fieldtable tr:nth-child(2)");
await wait(1500);
await stopClip();

// clip: ECC keys inside the HSM, sign, verify, tamper
await startClip("ecc");
await click(cmd("ecc-gen"));
await mark("gencmd", ".composer");
await run("ecc-gen");
await mark("genresult", ".result");
await mark("keychip", ".keychip");
await wait(900);
await click(cmd("ecc-sign"));
await click("#f-key");
await mark("signform", ".composer");
await click(p.locator(".keychip").first());
await mark("keyfield", "#f-key");
await typeInto("#f-hash", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 3);
await run("ecc-sign");
await mark("sigresult", ".result");
await wait(900);
const sig = (await p.locator(".fieldtable .grp").allTextContents()).join("");
const keyId = await p.locator("#f-key").inputValue();
await click(cmd("ecc-verify"));
await typeInto("#f-key", keyId, 25);
await typeInto("#f-hash", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 2);
await p.locator("#f-sig").fill(sig); await wait(250);
await mark("verifyform", ".composer");
await run("ecc-verify");
await mark("verify_ok", ".result");
await wait(1300);
await typeInto("#f-hash", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae", 2);
await mark("hashfield", "#f-hash");
await run("ecc-verify");
await mark("verify_no", ".result");
await wait(1800);
await stopClip();

// overview reading right before the self-test, so the interval = the self-test
await click("button[role=tab]:has-text('Overview')");
await p.waitForSelector(".rl2bar"); await wait(1500);

// clip: self-test
await click("button[role=tab]:has-text('Self-test')");
await startClip("selftest");
await mark("runbtn", "button:has-text('Run self-test')");
await click("button:has-text('Run self-test')");
await mark("matrix", ".matrix");
await mark("tally", ".tally");
await p.waitForFunction(() => /\d s$/.test(document.querySelector(".tally .time")?.textContent || ""), null, { timeout: 120000 });
await wait(1200);
await mark("tally_done", ".tally");
await mark("matrix_done", ".matrix");
await stopClip();
const tally = await p.evaluate(() => [...document.querySelectorAll(".tally .t")].map((e) => e.textContent.trim()));

// still: overview after the self-test (RL2 warm, interval bar)
await click("button[role=tab]:has-text('Overview')");
await p.waitForSelector(".rl2bar"); await wait(1500);
await p.locator(".stage").evaluate((e) => e.scrollTo({ top: 99999 }));
await p.mouse.move(1880, 1000);
await wait(500);
await mark("rl2panel", ".ov-grid > .panel:nth-child(2)");
await mark("rl2since", ".rl2bar >> nth=0");
await mark("rl2interval", ".rl2bar >> nth=1");
await mark("mempanel", ".ov-grid > .panel:first-child");
await still("ov_low_warm");
const ov = await api("/api/overview?cached");

fs.writeFileSync(path.join(OUT, "stills.json"), JSON.stringify({ ...stills, marks: undefined, tally, overview: ov }, null, 1));
console.log("tally", tally);
await b.close();
