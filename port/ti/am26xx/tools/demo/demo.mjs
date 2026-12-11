// Scripted walkthrough of the wolfHSM console, recorded from Chrome's screencast.
// usage: node demo.mjs <outdir>   -> <outdir>/frames/*.jpg + <outdir>/frames.txt (ffmpeg concat list)
import { chromium } from "playwright-core";
import fs from "node:fs";
import path from "node:path";

const out = process.argv[2];
const framesDir = path.join(out, "frames");
fs.rmSync(framesDir, { recursive: true, force: true });
fs.mkdirSync(framesDir, { recursive: true });

const W = 1440, H = 900;
const b = await chromium.launch({ channel: "chrome", headless: true });
const ctx = await b.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 1 });
const p = await ctx.newPage();

// ---- screencast capture
const frames = [];
const cdp = await ctx.newCDPSession(p);
cdp.on("Page.screencastFrame", async (f) => {
  const file = path.join(framesDir, String(frames.length).padStart(6, "0") + ".jpg");
  fs.writeFileSync(file, Buffer.from(f.data, "base64"));
  frames.push({ file, t: f.metadata.timestamp });
  try { await cdp.send("Page.screencastFrameAck", { sessionId: f.sessionId }); } catch {}
});

await p.goto("http://127.0.0.1:8765/");
await p.waitForSelector(".cmdlist");

// ---- overlay: caption bar and a visible cursor
await p.addStyleTag({ content: `
  #demo-cap { position: fixed; left: 50%; bottom: 58px; transform: translateX(-50%); z-index: 99;
    max-width: 980px; padding: 12px 20px; border-radius: 8px; background: rgba(24,33,43,.92); color: #fff;
    font: 500 17px/1.45 "Instrument Sans", system-ui, sans-serif; box-shadow: 0 6px 24px rgba(0,0,0,.25);
    transition: opacity .25s; text-align: left; }
  #demo-cap b { color: #ff8a9b; font-weight: 600; }
  #demo-cur { position: fixed; z-index: 100; width: 18px; height: 18px; margin: -9px 0 0 -9px; border-radius: 50%;
    background: rgba(200,16,46,.35); border: 2px solid #c8102e; pointer-events: none; transition: transform .08s; }
  #demo-cur.down { transform: scale(.7); background: rgba(200,16,46,.7); }
  #demo-title { position: fixed; inset: 0; z-index: 98; display: grid; place-items: center; background: #eef1f4;
    font-family: "Instrument Sans", system-ui, sans-serif; transition: opacity .6s; }
  #demo-title h1 { font-size: 46px; font-weight: 500; letter-spacing: -.02em; margin: 0 0 10px; color: #18212b; }
  #demo-title p { font-size: 20px; color: #5a6878; margin: 0; }
  #demo-title .mk { width: 54px; height: 54px; border-radius: 12px; background: #c8102e; margin: 0 auto 26px;
    box-shadow: inset 0 0 0 12px #c8102e, inset 0 0 0 16px #fff; }
`});
await p.evaluate(() => {
  const c = document.createElement("div"); c.id = "demo-cur"; c.style.left = "720px"; c.style.top = "450px"; document.body.appendChild(c);
  window.addEventListener("mousemove", (e) => { c.style.left = e.clientX + "px"; c.style.top = e.clientY + "px"; });
  window.addEventListener("mousedown", () => c.classList.add("down"));
  window.addEventListener("mouseup", () => c.classList.remove("down"));
});

const wait = (ms) => p.waitForTimeout(ms);
async function caption(html, ms = 0) {
  await p.evaluate((h) => {
    let d = document.getElementById("demo-cap");
    if (!d) { d = document.createElement("div"); d.id = "demo-cap"; document.body.appendChild(d); }
    d.style.opacity = h ? "1" : "0"; if (h) d.innerHTML = h;
  }, html);
  if (ms) await wait(ms);
}
let mx = 720, my = 450;
async function moveTo(loc) {
  const bb = await loc.boundingBox();
  const x = bb.x + Math.min(bb.width / 2, 60), y = bb.y + bb.height / 2;
  await p.mouse.move(x, y, { steps: 18 });
  mx = x; my = y;
  await wait(150);
}
async function click(loc) {
  loc = typeof loc === "string" ? p.locator(loc).first() : loc;
  await loc.scrollIntoViewIfNeeded();
  await moveTo(loc);
  await p.mouse.down(); await wait(90); await p.mouse.up();
  await wait(250);
}
async function typeInto(sel, text, delay = 28) {
  await click(sel);
  await p.locator(sel).fill("");
  await p.locator(sel).pressSequentially(text, { delay });
  await wait(250);
}
const cmd = (name) => p.locator(".cmd", { has: p.locator(".cmdname", { hasText: new RegExp(`^${name}$`) }) });
async function run(name) {
  await click(`button:has-text('Run ${name}')`);
  await p.waitForSelector(".result.ok, .result.err, .result.no", { timeout: 60000 });
  await wait(400);
}

await cdp.send("Page.startScreencast", { format: "jpeg", quality: 88, maxWidth: W, maxHeight: H, everyNthFrame: 1 });

// ---- 0. title
await p.evaluate(() => {
  const t = document.createElement("div"); t.id = "demo-title";
  t.innerHTML = '<div style="text-align:center"><div class="mk"></div><h1>wolfHSM console</h1><p>Every HSM feature of the AM263Px LaunchPad, from the browser</p></div>';
  document.body.appendChild(t);
});
await wait(3200);
await p.evaluate(() => { const t = document.getElementById("demo-title"); t.style.opacity = "0"; setTimeout(() => t.remove(), 700); });
await wait(900);

// ---- 1. the connected board
await caption("The console is connected to the LaunchPad over its UART. The top bar reads the board: wolfHSM version, keyring sequence, device UID, and <b>where the code runs</b>.");
await moveTo(p.locator(".device"));
await wait(3500);
await moveTo(p.locator(".xipbadge"));
await caption("<b>XIP</b>: the firmware executes in place from the OSPI flash, at address <b>0x6011 1F0C</b> in the flash window.", 4000);

// ---- 2. meminfo: load addresses
await caption("<b>meminfo</b> asks the running image where it lives.");
await click(cmd("meminfo"));
await run("meminfo");
await caption("Code and constants are in the <b>OSPI flash at 0x6010 0000 and up</b>, read through the CPU cache. Data and stack are in on-chip RAM.", 5200);
await p.locator(".rl2").scrollIntoViewIfNeeded();
await moveTo(p.locator(".rl2"));
await caption("The <b>RL2 cache</b> keeps hot flash lines in a 128 KB RAM bank: most fetches never reach the flash.", 4500);
await p.locator(".stage").evaluate((e) => e.scrollTo({ top: 0, behavior: "smooth" }));
await wait(600);

// ---- 3. hash with text input
await caption("Forms come from the board's own command list. <b>hash</b>: pick SHA-256, switch the field to text, type <b>abc</b>.");
await click(cmd("hash"));
await click("button[role=radio]:has-text('sha256')");
await click(".field:has(#f-data) .toggle");
await typeInto("#f-data", "abc", 120);
await run("hash");
await caption("The digest comes back in 8-digit groups, ready to copy: <b>ba7816bf…</b>, the FIPS 180-2 answer.", 4200);

// ---- 4. AES-GCM
await caption("<b>AES-GCM</b> on the HSM's AES engine, with the published GCM test vector.");
await click(cmd("aes-gcm"));
await typeInto("#f-key", "00000000000000000000000000000000", 8);
await typeInto("#f-iv", "000000000000000000000000", 8);
await typeInto("#f-data", "00000000000000000000000000000000", 8);
await run("aes-gcm");
await caption("Ciphertext <b>0388dace…</b> and tag <b>ab6e47d4…</b>: both match the test vector.", 4200);

// ---- 5. ECC with session keys
await caption("Keys live inside the HSM. <b>ecc-gen</b> makes a P-256 key pair in its key cache.");
await click(cmd("ecc-gen"));
await run("ecc-gen");
await moveTo(p.locator(".keychip").first());
await caption("The new key appears under <b>Keys from this session</b>. Its private half never leaves the HSM.", 3800);
await click(cmd("ecc-sign"));
await click("#f-key");
await caption("Select the key to put its ID into the form.");
await click(p.locator(".keychip").first());
await typeInto("#f-hash", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 6);
await run("ecc-sign");
await caption("The HSM signs with the key it holds: a 71-byte ECDSA signature.", 3500);
const sig = await p.locator(".fieldtable .grp").allTextContents().then((g) => g.join(""));
const keyId = await p.locator("#f-key").inputValue();

await click(cmd("ecc-verify"));
await typeInto("#f-key", keyId, 40);
await typeInto("#f-hash", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 4);
await p.locator("#f-sig").fill(sig); await wait(300);
await run("ecc-verify");
await caption("Verified: <b>valid yes</b>.", 2600);
await caption("Now change one bit of the hash and verify again.");
await typeInto("#f-hash", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae", 4);
await run("ecc-verify");
await caption("Rejected. A check that answers no is shown in amber, not as a plain success.", 4000);

// ---- 6. errors in plain words
await caption("Errors explain themselves. Export a key that does not exist:");
await click(cmd("key-export"));
await typeInto("#f-id", "999", 90);
await run("key-export");
await caption("<b>no object or key with that ID</b>, with the wolfHSM code alongside.", 3800);

// ---- 7. stored state needs a second click
await caption("Commands that change stored HSM state are marked with a red ring and need a second click.");
await click(cmd("key-commit"));
await typeInto("#f-id", "1", 90);
await click("button:has-text('Run key-commit')");
await wait(2400);
await click("button.link:has-text('Cancel')");
await caption("", 400);

// ---- 8. self-test
await caption("<b>Self-test</b> runs every feature against published vectors or round trips, then cleans up.");
await click("button[role=tab]:has-text('Self-test')");
await click("button:has-text('Run self-test')");
await caption("Each check lights a cell, one row per feature, while the board works through about 110 checks.");
await p.waitForFunction(() => /\d s$/.test(document.querySelector(".tally .time")?.textContent || ""), null, { timeout: 120000 });
await wait(800);
const tally = await p.evaluate(() => {
  const n = (c) => document.querySelector(`.tally .${c} b`)?.textContent ?? "?";
  return { pass: n("pass"), fail: n("fail"), info: n("info"), time: document.querySelector(".tally .time")?.textContent ?? "" };
});
await caption(`<b>${tally.pass} passed, ${tally.fail} failed</b> in ${tally.time}, all executing in place from flash.`, 4200);
await moveTo(p.locator(".notable"));
await caption("The amber cells are informational: things that depend on this board's provisioning, explained underneath.", 4200);

// ---- 9. RL2 after the workout
await click("button[role=tab]:has-text('Commands')");
await click(cmd("meminfo"));
await run("meminfo");
await p.locator(".rl2").scrollIntoViewIfNeeded();
await moveTo(p.locator(".rl2"));
await caption("After the self-test, RL2 has served tens of thousands of fetches from RAM: the flash is only read on a miss.", 5000);

// ---- 10. log
await click(".logtoggle");
await caption("The UART log shows every line exchanged with the board.", 3800);
await caption("", 300);

// ---- end
await p.evaluate(() => {
  const t = document.createElement("div"); t.id = "demo-title"; t.style.opacity = "0";
  t.innerHTML = '<div style="text-align:center"><div class="mk"></div><h1>wolfHSM console</h1><p>84 commands, executing in place from OSPI flash with the RL2 cache</p></div>';
  document.body.appendChild(t); requestAnimationFrame(() => (t.style.opacity = "1"));
});
await wait(3500);

await cdp.send("Page.stopScreencast");
await wait(300);
await b.close();

// ---- concat list with real frame durations
let list = "";
for (let i = 0; i < frames.length; i++) {
  const d = i + 1 < frames.length ? Math.max(0.01, frames[i + 1].t - frames[i].t) : 2.0;
  list += `file '${frames[i].file}'\nduration ${d.toFixed(3)}\n`;
}
list += `file '${frames[frames.length - 1].file}'\n`;
fs.writeFileSync(path.join(out, "frames.txt"), list);
console.log("frames:", frames.length, "seconds:", (frames.at(-1).t - frames[0].t).toFixed(1));
