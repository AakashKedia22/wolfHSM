// Render the film frame by frame: node render.mjs <outdir> [t1,t2,... | all]
import { chromium } from "playwright-core";
import fs from "node:fs";
import path from "node:path";
const F = path.dirname(new URL(import.meta.url).pathname);
const out = process.argv[2], which = process.argv[3] || "all";
fs.mkdirSync(out, { recursive: true });
const tl = JSON.parse(fs.readFileSync(path.join(F, "timeline.json")));
const clips = {}; for (const c of ["aes", "ecc", "selftest"]) clips[c] = JSON.parse(fs.readFileSync(path.join(F, "src", c + ".json")));
const stills = JSON.parse(fs.readFileSync(path.join(F, "src", "stills.json")));
const b = await chromium.launch({ channel: "chrome", headless: true, args: ["--allow-file-access-from-files"] });
const p = await b.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
const errs = []; p.on("pageerror", (e) => errs.push(String(e))); p.on("console", (m) => m.type() === "error" && errs.push(m.text()));
await p.goto("file://" + path.join(F, "film.html"));
await p.evaluate(([a, b2, c]) => window.init(a, b2, c), [tl, clips, stills]);
const times = which === "all" ? Array.from({ length: Math.round(tl.duration * tl.fps) }, (_, i) => i / tl.fps) : which.split(",").map(Number);
const t0 = Date.now();
for (let i = 0; i < times.length; i++) {
  await p.evaluate((t) => window.render(t), times[i]);
  const name = which === "all" ? String(i).padStart(5, "0") + ".jpg" : `t${times[i].toFixed(1).padStart(6, "0")}.jpg`;
  await p.screenshot({ path: path.join(out, name), type: "jpeg", quality: 92 });
  if (which === "all" && i % 300 === 0) console.log(i, "/", times.length, ((Date.now() - t0) / 1000).toFixed(0) + "s");
}
console.log("errors", JSON.stringify(errs.slice(0, 5)), "frames", times.length, ((Date.now() - t0) / 1000).toFixed(0) + "s");
await b.close();
