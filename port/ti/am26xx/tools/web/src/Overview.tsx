import { useCallback, useEffect, useState } from "react";
import { RL2Bar } from "./RL2Bar";

type Stage = { name: string; us: number };
type Boot = {
  stages: Stage[];
  sblTotalUs: number;
  appUs: number | null;
  totalUs: number;
  media: string;
  mediaClock: string;
  imageSize: string;
  cpuClock: string;
  measuredAt: number;
};
type Region = { name: string; origin: number; length: number; used: number };
type MapInfo = {
  path: string;
  mtime: number;
  regions: Region[];
  sections: Record<string, { addr: number; size: number }>;
};
type OverviewData = { boot: Boot | null; map: MapInfo | null; mapMatches: boolean | null; meminfo: Record<string, string> };

// what each SBL stage does, in the user's terms
const STAGE_INFO: Record<string, { label: string; what: string }> = {
  System_init: { label: "SBL start", what: "clocks, pinmux, MPU" },
  Drivers_open: { label: "Drivers", what: "UART, OSPI controller" },
  LoadHsmRtFw: { label: "HSM runtime", what: "load and start the HSM firmware with wolfHSM" },
  Board_driversOpen: { label: "Flash 8D + PHY", what: "switch the OSPI flash to 8D and tune the PHY" },
  "CPU load": { label: "App load", what: "authenticate and load the R5F image from flash" },
  "SBL End": { label: "Hand-over", what: "jump to the application" },
};

const ms = (us: number) => (us >= 10000 ? (us / 1000).toFixed(1) : (us / 1000).toFixed(2)) + " ms";
const kb = (b: number) => (b >= 1024 * 1024 ? (b / 1048576).toFixed(2) + " MB" : b < 1024 ? b + " B" : Math.round(b / 1024) + " KB");
const hx = (n: number) => "0x" + n.toString(16).toUpperCase().padStart(8, "0").replace(/(....)(....)/, "$1 $2");

// R5F regions: which are the application's own RAM, which are shared windows
const SHARED = /SHM|MAILBOX|IPC/;
const NOTES: Record<string, string> = {
  R5F_VECS: "vector table",
  R5F_TCMA: "tightly coupled memory A",
  R5F_TCMB: "tightly coupled memory B",
  SBL: "boot loader RAM, reused for the RL2 cache bank",
  OCRAM: "boot code, IRQ stacks, MPU table",
  OCRAM_HI: "data, heap, stack",
  FLASH: "XIP code and constants",
};

export function Overview({ onMeasureBoot, busy, version }: { onMeasureBoot: () => void; busy: string | null; version: number }) {
  const [d, setD] = useState<OverviewData | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = useCallback((cached = false) => {
    fetch("/api/overview" + (cached ? "?cached" : ""))
      .then((r) => r.json())
      .then((j) => (j.error ? setErr(j.error) : (setD(j), setErr(null))))
      .catch((e) => setErr(String(e)));
  }, []);
  // refresh on open and whenever a command or the self-test finished
  useEffect(() => load(!!busy), [version]); // eslint-disable-line react-hooks/exhaustive-deps

  const mi = d?.meminfo ?? {};
  const xip = mi.xip === "1";

  return (
    <section className="overview">
      <div className="ov-head">
        <div>
          <h2>AM263Px LaunchPad running wolfHSM</h2>
          <p>
            {xip ? (
              <>
                The R5F application <b>executes in place from the OSPI flash</b> at <span className="mono">{hx(parseInt(mi.text, 16))}</span>,
                through the CPU cache and the RL2 flash cache.
              </>
            ) : mi.text ? (
              <>The R5F application runs from on-chip RAM.</>
            ) : (
              <>Reading the board…</>
            )}
            {mi.uptime_ms && <> Up for {(parseInt(mi.uptime_ms, 10) / 1000).toFixed(0)} s.</>}
          </p>
        </div>
        <button onClick={() => load(false)} disabled={!!busy}>Refresh</button>
      </div>
      {err && <p className="reason">Could not read the overview: {err}</p>}

      <BootPanel boot={d?.boot ?? null} onMeasure={onMeasureBoot} busy={busy} />

      <div className="ov-grid">
        <MemoryPanel map={d?.map ?? null} matches={d?.mapMatches ?? null} />
        <section className="panel">
          <h3>RL2 flash cache</h3>
          {mi.rl2 === "1" ? (
            <>
              <p className="muted">
                Caches <span className="mono">{hx(parseInt(mi.rl2_start, 16))}</span> to{" "}
                <span className="mono">{hx(parseInt(mi.rl2_end, 16))}</span> in a 128 KB bank at{" "}
                <span className="mono">{hx(parseInt(mi.rl2_bank, 16))}</span>. A miss stalls the CPU on an OSPI read.
              </p>
              <RL2Bar label="Since reset" hits={+mi.rl2_hits} miss={+mi.rl2_miss} />
              {mi.rl2_dhits !== undefined && (
                <RL2Bar label="Since the last reading" hits={+mi.rl2_dhits} miss={+mi.rl2_dmiss} size="sm" />
              )}
            </>
          ) : (
            <p className="muted">{mi.text ? "This image does not use RL2." : "Waiting for the board."}</p>
          )}
        </section>
      </div>
    </section>
  );
}

function BootPanel({ boot, onMeasure, busy }: { boot: Boot | null; onMeasure: () => void; busy: string | null }) {
  if (!boot) {
    return (
      <section className="panel boot empty">
        <h3>Boot time</h3>
        <p className="muted">
          The boot loader reports its timing on the UART while the board starts. Reset the board to measure it.
        </p>
        <button className="primary" onClick={onMeasure} disabled={!!busy}>Reset and measure boot</button>
      </section>
    );
  }
  const parts = [
    ...boot.stages.map((s) => ({ key: s.name, label: STAGE_INFO[s.name]?.label ?? s.name, what: STAGE_INFO[s.name]?.what ?? "", us: s.us, app: false })),
    ...(boot.appUs != null ? [{ key: "app", label: "App to ready", what: "wolfHSM client, keyring store, console", us: boot.appUs, app: true }] : []),
  ];
  const total = boot.totalUs;
  const longest = parts.reduce((a, b) => (b.us > a.us ? b : a), parts[0]);
  return (
    <section className="panel boot">
      <div className="boothead">
        <div>
          <h3>Boot time</h3>
          <div className="bigtime">
            {ms(total)}
            <span>from boot loader start to the console being ready</span>
          </div>
        </div>
        <div className="bootfacts">
          <div><dt>Boot loader</dt><dd className="mono">{ms(boot.sblTotalUs)}</dd></div>
          <div><dt>Application</dt><dd className="mono">{boot.appUs != null ? ms(boot.appUs) : "?"}</dd></div>
          <div><dt>Boot media</dt><dd>{boot.media || "?"} {boot.mediaClock && <span className="mono">{boot.mediaClock}</span>}</dd></div>
          <div><dt>Image loaded to RAM</dt><dd className="mono">{boot.imageSize || "?"}</dd></div>
        </div>
      </div>

      <div className="timeline" role="img" aria-label={`Boot timeline, ${ms(total)} in all`}>
        {parts.map((p) => (
          <span
            key={p.key}
            className={"tseg" + (p.app ? " app" : "") + (p === longest ? " long" : "")}
            style={{ flexGrow: Math.max(p.us, total * 0.012) }}
            title={`${p.label}: ${ms(p.us)}`}
          />
        ))}
      </div>

      <ol className="stages">
        {parts.map((p) => (
          <li key={p.key} className={p.app ? "app" : ""}>
            <i className={"sw" + (p.app ? " app" : "") + (p === longest ? " long" : "")} />
            <span className="sname">{p.label}</span>
            <span className="swhat muted">{p.what}</span>
            <span className="sms mono">{ms(p.us)}</span>
            <span className="spct muted">{((100 * p.us) / total).toFixed(0)}%</span>
          </li>
        ))}
      </ol>
      <div className="bootfoot">
        <span className="muted">
          Measured {new Date(boot.measuredAt * 1000).toLocaleString()}. The ROM boot before the boot loader is not included.
        </span>
        <button onClick={onMeasure} disabled={!!busy}>Reset and measure again</button>
      </div>
    </section>
  );
}

function MemoryPanel({ map, matches }: { map: MapInfo | null; matches: boolean | null }) {
  if (!map) {
    return (
      <section className="panel">
        <h3>R5F memory use</h3>
        <p className="muted">Start the bridge with --map pointing at the image's linker map to see memory use.</p>
      </section>
    );
  }
  const flash = map.regions.filter((r) => r.name === "FLASH");
  const ram = map.regions.filter((r) => r.origin < 0x60000000 || r.origin >= 0x70000000).filter((r) => !SHARED.test(r.name));
  const sum = (rs: Region[], k: "used" | "length") => rs.reduce((a, r) => a + r[k], 0);
  const heap = map.sections.sysmem?.size ?? 0;
  const stack = map.sections.stack?.size ?? 0;

  return (
    <section className="panel">
      <h3>R5F memory use</h3>
      <div className="totals">
        <UseBar title="Flash (XIP window)" used={sum(flash, "used")} total={sum(flash, "length")} tone="flash" />
        <UseBar title="RAM" used={sum(ram, "used")} total={sum(ram, "length")} tone="ram" />
      </div>
      <table className="regions">
        <thead>
          <tr><th>Region</th><th>Address</th><th>Used</th><th>Free</th><th aria-label="Use" /></tr>
        </thead>
        <tbody>
          {[...flash, ...ram].map((r) => (
            <tr key={r.name} title={NOTES[r.name] ?? ""}>
              <td><span className="mono">{r.name}</span><span className="rnote">{NOTES[r.name] ?? ""}</span></td>
              <td className="mono">{hx(r.origin)}</td>
              <td className="mono">{kb(r.used)}</td>
              <td className="mono">{kb(r.length - r.used)}</td>
              <td><span className="minibar"><span style={{ width: `${(100 * r.used) / r.length}%` }} className={r.name === "FLASH" ? "flash" : "ram"} /></span></td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted small">
        From the linker map. RAM use includes the reserved heap ({kb(heap)}) and stack ({kb(stack)}); flash use includes
        the 128 KB alignment of the read-only data segment.{" "}
        {matches === true && <span className="okmark">The map matches the running image.</span>}
        {matches === false && <span className="badmark">This map is from a different build than the one running.</span>}
      </p>
    </section>
  );
}

function UseBar({ title, used, total, tone }: { title: string; used: number; total: number; tone: "flash" | "ram" }) {
  const p = total ? (100 * used) / total : 0;
  return (
    <div className="usebar">
      <div className="ub-head">
        <b>{title}</b>
        <span><b>{kb(total - used)}</b> free of {kb(total)}</span>
      </div>
      <div className="ub-track" role="progressbar" aria-valuenow={Math.round(p)} aria-valuemin={0} aria-valuemax={100} aria-label={`${title} ${p.toFixed(0)}% used`}>
        <span className={"ub-fill " + tone} style={{ width: `${p}%` }} />
      </div>
      <div className="ub-foot muted">{kb(used)} used, {p.toFixed(0)}%</div>
    </div>
  );
}
