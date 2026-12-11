// meminfo result as a memory map: where the running image lives
import { RL2Bar } from "./RL2Bar";

const hex = (v?: string) => (v ? "0x" + v.replace(/^0x/, "").toUpperCase().padStart(8, "0").replace(/(....)(....)/, "$1 $2") : "?");

type Row = { label: string; addr?: string; note: string };

export function MemoryMap({ f }: { f: Record<string, string> }) {
  const xip = f.xip === "1";
  const flash: Row[] = [
    { label: "Code (.text)", addr: f.text, note: "this command's handler" },
    { label: "Library code", addr: f.lib_text, note: "wolfHSM client" },
    { label: "Read-only data", addr: f.rodata, note: "constants, command table" },
  ];
  const ram: Row[] = [
    { label: "Data and BSS", addr: f.bss, note: "line buffer" },
    { label: "Stack", addr: f.stack, note: "this call" },
  ];
  if (f.rl2 === "1") ram.push({ label: "RL2 cache bank", addr: f.rl2_bank, note: "128 KB" });
  const inFlash = (a?: string) => !!a && parseInt(a, 16) >= 0x60000000 && parseInt(a, 16) < 0x68000000;
  const hits = parseInt(f.rl2_hits || "0", 10);
  const miss = parseInt(f.rl2_miss || "0", 10);

  return (
    <div className="memmap">
      <div className={"xipflag " + (xip ? "on" : "off")}>
        {xip ? "Executing in place from the OSPI flash" : "Executing from on-chip RAM"}
        <span className="mono">{hex(f.text)}</span>
      </div>
      <div className="banks">
        <Bank
          title="OSPI flash"
          range="0x6000 0000"
          sub="8D, 133 MHz, PHY, memory-mapped"
          rows={[...flash, ...ram].filter((r) => inFlash(r.addr))}
          flashOffset={f.text_flash_offset}
        />
        <Bank title="On-chip RAM (OCRAM)" range="0x7000 0000" sub="data, stack, caches" rows={[...flash, ...ram].filter((r) => !inFlash(r.addr))} />
      </div>
      {f.rl2 === "1" && (
        <div className="rl2">
          <div className="rl2head">
            <b>RL2 flash cache</b>
            <span>
              caches <span className="mono">{hex(f.rl2_start)}</span> to <span className="mono">{hex(f.rl2_end)}</span> in{" "}
              <span className="mono">{hex(f.rl2_bank)}</span>
            </span>
          </div>
          <RL2Bar label="Since reset" hits={hits} miss={miss} />
        </div>
      )}
    </div>
  );
}

function Bank({ title, range, sub, rows, flashOffset }: { title: string; range: string; sub: string; rows: Row[]; flashOffset?: string }) {
  return (
    <section className="bank">
      <header>
        <b>{title}</b>
        <span className="mono">{range}</span>
      </header>
      <p className="muted">{sub}</p>
      {rows.length === 0 ? (
        <p className="muted">Nothing of this image here.</p>
      ) : (
        <ul>
          {rows.map((r) => (
            <li key={r.label}>
              <span className="mono addr">{hex(r.addr)}</span>
              <span>{r.label}</span>
              <span className="muted">{r.note}</span>
            </li>
          ))}
        </ul>
      )}
      {flashOffset && <p className="foot">Flash offset of the code: <span className="mono">{hex(flashOffset)}</span></p>}
    </section>
  );
}
