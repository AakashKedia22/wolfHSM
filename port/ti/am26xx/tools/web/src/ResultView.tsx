import { useState } from "react";
import { CallResult, Cap, explain } from "./api";
import { groups, hexToText, isHex } from "./hex";
import { MemoryMap } from "./MemoryMap";

type Entry = { res?: CallResult; error?: string; args: string[] };

export function ResultView({ cap, entry }: { cap: Cap; entry?: Entry }) {
  const [showRaw, setShowRaw] = useState(false);
  if (!entry) {
    return (
      <section className="result empty" aria-live="polite">
        <p className="muted">Run {cap.name} to see what the HSM returns.</p>
      </section>
    );
  }
  if (entry.error) {
    return (
      <section className="result err" aria-live="polite">
        <div className="verdict">Not sent</div>
        <p>{entry.error}</p>
      </section>
    );
  }
  const r = entry.res!;
  const ok = r.status === "OK";
  // a check that ran but answered no (signature, MAC, echo, public key)
  const negative = ok && ["valid", "match", "registered"].some((k) => r.fields[k] === "0");
  const rows = Object.entries(r.fields).filter(([k]) => ok || (k !== "rc" && k !== "msg"));

  return (
    <section className={"result " + (negative ? "no" : ok ? "ok" : "err")} aria-live="polite">
      <div className="verdict">
        {negative ? "Done: the answer is no" : ok ? "Done" : "Failed"}
        <span className="ms">{r.ms} ms</span>
      </div>
      {!ok && (
        <p className="reason">
          {explain(r.fields.rc, r.fields.msg)}
          <span className="mono rc">code {r.fields.rc}</span>
        </p>
      )}
      {ok && cap.name === "meminfo" && <MemoryMap f={r.fields} />}
      {rows.length > 0 && (
        <table className="fieldtable">
          <tbody>
            {rows.map(([k, v]) => (
              <ValueRow key={k} name={k} value={v} />
            ))}
          </tbody>
        </table>
      )}
      {ok && rows.length === 0 && <p className="muted">The HSM accepted the command. It returns no values.</p>}
      <button className="link small" onClick={() => setShowRaw((s) => !s)} aria-expanded={showRaw}>
        {showRaw ? "Hide the raw reply" : "Show the raw reply"}
      </button>
      {showRaw && <pre className="raw">{r.raw}</pre>}
    </section>
  );
}

function ValueRow({ name, value }: { name: string; value: string }) {
  const [copied, setCopied] = useState(false);
  const hex = isHex(value) && value.length > 8;
  const text = hex ? hexToText(value) : null;
  const copy = () =>
    navigator.clipboard.writeText(value).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    });
  return (
    <tr>
      <th scope="row">{name}</th>
      <td>
        {hex ? (
          <div className="hexval">
            <span className="mono">
              {groups(value).map((g, i) => (
                <span key={i} className="grp">{g}</span>
              ))}
            </span>
            <span className="hexmeta">
              {value.length / 2} bytes{text && text.length > 2 ? `, reads as "${text}"` : ""}
            </span>
          </div>
        ) : (
          <span className={/^[0-9a-fx,]+$/i.test(value) ? "mono" : ""}>
            {value === "-" ? "none" : ["valid", "match", "registered", "auth"].includes(name) ? (value === "1" ? "yes (1)" : "no (0)") : value}
          </span>
        )}
      </td>
      <td className="copycell">
        <button className="link small" onClick={copy} aria-label={`Copy ${name}`}>
          {copied ? "Copied" : "Copy"}
        </button>
      </td>
    </tr>
  );
}
