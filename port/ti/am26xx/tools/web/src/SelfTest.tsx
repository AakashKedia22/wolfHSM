import { useState } from "react";

export type Check = { group: string; name: string; status: "pass" | "fail" | "info"; detail: string };

// run-all groups, in the order the checks run
const ROWS: { id: string; title: string }[] = [
  { id: "system", title: "Device" },
  { id: "keyring", title: "Keyring" },
  { id: "crypto", title: "Hash and MAC" },
  { id: "aes", title: "AES" },
  { id: "kdf", title: "KDF" },
  { id: "keys", title: "Key store" },
  { id: "ecc", title: "ECC and X25519" },
  { id: "wrap", title: "Key wrap" },
  { id: "nvm", title: "NVM and counters" },
  { id: "she", title: "SHE" },
];

type Props = {
  checks: Check[];
  summary: string | null;
  error: string | null;
  running: boolean;
  busy: string | null;
  onRun: (she: boolean, persist: boolean) => void;
};

/** detail text without the reply framing (@seq, checksum) */
const tidy = (d: string) => d.replace(/^@\d+ /, "").replace(/ \*[0-9a-f]{4}$/, "").replace(/msg=([a-z_]+)/, (_, m) => m.replace(/_/g, " "));

export function SelfTest({ checks, summary, error, running, busy, onRun }: Props) {
  const [she, setShe] = useState(true);
  const [persist, setPersist] = useState(false);
  const [focus, setFocus] = useState<Check | null>(null);
  const n = (s: Check["status"]) => checks.filter((c) => c.status === s).length;
  const notable = checks.filter((c) => c.status !== "pass");

  return (
    <section className="selftest">
      <div className="st-head">
        <div>
          <h2>Self-test</h2>
          <p>
            Runs every HSM feature against published test vectors or a round trip, then cleans up the keys and
            objects it made. The stored keyring is only written if you tick the last box.
          </p>
        </div>
        <div className="st-controls">
          <label className="check">
            <input type="checkbox" checked={she} onChange={(e) => setShe(e.target.checked)} disabled={running} />
            Include SHE
          </label>
          <label className="check">
            <input type="checkbox" checked={persist} onChange={(e) => setPersist(e.target.checked)} disabled={running} />
            Write the keyring to flash at the end
          </label>
          <button className="primary" onClick={() => onRun(she, persist)} disabled={!!busy}>
            {running ? "Running…" : checks.length ? "Run again" : "Run self-test"}
          </button>
        </div>
      </div>

      <div className="tally" aria-live="polite">
        <span className="t pass"><b>{n("pass")}</b> passed</span>
        <span className="t fail"><b>{n("fail")}</b> failed</span>
        <span className="t info"><b>{n("info")}</b> for information</span>
        {summary && <span className="t time">{summary.split(", ").pop()}</span>}
        {running && <span className="t time">running</span>}
      </div>

      <div className="matrix" role="list">
        {ROWS.map((row) => {
          const cs = checks.filter((c) => c.group === row.id);
          return (
            <div className="mrow" role="listitem" key={row.id}>
              <span className="mname">{row.title}</span>
              <span className="cells">
                {cs.map((c, i) => (
                  <button
                    key={i}
                    className={"cell " + c.status + (focus === c ? " sel" : "")}
                    title={`${c.name}: ${c.status}`}
                    aria-label={`${c.name}: ${c.status}`}
                    onClick={() => setFocus(c)}
                  />
                ))}
                {cs.length === 0 && <span className="cell idle" aria-hidden="true" />}
              </span>
              <span className={"mcount" + (cs.some((c) => c.status === "fail") ? " bad" : "")}>
                {cs.some((c) => c.status === "fail")
                  ? `${cs.filter((c) => c.status === "fail").length} failed`
                  : cs.length || ""}
              </span>
            </div>
          );
        })}
      </div>

      {focus && (
        <div className={"focus " + focus.status}>
          <b>{focus.name}</b>
          <span>{focus.status === "pass" ? "Passed" : focus.status === "fail" ? "Failed" : "For information"}</span>
          {focus.detail && <code>{tidy(focus.detail)}</code>}
        </div>
      )}

      {error && <p className="reason">The self-test stopped: {error}</p>}

      {notable.length > 0 && (
        <div className="notable">
          <h3>Failures and information</h3>
          <ul>
            {notable.map((c, i) => (
              <li key={i} className={c.status}>
                <span className="what">{c.name}</span>
                <code>{tidy(c.detail)}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
      {!checks.length && !running && <p className="muted">About 110 checks, around 20 seconds.</p>}
    </section>
  );
}
