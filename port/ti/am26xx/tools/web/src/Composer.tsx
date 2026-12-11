import { useState } from "react";
import { Cap, Param } from "./api";
import { byteCount, textToHex } from "./hex";

export type Field = { v: string; text: boolean };
export type FormValues = Record<string, Field>;

const isChoice = (p: Param) => p.type.includes("/");

export function initialValues(cap: Cap): FormValues {
  const v: FormValues = {};
  for (const p of cap.params) {
    const d = p.default ?? (isChoice(p) ? p.type.split("/")[0] : "");
    v[p.name] = { v: d === "-" ? "" : d, text: false };
  }
  return v;
}

/** form values -> console arguments; optional trailing values are left to the board's defaults */
export function toArgs(cap: Cap, values: FormValues): string[] {
  const args = cap.params.map((p) => {
    const f = values[p.name] ?? { v: "", text: false };
    let s = f.v.trim();
    if (f.text && (p.type === "hex" || p.type === "key")) s = textToHex(s);
    else if (p.type === "text") s = s.replace(/\s+/g, "_");
    else s = s.replace(/\s+/g, "");
    return s === "" ? "-" : s;
  });
  while (args.length && args[args.length - 1] === "-" && cap.params[args.length - 1].default !== null) args.pop();
  return args;
}

const HINT: Record<string, string> = {
  hex: "Hex bytes",
  key: "Hex key bytes, or id:<n> for a key held in the HSM",
  num: "Number, decimal or 0x",
  text: "Text, no spaces",
};

type Props = {
  cap: Cap;
  values: FormValues;
  onChange: (v: FormValues) => void;
  onRun: (args: string[]) => Promise<void>;
  busy: string | null;
  onFocusField: (name: string) => void;
};

export function Composer({ cap, values, onChange, onRun, busy, onFocusField }: Props) {
  const [confirming, setConfirming] = useState(false);
  const stored = cap.flags.includes("p");
  const slow = cap.flags.includes("s");
  const testOnly = cap.flags.includes("t");
  const set = (name: string, f: Partial<Field>) => onChange({ ...values, [name]: { ...values[name], ...f } });

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    if (stored && !confirming) {
      setConfirming(true);
      return;
    }
    setConfirming(false);
    await onRun(toArgs(cap, values));
  }

  const preview = [cap.name, ...toArgs(cap, values)].join(" ");

  return (
    <form className="composer" onSubmit={submit} key={cap.name}>
      <div className="composer-head">
        <h2 className="mono">{cap.name}</h2>
        <p>{cap.help}</p>
        {(stored || slow || testOnly) && (
          <ul className="notes">
            {stored && <li className="note stored">Changes the HSM's NVM or the keyring kept in flash</li>}
            {slow && <li className="note">Erases flash, can take up to 16 s</li>}
            {testOnly && <li className="note">Needs the SHE test image</li>}
          </ul>
        )}
      </div>

      {cap.params.length === 0 && <p className="muted">No inputs.</p>}
      <div className="fields">
        {cap.params.map((p) => (
          <FieldInput
            key={p.name}
            p={p}
            f={values[p.name] ?? { v: "", text: false }}
            onSet={(f) => set(p.name, f)}
            onFocus={() => onFocusField(p.name)}
          />
        ))}
      </div>

      <div className="actions">
        <button type="submit" className={"primary" + (confirming ? " danger" : "")} disabled={!!busy}>
          {busy ? `Waiting for ${busy}` : confirming ? `Confirm: run ${cap.name}` : `Run ${cap.name}`}
        </button>
        {confirming && (
          <button type="button" className="link" onClick={() => setConfirming(false)}>
            Cancel
          </button>
        )}
        <code className="preview" title="Line sent to the board">{preview}</code>
      </div>
    </form>
  );
}

function FieldInput({ p, f, onSet, onFocus }: { p: Param; f: Field; onSet: (f: Partial<Field>) => void; onFocus: () => void }) {
  const id = `f-${p.name}`;
  if (isChoice(p)) {
    const opts = p.type.split("/");
    return (
      <div className="field">
        <span className="label" id={id}>{p.name}</span>
        <div className="segmented" role="radiogroup" aria-labelledby={id}>
          {opts.map((o) => (
            <button
              type="button"
              key={o}
              role="radio"
              aria-checked={f.v === o}
              className={f.v === o ? "on" : ""}
              onClick={() => onSet({ v: o })}
            >
              {o}
            </button>
          ))}
        </div>
      </div>
    );
  }

  const binary = p.type === "hex" || p.type === "key";
  const isId = binary && f.v.startsWith("id:");
  const n = binary && !f.text && !isId ? byteCount(f.v) : null;
  const bad = binary && !f.text && !isId && f.v.trim() !== "" && n === null;
  const long = p.type === "hex" && ["data", "blob", "aad", "image", "info", "m2", "sig", "peer", "pub", "priv"].includes(p.name);
  const optional = p.default !== null;

  return (
    <div className={"field" + (bad ? " invalid" : "")}>
      <label className="label" htmlFor={id}>
        {p.name}
        {optional && <span className="opt">optional</span>}
      </label>
      <div className="inputwrap">
        {long ? (
          <textarea
            id={id}
            className={f.text ? "" : "mono"}
            rows={2}
            value={f.v}
            onFocus={onFocus}
            onChange={(e) => onSet({ v: e.target.value })}
            placeholder={f.text ? "Text" : HINT[p.type]}
            spellCheck={false}
          />
        ) : (
          <input
            id={id}
            className={f.text || p.type === "text" ? "" : "mono"}
            value={f.v}
            onFocus={onFocus}
            onChange={(e) => onSet({ v: e.target.value })}
            placeholder={optional && p.default && p.default !== "-" ? p.default : f.text ? "Text" : HINT[p.type]}
            spellCheck={false}
            inputMode={p.type === "num" ? "numeric" : undefined}
          />
        )}
        {binary && (
          <div className="fieldmeta">
            <button
              type="button"
              className="toggle"
              onClick={() => onSet({ text: !f.text })}
              aria-pressed={f.text}
              title="Type text instead of hex; it is sent as UTF-8 bytes"
            >
              {f.text ? "Text" : "Hex"}
            </button>
            <span className="count">
              {isId ? "HSM key" : f.text ? `${new TextEncoder().encode(f.v).length} bytes` : bad ? "Not hex" : n ? `${n} bytes` : ""}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
