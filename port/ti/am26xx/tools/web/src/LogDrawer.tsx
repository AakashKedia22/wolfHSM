import { useEffect, useRef, useState } from "react";
import { LogLine } from "./api";

export function LogDrawer({ lines, onClear }: { lines: LogLine[]; onClear: () => void }) {
  const [open, setOpen] = useState(false);
  const [boardOnly, setBoardOnly] = useState(false);
  const body = useRef<HTMLDivElement>(null);
  const shown = boardOnly ? lines.filter((l) => l.src === "board") : lines;

  useEffect(() => {
    if (open && body.current) body.current.scrollTop = body.current.scrollHeight;
  }, [shown.length, open]);

  const last = lines[lines.length - 1];

  return (
    <footer className={"log" + (open ? " open" : "")}>
      <div className="loghead">
        <button className="logtoggle" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
          {open ? "Hide the UART log" : "Show the UART log"}
          <span className="lcount">{lines.length} lines</span>
        </button>
        {!open && last && <span className="lastline mono">{last.line}</span>}
        {open && (
          <span className="logtools">
            <label className="check">
              <input type="checkbox" checked={boardOnly} onChange={(e) => setBoardOnly(e.target.checked)} />
              Board output only
            </label>
            <button className="link small" onClick={onClear}>Clear</button>
          </span>
        )}
      </div>
      {open && (
        <div className="logbody mono" ref={body}>
          {shown.map((l, i) => (
            <div key={i} className={"ll " + l.src + (l.line.includes(" ERR ") ? " bad" : "")}>
              {l.line}
            </div>
          ))}
        </div>
      )}
    </footer>
  );
}
