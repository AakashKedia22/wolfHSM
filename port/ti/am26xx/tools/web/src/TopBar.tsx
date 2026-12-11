import { useEffect, useState } from "react";
import { BridgeState, PortInfo } from "./api";

type Props = {
  state: BridgeState | null;
  ports: PortInfo[];
  onRefreshPorts: () => void;
  onConnect: (port: string) => void;
  onDisconnect: () => void;
  onReset: (cmd: string) => void;
};

export function TopBar({ state, ports, onRefreshPorts, onConnect, onDisconnect, onReset }: Props) {
  const [port, setPort] = useState("");
  const [resetOpen, setResetOpen] = useState(false);
  const [resetCmd, setResetCmd] = useState("");

  useEffect(() => {
    if (state?.port) setPort(state.port);
    else if (!port && ports.length) setPort(ports.filter((p) => p.boardUart).length === 1 ? ports.find((p) => p.boardUart)!.device : "");
  }, [state?.port, ports]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (state?.resetCmd) setResetCmd(state.resetCmd);
  }, [state?.resetCmd]);

  const info = state?.info ?? {};
  const connected = !!state?.connected;
  const busy = state?.busy;

  return (
    <header className="topbar">
      <div className="brand">
        <span className="mark" aria-hidden="true" />
        <div>
          <div className="title">wolfHSM console</div>
          <div className="subtitle">AM263Px LaunchPad</div>
        </div>
      </div>

      {connected && (
        <dl className="device">
          <div>
            <dt>wolfHSM</dt>
            <dd className="mono">{info.wolfhsm ?? info.version ?? "?"}</dd>
          </div>
          <div>
            <dt>Keyring</dt>
            <dd className="mono">seq {info.keyringSeq ?? "?"}</dd>
          </div>
          <div>
            <dt>Device UID</dt>
            <dd className="mono" title={info.uid}>{info.uid ? info.uid.slice(0, 12) + "…" : "?"}</dd>
          </div>
          <div>
            <dt>Code runs from</dt>
            <dd>
              {info.xip === "1" ? <span className="xipbadge">XIP</span> : <span className="rambadge">RAM</span>}
              <span className="mono">{info.text ? "0x" + info.text.replace(/^0x/, "").toUpperCase() : "?"}</span>
            </dd>
          </div>
          <div>
            <dt>SHE</dt>
            <dd>{info.she === "1" ? (info.she_test === "1" ? "test image" : "on") : "off"}</dd>
          </div>
        </dl>
      )}

      <div className="conn">
        <span className={"status " + (busy ? "busy" : connected ? "ready" : "off")} role="status">
          <span className="led" aria-hidden="true" />
          {busy ? `Running ${busy}` : connected ? "Ready" : "Not connected"}
        </span>
        <select
          value={port}
          onChange={(e) => setPort(e.target.value)}
          onFocus={onRefreshPorts}
          disabled={connected}
          aria-label="Board UART"
        >
          <option value="">Choose the board UART</option>
          {ports.map((p) => (
            <option key={p.device} value={p.device}>
              {p.device.replace("/dev/cu.", "")}
              {p.boardUart ? "  (board UART)" : ""}
            </option>
          ))}
        </select>
        {connected ? (
          <>
            <button onClick={() => setResetOpen((o) => !o)} disabled={!!busy} aria-expanded={resetOpen}>
              Reset board
            </button>
            <button onClick={onDisconnect} disabled={!!busy}>Disconnect</button>
          </>
        ) : (
          <button className="primary" onClick={() => port && onConnect(port)} disabled={!port}>
            Connect
          </button>
        )}
      </div>

      {resetOpen && connected && (
        <div className="resetpop" role="dialog" aria-label="Reset board">
          <label htmlFor="resetcmd">Command that power-cycles the board</label>
          <input
            id="resetcmd"
            className="mono"
            value={resetCmd}
            onChange={(e) => setResetCmd(e.target.value)}
            placeholder="python3 ~/.claude/skills/ta-port/scripts/ta.py boot ospi"
          />
          <p className="muted">
            The console waits for the board to report ready, then reloads its command list. The HSM key cache and
            SHE RAM state start empty after a reset.
          </p>
          <div className="row">
            <button
              className="primary"
              disabled={!resetCmd}
              onClick={() => {
                setResetOpen(false);
                onReset(resetCmd);
              }}
            >
              Reset and reconnect
            </button>
            <button className="link" onClick={() => setResetOpen(false)}>Cancel</button>
          </div>
        </div>
      )}
    </header>
  );
}
