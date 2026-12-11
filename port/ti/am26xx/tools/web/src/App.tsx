import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, BridgeState, CallResult, Cap, LogLine, PortInfo, RunAllEvent } from "./api";
import { Composer, FormValues, initialValues } from "./Composer";
import { ResultView } from "./ResultView";
import { SelfTest, Check } from "./SelfTest";
import { LogDrawer } from "./LogDrawer";
import { SessionKeys, SessionKey, keyFromResult } from "./SessionKeys";
import { TopBar } from "./TopBar";
import { Overview } from "./Overview";

export const GROUPS: { id: string; title: string }[] = [
  { id: "system", title: "Device" },
  { id: "keyring", title: "Keyring" },
  { id: "crypto", title: "Hash, MAC, AES, KDF" },
  { id: "ecc", title: "ECC and X25519" },
  { id: "keys", title: "Keys and wrapping" },
  { id: "nvm", title: "NVM and counters" },
  { id: "she", title: "SHE" },
];
const HIDDEN = new Set(["caps", "help"]);

type View = "overview" | "commands" | "selftest";

export default function App() {
  const [state, setState] = useState<BridgeState | null>(null);
  const [ports, setPorts] = useState<PortInfo[]>([]);
  const [view, setView] = useState<View>("overview");
  const [ovVersion, setOvVersion] = useState(0);
  const bump = () => setOvVersion((v) => v + 1);
  const [selected, setSelected] = useState<string>("hash");
  const [filter, setFilter] = useState("");
  const [forms, setForms] = useState<Record<string, FormValues>>({});
  const [results, setResults] = useState<Record<string, { res?: CallResult; error?: string; args: string[] }>>({});
  const [keys, setKeys] = useState<SessionKey[]>([]);
  const [log, setLog] = useState<LogLine[]>([]);
  const [checks, setChecks] = useState<Check[]>([]);
  const [runSummary, setRunSummary] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const activeField = useRef<string | null>(null);

  const refresh = useCallback(() => api.state().then(setState).catch(() => setState(null)), []);
  const refreshPorts = useCallback(() => api.ports().then(setPorts).catch(() => setPorts([])), []);

  useEffect(() => {
    refresh();
    refreshPorts();
    return api.events((e) => {
      if (e.type === "log") setLog((l) => (l.length > 2000 ? l.slice(-1500) : l).concat(e));
      else if (e.type === "state") refresh();
      else if (e.type === "runall") onRunAll(e);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function onRunAll(e: RunAllEvent) {
    if (e.phase === "start") {
      setChecks([]);
      setRunSummary(null);
      setRunError(null);
    } else if (e.phase === "check") {
      setChecks((c) => c.concat({ group: e.group, name: e.name, status: e.status, detail: e.detail }));
    } else if (e.phase === "error") {
      setRunError(e.error);
    } else if (e.phase === "done") {
      setRunSummary(
        `${e.counts.pass} passed, ${e.counts.fail} failed, ${e.counts.info} for information, ${e.seconds} s`,
      );
      bump();
    }
  }

  const caps = useMemo(() => (state?.caps ?? []).filter((c) => !HIDDEN.has(c.name)), [state]);
  const cap: Cap | undefined = caps.find((c) => c.name === selected) ?? caps[0];
  const values = cap ? forms[cap.name] ?? initialValues(cap) : {};

  const setValues = (v: FormValues) => cap && setForms((f) => ({ ...f, [cap.name]: v }));

  async function run(args: string[]) {
    if (!cap) return;
    const name = cap.name;
    try {
      const res = await api.call(name, args);
      setResults((r) => ({ ...r, [name]: { res, args } }));
      bump();
      if (res.status === "OK") {
        const k = keyFromResult(name, args, res.fields);
        if (k) setKeys((ks) => [k, ...ks.filter((x) => x.id !== k.id)]);
        if ((name === "key-evict" || name === "key-erase") && res.fields.id) {
          setKeys((ks) => ks.filter((x) => x.id !== res.fields.id));
        }
      }
    } catch (err) {
      setResults((r) => ({ ...r, [name]: { error: (err as Error).message, args } }));
    }
  }

  function useKey(id: string) {
    if (!cap) return;
    const target =
      cap.params.find((p) => p.name === activeField.current && (p.type === "key" || p.name === "id")) ??
      cap.params.find((p) => p.type === "key" || p.name === "id");
    if (!target) {
      setBanner(`${cap.name} takes no key: pick a command with a key or id field first.`);
      return;
    }
    setValues({ ...values, [target.name]: { v: target.type === "key" ? `id:${id}` : id, text: false } });
  }

  async function connect(port: string) {
    setBanner(null);
    try {
      setState(await api.connect(port));
    } catch (e) {
      setBanner(`Could not connect on ${port}: ${(e as Error).message}. Check the board is running the console firmware and no other program holds the port.`);
    }
  }

  const busy = state?.busy ?? null;
  const connected = !!state?.connected;

  return (
    <div className="shell">
      <TopBar
        state={state}
        ports={ports}
        onRefreshPorts={refreshPorts}
        onConnect={connect}
        onDisconnect={() => api.disconnect().then(setState)}
        onReset={(cmd) =>
          api
            .reset(cmd)
            .then(() => (refresh(), bump()))
            .catch((e) => setBanner(`Reset failed: ${(e as Error).message}`))
        }
      />
      {banner && (
        <div className="banner" role="alert">
          <span>{banner}</span>
          <button className="link" onClick={() => setBanner(null)}>Dismiss</button>
        </div>
      )}

      {!connected ? (
        <Welcome ports={ports} onConnect={connect} onRefresh={refreshPorts} />
      ) : (
        <div className="workspace">
          <nav className="rail" aria-label="Commands">
            <div className="viewswitch" role="tablist">
              <button role="tab" aria-selected={view === "overview"} onClick={() => (setView("overview"), bump())}>
                Overview
              </button>
              <button role="tab" aria-selected={view === "commands"} onClick={() => setView("commands")}>
                Commands
              </button>
              <button role="tab" aria-selected={view === "selftest"} onClick={() => setView("selftest")}>
                Self-test
              </button>
            </div>
            {view === "overview" && (
              <p className="railnote">
                Boot time, memory use and the RL2 cache of the running image. Open Commands to drive the HSM.
              </p>
            )}
            {view === "commands" && (
              <>
                <input
                  className="search"
                  placeholder="Find a command"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  aria-label="Find a command"
                />
                <div className="cmdlist">
                  {GROUPS.map((g) => {
                    const items = caps.filter(
                      (c) => c.group === g.id && (!filter || (c.name + " " + c.help).toLowerCase().includes(filter.toLowerCase())),
                    );
                    if (!items.length) return null;
                    return (
                      <section key={g.id}>
                        <h3>{g.title}</h3>
                        {items.map((c) => (
                          <button
                            key={c.name}
                            className={"cmd" + (cap?.name === c.name ? " active" : "")}
                            onClick={() => setSelected(c.name)}
                            title={c.help}
                          >
                            <span className="cmdname">{c.name}</span>
                            {c.flags.includes("p") && <span className="dot stored" title="Changes stored HSM state" />}
                          </button>
                        ))}
                      </section>
                    );
                  })}
                </div>
              </>
            )}
          </nav>

          <main className="stage">
            {view === "overview" ? (
              <Overview
                version={ovVersion}
                busy={busy}
                onMeasureBoot={() => {
                  if (!state?.resetCmd) {
                    setBanner("Set the reset command under Reset board first; it power-cycles the board so the boot can be timed.");
                    return;
                  }
                  api
                    .reset(state.resetCmd)
                    .then(() => (refresh(), bump()))
                    .catch((e) => setBanner(`Reset failed: ${(e as Error).message}`));
                }}
              />
            ) : view === "commands" && cap ? (
              <>
                <Composer
                  key={cap.name}
                  cap={cap}
                  values={values}
                  onChange={setValues}
                  onRun={run}
                  busy={busy}
                  onFocusField={(n) => (activeField.current = n)}
                />
                <ResultView cap={cap} entry={results[cap.name]} />
              </>
            ) : (
              <SelfTest
                checks={checks}
                summary={runSummary}
                error={runError}
                running={busy === "run all"}
                busy={busy}
                onRun={(she, persist) => api.runAll(she, persist).catch((e) => setRunError((e as Error).message))}
              />
            )}
          </main>

          <aside className="keys" aria-label="Session keys">
            <SessionKeys keys={keys} onUse={useKey} onForget={(id) => setKeys((k) => k.filter((x) => x.id !== id))} />
          </aside>
        </div>
      )}
      <LogDrawer lines={log} onClear={() => setLog([])} />
    </div>
  );
}

function Welcome(props: { ports: PortInfo[]; onConnect: (p: string) => void; onRefresh: () => void }) {
  const boards = props.ports.filter((p) => p.boardUart);
  return (
    <div className="welcome">
      <h1>Connect to the board</h1>
      <p>
        Flash the console firmware (<code>WOLFHSM_TEST=console</code>), boot the LaunchPad, then pick its UART. Each
        XDS110 probe shows two ports; the console is on the first one.
      </p>
      <div className="portpicks">
        {boards.length === 0 && <p className="muted">No XDS110 board found. Plug in the LaunchPad, then check again.</p>}
        {boards.map((p) => (
          <button key={p.device} className="portpick" onClick={() => props.onConnect(p.device)}>
            <span className="mono">{p.device.replace("/dev/cu.", "")}</span>
            <span className="muted">{p.description}</span>
          </button>
        ))}
      </div>
      <button className="link" onClick={props.onRefresh}>Check for boards again</button>
    </div>
  );
}
