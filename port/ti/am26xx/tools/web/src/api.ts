// Client of the local bridge (wh_console_web.py)

export type Param = { name: string; type: string; default: string | null };
export type Cap = { name: string; group: string; flags: string; help: string; params: Param[] };
export type BridgeState = {
  connected: boolean;
  port: string | null;
  busy: string | null;
  info: Record<string, string>;
  resetCmd: string;
  caps: Cap[];
};
export type PortInfo = { device: string; description: string; boardUart: boolean };
export type CallResult = { status: "OK" | "ERR"; fields: Record<string, string>; raw: string; ms: number };
export type LogLine = { type: "log"; t: number; line: string; src: "board" | "host" | "reply" };
export type RunAllEvent =
  | { type: "runall"; phase: "start" }
  | { type: "runall"; phase: "check"; i: number; group: string; name: string; status: "pass" | "fail" | "info"; detail: string }
  | { type: "runall"; phase: "error"; error: string }
  | { type: "runall"; phase: "done"; counts: { pass: number; fail: number; info: number }; seconds: number };
export type BridgeEvent = LogLine | RunAllEvent | { type: "state" };

async function post<T>(path: string, body: unknown = {}): Promise<T> {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
  return j as T;
}

export const api = {
  state: () => fetch("/api/state").then((r) => r.json() as Promise<BridgeState>),
  ports: () => fetch("/api/ports").then((r) => r.json() as Promise<PortInfo[]>),
  connect: (port: string) => post<BridgeState>("/api/connect", { port }),
  disconnect: () => post<BridgeState>("/api/disconnect"),
  call: (cmd: string, args: string[]) => post<CallResult>("/api/call", { cmd, args }),
  reset: (cmd: string) => post<{ ready: string }>("/api/reset", { cmd }),
  runAll: (she: boolean, persist: boolean) => post<{ started: boolean }>("/api/runall", { she, persist }),
  events: (on: (e: BridgeEvent) => void) => {
    const es = new EventSource("/api/events");
    es.onmessage = (m) => on(JSON.parse(m.data));
    return () => es.close();
  },
};

// Plain-language reasons for the result codes the console returns
const CODES: Record<string, string> = {
  "-180": "AES-GCM tag does not match: data or tag was changed",
  "-213": "MAC does not match",
  "-2000": "bad arguments for this operation",
  "-2001": "not ready yet, run it again",
  "-2002": "the operation failed",
  "-2006": "a buffer is too small for the result",
  "-2007": "the HSM has no handler for this request",
  "-2008": "not supported by this build",
  "-2009": "the key's usage flags do not allow this operation",
  "-2010": "the HSM did not answer in time",
  "-2012": "the request is too large",
  "-2100": "the object is locked",
  "-2101": "access denied (non-exportable, revoked or protected)",
  "-2102": "the flash copy does not match after writing",
  "-2104": "no object or key with that ID",
  "-2105": "no space left",
  "-2200": "SHE sequence error: run secure boot first, or this was already done in this boot",
  "-2201": "SHE key not available: the slot it needs is empty",
  "-2202": "SHE key is not valid for this operation",
  "-2203": "SHE key slot is empty",
  "-2204": "no secure boot: no BOOT_MAC_KEY is provisioned",
  "-2205": "SHE key slot is write protected",
  "-2206": "SHE key update failed (counter or authentication)",
  "-2207": "SHE PRNG seed not initialised",
  "9001": "an argument is not valid",
  "9002": "hex value is malformed or has the wrong length",
  "9003": "a value is out of range",
};

export function explain(rc?: string, msg?: string): string {
  if (rc && CODES[rc]) return CODES[rc];
  if (msg) return msg.replace(/_/g, " ");
  return "the command failed";
}
