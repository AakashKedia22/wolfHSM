export type SessionKey = { id: string; kind: string; label: string; made: string };

// commands whose reply carries the ID of a key now in the HSM key cache
const KIND: Record<string, string> = {
  "key-cache": "symmetric",
  "key-random": "random",
  "key-unwrap-cache": "unwrapped",
  "ecc-gen": "P-256",
  "ecc-import": "P-256",
  "ecdh-cache": "ECDH secret",
  "x25519-gen": "X25519",
  "x25519-import": "X25519",
  "x25519-shared-cache": "X25519 secret",
  "hkdf-cache": "HKDF output",
  "cmac-kdf-cache": "CMAC-KDF output",
};

export function keyFromResult(cmd: string, args: string[], fields: Record<string, string>): SessionKey | null {
  if (!KIND[cmd] || !fields.id) return null;
  // the label is the argument after usage for the commands that take one
  const label =
    cmd === "key-cache" || cmd === "key-random" ? args[1] : cmd === "ecc-gen" || cmd === "x25519-gen" ? args[1] : "";
  return {
    id: fields.id,
    kind: KIND[cmd],
    label: label && label !== "-" ? label : "",
    made: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
  };
}

export function SessionKeys({ keys, onUse, onForget }: { keys: SessionKey[]; onUse: (id: string) => void; onForget: (id: string) => void }) {
  return (
    <div className="sessionkeys">
      <h2>Keys from this session</h2>
      {keys.length === 0 ? (
        <p className="muted">
          Keys you create or load into the HSM appear here. Select one to put its ID into the current command.
        </p>
      ) : (
        <ul>
          {keys.map((k) => (
            <li key={k.id}>
              <button className="keychip" onClick={() => onUse(k.id)} title="Use this key in the current command">
                <span className="kid mono">id {k.id}</span>
                <span className="kkind">{k.kind}</span>
                {k.label && <span className="klabel">{k.label}</span>}
              </button>
              <button className="link small" onClick={() => onForget(k.id)} aria-label={`Remove key ${k.id} from this list`}>
                Hide
              </button>
            </li>
          ))}
        </ul>
      )}
      <p className="footnote">The HSM key cache empties on reset. Commit a key to keep it in NVM.</p>
    </div>
  );
}
