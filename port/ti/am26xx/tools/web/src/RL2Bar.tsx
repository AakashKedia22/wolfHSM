// RL2 cache: hits against misses as one stacked bar with both percentages

export function RL2Bar({ hits, miss, label, size = "lg" }: { hits: number; miss: number; label: string; size?: "lg" | "sm" }) {
  const total = hits + miss;
  const hp = total ? (100 * hits) / total : 0;
  const mp = total ? 100 - hp : 0;
  const pct = (v: number) => (v >= 99.95 || v === 0 ? v.toFixed(0) : v.toFixed(1)) + "%";
  return (
    <div className={"rl2bar " + size}>
      <div className="rl2bar-head">
        <span>{label}</span>
        <span className="muted">{total ? `${total.toLocaleString()} fetches` : "no fetches yet"}</span>
      </div>
      <div
        className="rl2track"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(hp)}
        aria-label={`${label}: ${pct(hp)} hits, ${pct(mp)} misses`}
      >
        {total > 0 && (
          <>
            <span className="seg hit" style={{ width: `${hp}%` }}>
              {hp >= 12 && <b>{pct(hp)} hit</b>}
            </span>
            <span className="seg miss" style={{ width: `${mp}%` }}>
              {mp >= 12 && <b>{pct(mp)} miss</b>}
            </span>
          </>
        )}
      </div>
      <div className="rl2legend">
        <span><i className="sw hit" />Hits, served from the RL2 RAM bank <b>{hits.toLocaleString()}</b> ({pct(hp)})</span>
        <span><i className="sw miss" />Misses, fetched from OSPI flash <b>{miss.toLocaleString()}</b> ({pct(mp)})</span>
      </div>
    </div>
  );
}
