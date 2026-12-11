export const isHex = (s: string) => s.length > 0 && s.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(s);

/** 8-character groups for reading; the copy keeps the plain string */
export function groups(hex: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < hex.length; i += 8) out.push(hex.slice(i, i + 8));
  return out;
}

export function textToHex(t: string): string {
  return Array.from(new TextEncoder().encode(t))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function hexToText(h: string): string | null {
  if (!isHex(h)) return null;
  const bytes = new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
  const s = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  return /^[\x20-\x7e]*$/.test(s) ? s : null;
}

export function byteCount(v: string): number | null {
  const s = v.replace(/\s+/g, "");
  if (s === "" || s === "-") return 0;
  return isHex(s) ? s.length / 2 : null;
}
