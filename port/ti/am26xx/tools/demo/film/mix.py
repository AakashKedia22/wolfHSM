# Soundtrack: synthesised score + sound design + narration, ducked and mixed.
# Writes mix_full.wav (narration + music + effects) and mix_nonarration.wav (music + effects).
import json, wave, numpy as np

SR = 48000
TL = json.load(open("timeline.json"))
DUR = TL["duration"]
N = int(DUR * SR)
C = TL["cues"]
rng = np.random.default_rng(3)
WP = TL["warp"]
def W(o):  # old film time -> new time
    for (n0, o0), (n1, o1) in zip(WP, WP[1:]):
        if o1 > o0 and o0 <= o <= o1: return n0 + (o - o0) / (o1 - o0) * (n1 - n0)
    return WP[-1][0]
def M(n):  # new -> old
    for (n0, o0), (n1, o1) in zip(WP, WP[1:]):
        if n <= n1: return o0 + (n - n0) / (n1 - n0) * (o1 - o0) if n1 > n0 else o1
    return WP[-1][1]

def t_axis(n): return np.arange(n) / SR
def at(buf, t, sig, gain=1.0, new=False):  # t in old film time unless new=True
    i = int((t if new else W(t)) * SR)
    if i >= len(buf): return
    j = min(len(buf), i + len(sig))
    buf[i:j] += sig[: j - i] * gain
def env_adsr(n, a, r):
    e = np.ones(n); na, nr = int(a * SR), int(r * SR)
    if na: e[:na] = np.linspace(0, 1, na)
    if nr: e[-nr:] *= np.linspace(1, 0, nr)
    return e
def onepole_lp(x, fc):
    a = np.exp(-2 * np.pi * fc / SR); y = np.empty_like(x); s = 0.0
    for i in range(len(x)): s = (1 - a) * x[i] + a * s; y[i] = s
    return y
def midi(m): return 440.0 * 2 ** ((m - 69) / 12)

# ------------------------------------------------------------------ music
music = np.zeros(N)
# chord plan (MIDI notes), each held for its span with 2.5 s crossfades
D3, F3, A3, C4, E4 = 50, 53, 57, 60, 64
chords = [
    (0.0, 15.0, [38, 50, 57, 60, 64]),          # Dm9 (drone, hook)
    (15.0, 27.0, [46, 50, 53, 57, 62]),         # Bbmaj7 add9 - architecture
    (27.0, 40.0, [41, 48, 52, 57, 60]),         # Fmaj7
    (40.0, 55.3, [38, 50, 53, 57, 64]),         # Dm9  - overview
    (55.3, 68.9, [46, 53, 57, 60, 62]),         # Bbmaj9 - XIP
    (68.9, 79.0, [48, 52, 55, 59, 62]),         # Cmaj7 add9 - AES
    (79.0, 93.4, [41, 48, 53, 57, 64]),         # Fmaj7 - ECC
    (93.4, 112.0, [43, 50, 55, 58, 62]),        # Gm9 - self-test
    (112.0, 118.8, [46, 53, 57, 62, 65]),       # Bbmaj7 - payoff
    (118.8, 127.0, [38, 50, 57, 62, 66]),         # Dmaj add9 - close (resolution)
]
for (a, b, notes) in chords:
    s, e = max(0, W(a) - 1.2), min(DUR, W(b) + 1.3)
    n = int((e - s) * SR); tt = t_axis(n)
    seg = np.zeros(n)
    for k, m in enumerate(notes):
        f = midi(m)
        for det in (-0.12, 0.0, 0.13):
            ff = f * 2 ** (det / 12)
            ph = rng.uniform(0, 2 * np.pi)
            v = np.zeros(n)
            for h in range(1, 6):  # soft, few partials
                v += np.sin(2 * np.pi * ff * h * tt + ph * h) / (h ** 1.6)
            seg += v * (0.5 if k == 0 else 0.33)
    trem = 1 + 0.06 * np.sin(2 * np.pi * 0.11 * tt + a)
    seg *= trem * env_adsr(n, 2.2, 2.4)
    music[int(s * SR): int(s * SR) + n] += seg * 0.018
    a = s  # phase seed only

# hook riser into the title
n = int(10.5 * SR); tt = t_axis(n)
riser = np.sin(2 * np.pi * (220 + 660 * (tt / tt[-1]) ** 2) * tt) * (tt / tt[-1]) ** 3 * 0.01
riser += onepole_lp(rng.standard_normal(n), 2500) * (tt / tt[-1]) ** 4 * 0.05
at(music, W(C["title"]) - 10.5, riser, new=True)

# soft pulse (92 bpm) under the demonstration
bpm = 92; beat = 60 / bpm
kick_n = int(0.32 * SR); kt = t_axis(kick_n)
kick = np.sin(2 * np.pi * (52 + 40 * np.exp(-kt * 30)) * kt) * np.exp(-kt * 11)
k0, k1 = W(40.5), W(111.5); tb = k0
while tb < k1:
    g = 0.11 * min(1, (tb - k0) / 4) * min(1, (k1 - tb) / 3)
    at(music, tb, kick, g, new=True); tb += beat * 2

# bell arpeggio, very quiet, following the chords
def bell(f, dur=1.4):
    n = int(dur * SR); tt = t_axis(n)
    return (np.sin(2 * np.pi * f * tt) + 0.35 * np.sin(2 * np.pi * f * 2.76 * tt) * np.exp(-tt * 6)) * np.exp(-tt * 3.2)
step = beat / 2; b0, b1 = W(41.0), W(111.0); tb = b0; i = 0
while tb < b1:
    chord = [c for c in chords if c[0] <= M(tb) < c[1]][0][2]
    m = sorted(chord)[1:][i % 4] + 12
    g = 0.012 * min(1, (tb - b0) / 6) * min(1, (b1 - tb) / 3)
    at(music, tb, bell(midi(m)), g, new=True); tb += step; i += 1

# payoff swell and close resolution
n = int(7 * SR); tt = t_axis(n)
sw = sum(np.sin(2 * np.pi * midi(m) * tt) for m in (58, 65, 70, 74)) * np.sin(np.pi * tt / tt[-1]) * 0.006
at(music, 111.6, sw)

# simple reverb (exponential noise tail) on the music bus
ir_n = int(2.6 * SR); irt = t_axis(ir_n)
ir = rng.standard_normal(ir_n) * np.exp(-irt * 2.4); ir[0] = 1; ir /= np.sqrt(np.sum(ir ** 2))
L = 1 << int(np.ceil(np.log2(N + ir_n)))
wet = np.fft.irfft(np.fft.rfft(music, L) * np.fft.rfft(ir, L), L)[:N]
music = 0.7 * music + 0.45 * wet
# global music envelope: in from silence, out at the end
menv = np.ones(N); tt = t_axis(N)
menv *= np.clip((tt - TL["off"] + 0.3) / 1.5, 0, 1); menv *= np.clip((DUR - tt) / 2.5, 0, 1)
music *= menv * 1.6

# ------------------------------------------------------------------ sound design
sfx = np.zeros(N)
def whoosh(d=0.9, fc0=300, fc1=5000):
    n = int(d * SR); tt = t_axis(n); x = rng.standard_normal(n); y = np.empty(n); s1 = s2 = 0.0
    for i in range(n):
        fc = fc0 * (fc1 / fc0) ** (np.sin(np.pi * tt[i] / d) ** 2)
        a = np.exp(-2 * np.pi * fc / SR); s1 = (1 - a) * x[i] + a * s1; s2 = (1 - a) * s1 + a * s2; y[i] = s1 - s2 * 0.6
    return y * np.sin(np.pi * tt / d) ** 2
def impact():
    n = int(2.2 * SR); tt = t_axis(n)
    sub = np.sin(2 * np.pi * (34 + 50 * np.exp(-tt * 6)) * tt) * np.exp(-tt * 2.2)
    body = onepole_lp(rng.standard_normal(n), 600) * np.exp(-tt * 9) * 0.8
    return sub + body
def tick():
    n = int(0.06 * SR); tt = t_axis(n)
    return (np.sin(2 * np.pi * 2600 * tt) * 0.6 + np.sin(2 * np.pi * 5200 * tt) * 0.2) * np.exp(-tt * 90)
def blip(up=True):
    n = int(0.09 * SR); tt = t_axis(n); f0, f1 = (1100, 1700) if up else (1500, 1000)
    return np.sin(2 * np.pi * (f0 + (f1 - f0) * tt / tt[-1]) * tt) * np.exp(-tt * 30)
def shimmer():
    n = int(1.6 * SR); tt = t_axis(n)
    return sum(np.sin(2 * np.pi * f * tt) * np.exp(-tt * (2.2 + k)) for k, f in enumerate((1976, 2637, 3136, 3951))) * 0.25
def deny():
    n = int(0.42 * SR); tt = t_axis(n)
    a = np.sin(2 * np.pi * 330 * tt) * (tt < 0.16) + np.sin(2 * np.pi * 247 * tt) * (tt >= 0.18)
    return onepole_lp(a, 2400) * np.exp(-tt * 5)

W1 = whoosh(); W2 = whoosh(0.7, 400, 4000); IM = impact(); TK = tick(); SH = shimmer(); DN = deny()
# cold open (new time): hit on every cut, low drone under it, riser into the end card
CB = TL["cold"]["b"]
for i, b in enumerate(CB):
    at(sfx, max(0, b - 0.35), W2, 0.06, new=True) if b > 0 else None
    at(sfx, b + 0.01, IM, 0.42 if i < 3 else 0.3, new=True)
    at(sfx, b + 0.03, TK, 0.12, new=True)
n = int(TL["off"] * SR); tt = t_axis(n)
drone = sum(np.sin(2 * np.pi * midi(m) * tt + k) / (1 + k) for k, m in enumerate((38, 45, 50))) * env_adsr(n, 0.05, 0.9) * 0.03
drone *= 1 + 0.4 * np.sin(2 * np.pi * 1.9 * tt)
at(sfx, 0.0, drone, 1.0, new=True)
at(sfx, CB[3] + 0.1, SH, 0.06, new=True)
at(sfx, 1.2, W2, 0.05); at(sfx, 6.0, W2, 0.05)
at(sfx, C["title"] - 0.75, W1, 0.13); at(sfx, C["title"], IM, 0.5); at(sfx, C["title"] + 0.05, SH, 0.07)
for tt_ in (15.0, 15.8, C["hsm_in"]) + tuple(C["engines"]) + (C["flash_in"], C["flash_in"] + 1.2, C["host_in"]):
    at(sfx, tt_, TK, 0.09)
for p in C["pkt"]:
    at(sfx, p, blip(True), 0.06); at(sfx, p + 0.9, blip(False), 0.06)
for tr in (C["to_gui"] - 0.5, 55.0, 68.6, 78.7, 93.1, 111.6):
    at(sfx, tr, W2, 0.07)
for f in (42.6, C["boot_focus"], C["hsm_focus"], C["xip_focus"], C["flash_focus"], C["rl2_cold"] + 0.3, C["rl2_warm"] + 0.2,
          C["aes_out"], C["aes_tag"], C["ecc_key"], C["ecc_sign"], C["ecc_edit"], C["st_done"]):
    at(sfx, f, TK, 0.1)
for f in (C["boot_focus"], C["aes_ref"] + 0.4, C["ecc_ok"], C["st_done"]):
    at(sfx, f + 0.05, SH, 0.05)
at(sfx, C["ecc_no"], DN, 0.11)
at(sfx, C["pay_in"], IM, 0.28)
for p in C["pay"]:
    at(sfx, p, TK, 0.08)
at(sfx, C["close_in"], IM, 0.32); at(sfx, C["close_in"] + 0.1, SH, 0.06)

# ------------------------------------------------------------------ narration
def read_wav(path):
    with wave.open(path) as w:
        x = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(np.float64) / 32768
        assert w.getframerate() == SR
    return x
vo = np.zeros(N)
for v in TL["vo"]:
    x = read_wav(f"vo/{v['id']}.wav")
    rms = np.sqrt(np.mean(x[np.abs(x) > 0.01] ** 2) + 1e-12)
    at(vo, v["t"], x * (0.1 / rms), new=True)

# ducking: music and effects dip under the voice
act = np.convolve(np.abs(vo) > 0.01, np.ones(int(0.05 * SR)) / int(0.05 * SR), mode="same") > 0.02
duck = onepole_lp(act.astype(np.float64), 3.0)
duck = np.clip(duck * 1.6, 0, 1)
bed = music * (1 - 0.5 * duck) + sfx * (1 - 0.25 * duck)

def write(path, x):
    x = np.clip(x, -0.99, 0.99)
    st = np.stack([x, x], axis=1)
    with wave.open(path, "w") as w:
        w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR)
        w.writeframes((st * 32767).astype(np.int16).tobytes())
write("mix_full.wav", bed + vo)
write("mix_nonarration.wav", music + sfx)
print("peak full", float(np.max(np.abs(bed + vo))), "peak bed", float(np.max(np.abs(music + sfx))))
