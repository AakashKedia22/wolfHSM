# 3-minute cut: a 5 s cold open, then the 2:07 film played through a time map.
# The map ("warp") is new time -> old time, piecewise linear: slope < 1 slows a
# section down, a flat piece holds the picture so a value can be read.
# Picture cues stay in old time (film.html maps them); audio gets new times.
import json
d = json.load(open("vo/durations.json"))
OFF = 5.0
OLD_END = 127.0
slopes = [(0.0, 39.4, 1.2), (39.4, 112.0, 1.08), (112.0, OLD_END, 1.25)]  # old range, new s per old s
holds = {  # old time just after a reveal -> hold (s)
    13.9: 1.0,                   # title
    26.4: 1.0,                   # engines + key store
    38.9: 1.5,                   # whole architecture
    47.6: 2.5, 52.2: 2.5,        # 105.3 ms, 77.4 ms
    57.2: 2.0, 59.9: 1.8,        # 0x6010 FEEA, 26 %
    62.5: 2.0, 66.0: 3.0,        # cold cache, 95.9 %
    77.0: 3.0,                   # AES ciphertext + tag vs reference
    82.9: 2.0, 86.9: 2.0, 89.0: 1.4, 92.2: 3.0,  # key, signature, valid yes, valid no
    110.8: 3.0,                  # 108 passed
    118.1: 2.0,                  # payoff tiles
    123.7: 2.5,                  # close facts
}
def slope(o):
    for a, b, k in slopes:
        if a <= o < b: return k
    return slopes[-1][2]
warp = [[0.0, 0.0], [OFF, 0.0]]
new, old = OFF, 0.0
for b in sorted(set([s[1] for s in slopes] + list(holds))):
    new += (b - old) * slope(old); old = b; warp.append([round(new, 4), b])
    if b in holds: new += holds[b]; warp.append([round(new, 4), b])
end = new + 0.0
def W(o):  # old -> new (first time the picture reaches o)
    for (n0, o0), (n1, o1) in zip(warp, warp[1:]):
        if o1 > o0 and o0 <= o <= o1: return n0 + (o - o0) / (o1 - o0) * (n1 - n0)
    raise ValueError(o)

starts_old = {
    "hook1": 1.6, "hook2": 6.4,
    "arch1": 15.6, "arch2": 22.0, "arch3": 27.2, "arch4": 33.9,
    "boot1": 40.4, "boot2": 45.4, "boot3": 50.2,
    "mem1": 55.8, "mem2": 61.4,
    "aes1": 69.2,
    "ecc1": 79.2, "ecc2": 83.7, "ecc3": 89.2,
    "test1": 93.8, "test2": 105.0,
    "pay1": 112.6,
    "close1": 119.6,
}
vo = [{"id": "cold1", "t": 0.5, "d": d["cold1"]}]
prev_end = 0.5 + d["cold1"]
assert prev_end < OFF - 0.6
for k, o in starts_old.items():
    t = round(W(o), 3)
    assert t >= prev_end + 0.3, (k, t, prev_end)
    vo.append({"id": k, "t": t, "d": d[k]}); prev_end = t + d[k]
assert prev_end < end - 1.5, (prev_end, end)
cues = {  # old time; mix.py and film.html map them
    "title": 11.9, "arch_in": 15.0, "hsm_in": 18.6, "engines": [22.8, 23.6, 24.4, 25.4],
    "pkt": [28.3, 30.0, 31.6], "flash_in": 34.4, "host_in": 38.2, "to_gui": 39.4,
    "boot_focus": 46.4, "hsm_focus": 51.0, "xip_focus": 56.2, "flash_focus": 58.9,
    "rl2_cold": 61.6, "rl2_warm": 64.8,
    "aes_click": [69.6, 70.5, 71.6], "aes_run": 73.3, "aes_out": 74.6, "aes_tag": 76.0, "aes_ref": 75.0,
    "ecc_gen": 80.6, "ecc_key": 81.9, "ecc_sign": 85.9, "ecc_ok": 88.2, "ecc_edit": 89.6, "ecc_no": 91.2,
    "st_run": 94.0, "st_done": 109.6,
    "pay_in": 112.0, "pay": [112.6, 114.3, 116.6], "close_in": 118.8, "fade": 125.4,
}
cold = {"b": [0.0, 1.55, 3.05, 4.15], "out": 4.75}  # new time
json.dump({"fps": 30, "duration": round(end, 3), "off": OFF, "warp": warp, "vo": vo, "cues": cues, "cold": cold},
          open("timeline.json", "w"), indent=1)
for v in vo:
    print(f'{v["id"]:7s} {v["t"]:6.1f} - {v["t"]+v["d"]:6.1f}')
print("end", round(end, 2))
