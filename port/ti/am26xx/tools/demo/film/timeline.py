# One timeline for picture and sound: narration starts, scene and cue times.
import json
d = json.load(open("vo/durations.json"))
# narration line -> start time (s); gaps chosen per beat
starts = {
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
vo = []
prev_end = 0
for k in starts:
    t = starts[k]
    assert t >= prev_end + 0.25, (k, t, prev_end)
    vo.append({"id": k, "t": t, "d": d[k]})
    prev_end = t + d[k]
cues = {
    # sound + picture events
    "title": 11.9, "arch_in": 15.0, "hsm_in": 18.6, "engines": [22.8, 23.6, 24.4, 25.4],
    "pkt": [28.3, 30.0, 31.6], "flash_in": 34.4, "host_in": 38.2, "to_gui": 39.4,
    "boot_focus": 46.4, "hsm_focus": 51.0, "xip_focus": 56.2, "flash_focus": 58.9,
    "rl2_cold": 61.6, "rl2_warm": 64.8,
    "aes_click": [69.6, 70.5, 71.6], "aes_run": 73.3, "aes_out": 74.6, "aes_tag": 76.0, "aes_ref": 75.0,
    "ecc_gen": 80.6, "ecc_key": 81.9, "ecc_sign": 85.9, "ecc_ok": 88.2, "ecc_edit": 89.6, "ecc_no": 91.2,
    "st_run": 94.0, "st_done": 109.6,
    "pay_in": 112.0, "pay": [112.6, 114.3, 116.6], "close_in": 118.8, "fade": 125.4,
}
end = 127.0
assert prev_end < end - 1.5
json.dump({"fps": 30, "duration": end, "vo": vo, "cues": cues}, open("timeline.json", "w"), indent=1)
for v in vo:
    print(f'{v["id"]:7s} {v["t"]:6.1f} - {v["t"]+v["d"]:6.1f}')
print("end", end)
