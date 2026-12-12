# LinkedIn captions: linkedin/wolfhsm-am263px-film-3min.srt from the narration timing in
# timeline.json, with the written form of each line (LinkedIn autoplays muted).
import json, textwrap
TL = json.load(open("timeline.json"))
written = {
 "cold1": "108 checks. Zero failures.",
 "hook1": "Every connected device needs one place where its secrets stay secret.",
 "hook2": "On the TI AM263Px, that place is built into the silicon.",
 "arch1": "Beside the Arm Cortex-R5F application cores sits an isolated hardware security module.",
 "arch2": "It runs wolfHSM, with its own crypto engines and its own key store.",
 "arch3": "The application sends requests. The HSM does the cryptography, and returns results.",
 "arch4": "And the application itself executes in place, straight from external OSPI flash.",
 "boot1": "Our console connects over the board's UART, and reads the device live.",
 "boot2": "From boot loader to a ready console: 105 milliseconds.",
 "boot3": "Most of that is the HSM firmware, loaded and started before the application.",
 "mem1": "The code runs in place from flash, using about a quarter of its 1 MB window.",
 "mem2": "An RL2 cache keeps hot code in on-chip RAM. Under load, more than nine in ten fetches never touch the flash.",
 "aes1": "Every result can be checked. AES-GCM, computed by the HSM, matches the published test vector: ciphertext, and tag.",
 "ecc1": "Keys are created inside the HSM, and used by reference.",
 "ecc2": "It signs with a P-256 key it holds, and the signature verifies.",
 "ecc3": "Change a single bit of the message, and verification fails.",
 "test1": "The self-test drives every feature: hashing, AES, key derivation, key storage, ECC, key wrapping, NVM, and SHE.",
 "test2": "More than a hundred checks. No failures. About twenty seconds, all executing in place from flash.",
 "pay1": "Keys held in hardware. Results verified against published standards. Altered data rejected.",
 "close1": "wolfHSM on TI AM263Px. Security you can verify.",
}
def ts(x):
    ms = int(round(x * 1000)); h, ms = divmod(ms, 3600000); m, ms = divmod(ms, 60000); s, ms = divmod(ms, 1000)
    return f"{h:02}:{m:02}:{s:02},{ms:03}"
out, n = [], 1
for v in TL["vo"]:
    lines = textwrap.wrap(written[v["id"]], 42)
    chunks = [lines[i:i + 2] for i in range(0, len(lines), 2)]
    tot = sum(len(" ".join(c)) for c in chunks); t = v["t"]
    for c in chunks:
        d = v["d"] * len(" ".join(c)) / tot
        out.append(f"{n}\n{ts(t)} --> {ts(t + d + (0.4 if c is chunks[-1] else 0))}\n" + "\n".join(c) + "\n"); n += 1; t += d
open("linkedin/wolfhsm-am263px-film-3min.srt", "w").write("\n".join(out))
print(n - 1, "cues")
