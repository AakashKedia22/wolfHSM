# Narration from script.json with the macOS voice "Daniel": vo/<id>.wav (48 kHz mono)
# and vo/durations.json. Replace the WAVs with a recorded voice before timeline.py
# for a human narration; keep the file names.
import json, os, subprocess, sys
voice = sys.argv[1] if len(sys.argv) > 1 else "Daniel"
os.makedirs("vo", exist_ok=True)
out = {}
for k, txt in json.load(open("script.json")):
    rate = "172" if k == "cold1" else "150"  # punchy cold open, unhurried narration
    subprocess.run(["say", "-v", voice, "-r", rate, "-o", f"vo/{k}.aiff", txt], check=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", f"vo/{k}.aiff", "-ar", "48000", "-ac", "1", f"vo/{k}.wav"], check=True)
    out[k] = round(float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", f"vo/{k}.wav"])), 3)
json.dump(out, open("vo/durations.json", "w"), indent=1)
print(out, "total", round(sum(out.values()), 1))
