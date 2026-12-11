# Encode the rendered frames and the two mixes into the final films (-16 LUFS, -1.5 dBTP).
import json, re, subprocess
def norm(src, dst):
    r = subprocess.run(["ffmpeg", "-hide_banner", "-nostats", "-i", src, "-af", "loudnorm=I=-16:TP=-1.5:LRA=11:print_format=json", "-f", "null", "-"], capture_output=True, text=True).stderr
    j = json.loads(re.findall(r"\{[^{}]*\}", r)[-1])
    af = (f"loudnorm=I=-16:TP=-1.5:LRA=11:measured_I={j['input_i']}:measured_TP={j['input_tp']}:"
          f"measured_LRA={j['input_lra']}:measured_thresh={j['input_thresh']}:offset={j['target_offset']}:linear=true")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", src, "-af", af, "-ar", "48000", dst], check=True)
run = lambda *a: subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *a], check=True)
norm("mix_full.wav", "full_norm.wav"); norm("mix_nonarration.wav", "nonarr_norm.wav")
run("-framerate", "30", "-i", "frames/%05d.jpg", "-c:v", "libx264", "-preset", "slow", "-crf", "17", "-pix_fmt", "yuv420p", "-tune", "film", "video.mp4")
for a, o in (("full_norm.wav", "wolfhsm-am263px-film.mp4"), ("nonarr_norm.wav", "wolfhsm-am263px-film-no-narration.mp4")):
    run("-i", "video.mp4", "-i", a, "-c:v", "copy", "-c:a", "aac", "-b:a", "256k", "-shortest", "-movflags", "+faststart", o)
run("-i", "wolfhsm-am263px-film.mp4", "-c:v", "libx264", "-preset", "slow", "-crf", "24", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k", "-movflags", "+faststart", "wolfhsm-am263px-film-share.mp4")
print("done")
