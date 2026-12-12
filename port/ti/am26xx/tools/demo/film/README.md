# Product film pipeline

Rebuilds `wolfhsm-am263px-film-3min.mp4` (3:06, 1920x1080) from the live board: a 5 s cold open
of real results, then the story from the start, paced with holds on every measured value. See
`FILM_NOTES.md` for the narrative, scene breakdown and accuracy notes.

Needs: macOS (`say` for the narration), Google Chrome, Node 18 or later, Python 3 with numpy,
ffmpeg, and, for the capture step only, the board running the wolfHSM console with the web
bridge connected (`python3 tools/wh_console_web.py --port-uart <uart> --reset-cmd "<reset>"`).
The console firmware and the bridge are on branch `wolfhsm-am263px-console-app`; the XIP build
the film shows is on branch `port-wolfhsm-test-suite-to-xip` (`tools/xip`).

```sh
npm install                 # playwright-core (uses the installed Chrome) and the fonts
node cap.mjs src            # reset the board, record the GUI at 4K, log element positions
python3 vo.py               # narration per line from script.json (or drop in recorded WAVs)
python3 timeline.py         # narration and cue times -> timeline.json
node render.mjs chk 13,47.5,91.5,122   # spot-check a few frames
node render.mjs frames      # all frames (about 4 minutes)
python3 mix.py              # synthesised score, sound design, narration, ducking
python3 assemble.py         # loudness normalisation, the films and a LinkedIn/share copy
python3 captions.py         # linkedin/*.srt captions from the narration timing
```

Files:

- `cap.mjs`: drives the real console against the board through the bridge (fresh boot, overview
  stills, AES-GCM, ECC and self-test clips) and logs the rectangle of every highlighted control,
  so zooms and focus boxes land on the real UI.
- `script.json`, `vo.py`: narration.
- `timeline.py`: one timeline for picture and sound. The picture cues are written for the
  original 2:07 pacing; a time map (`warp`, new time to that time) slows sections down and
  holds the frame after each reveal, and `film.html` and `mix.py` both go through it.
- `film.html`: the compositor; `render(t)` draws every element for time t (hook, title, the
  illustrative architecture diagram, GUI shots with camera moves, focus boxes, callouts,
  payoff, close).
- `render.mjs`: renders it frame by frame in headless Chrome.
- `mix.py`, `assemble.py`: soundtrack and final encode.
- `captions.py`, `linkedin/`: captions (SRT) and the post text for LinkedIn.

When the console UI or the firmware changes, recapture (`cap.mjs`) and check every value shown
in the cut against the new run before rendering.
