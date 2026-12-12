# wolfHSM on the TI AM263Px: film notes

Final cut: `wolfhsm-am263px-film.mp4` (2:07, 1920x1080, 30 fps, H.264, AAC 48 kHz, -16 LUFS).
Alternate: `wolfhsm-am263px-film-no-narration.mp4` (same picture, music and sound design only, for a human voiceover).

All GUI footage was recorded on 2026-12-11 from the real wolfHSM console driving a real AM263Px LaunchPad (fresh boot, console firmware executing in place from OSPI flash with RL2), at 4K so zooms stay sharp. No screen was redesigned; zooms, crops, dimming, focus boxes and callouts are overlays.

## Narrative structure

1. **Hook.** A device needs one place where secrets stay secret, and on the AM263Px that place is in the silicon. Title.
2. **Architecture.** The isolated security subsystem next to the R5F cores: wolfHSM, crypto engines and key store, requests in and results out, and the application executing in place from OSPI flash through RL2.
3. **Demonstration**, the five strongest results from the real console:
   - Boot measured live: 105.3 ms, mostly the HSM firmware (77.4 ms).
   - Execute in place: code at 0x6010 FEEA in flash, 26% of the 1 MB window; RL2 cold after boot, then 95.9% hits during the self-test.
   - AES-GCM computed by the HSM matches the published test vector (ciphertext and tag).
   - A P-256 key created inside the HSM and used by ID: sign, verify (valid: yes), change one bit, verify (valid: no).
   - Self-test from a fresh boot: 108 passed, 0 failed, 20 s.
4. **Payoff.** Three real results: key held in hardware, verified against published standards, altered data rejected.
5. **Close.** "Security you can verify." with the measured facts.

## Scene breakdown

Times of the 3-minute cut (the narration lines are unchanged apart from the cold open):

| Time | Scene |
|---|---|
| 0:00-0:05 | Cold open: real frames, "108 passed. 0 failed.", "105.3 ms", "Signature rejected.", end card; narration "A hundred and eight checks. Zero failures." |
| 0:05-0:19 | Hook, from the start of the story |
| 0:19-0:24 | Title |
| 0:24-0:56 | Architecture |
| 0:56-1:18 | Live overview (holds on 105.3 ms and 77.4 ms) |
| 1:18-1:41 | Execute in place (holds on 0x6010 FEEA, 26%, cold cache, 95.9%) |
| 1:41-1:55 | AES-GCM (hold on ciphertext and tag against the reference) |
| 1:55-2:19 | ECC P-256 (holds on key, signature, valid: yes, valid: no) |
| 2:19-2:42 | Self-test (labelled time-lapse, recomputed for this pacing; hold on 108 passed) |
| 2:42-2:53 | Payoff |
| 2:53-3:06 | Close |

The original 2:07 breakdown, which the picture cues in `film.html` still use as their time base:

| Time | Scene | Picture | Narration |
|---|---|---|---|
| 0:00-0:12 | Hook | Generated: circuit traces converge on the AM263Px; the chip lights up | "Every connected device needs one place where its secrets stay secret. On the TI AM263Px, that place is built into the silicon." |
| 0:12-0:15 | Title | wolfHSM, on the TI AM263Px; impact | (music) |
| 0:15-0:40 | Architecture | Generated, labelled "Illustrative diagram": device, R5F cores, isolated HSM, AES / ECC (PKA) / TRNG / key store, request and result packets, OSPI flash, execute in place, RL2, host PC over UART | "Beside the Arm Cortex-R5F application cores ... straight from external OSPI flash." |
| 0:40-0:55 | Live overview | Console overview (real); focus on live device info, 105.3 ms, HSM runtime 77.4 ms | "Our console connects ... before the application." |
| 0:55-1:09 | Execute in place | Overview (real): code address, flash use 26%, RL2 cold, then RL2 during the self-test 95.9% | "The code runs in place from flash ... never touch the flash." |
| 1:09-1:19 | AES-GCM | Real clip: inputs typed, result; reference card with the published vector, checkmarks appear as each value is highlighted | "Every result can be checked ... ciphertext, and tag." |
| 1:19-1:33 | ECC P-256 | Real clip: key created (session-key chip), signed, verified (valid: yes), one bit changed, rejected (valid: no) | "Keys are created inside the HSM ... verification fails." |
| 1:33-1:52 | Self-test | Real clip, time-lapse 1.4x (labelled), LED grid fills; 108 passed, 0 failed, 20 s | "The self-test drives every feature ... all executing in place from flash." |
| 1:52-1:59 | Payoff | Three tiles cropped from the real results | "Keys held in hardware. Results verified against published standards. Altered data rejected." |
| 1:59-2:07 | Close | Title, statement, measured facts; fade | "wolfHSM on TI AM263Px. Security you can verify." |

## Generated visuals (explanatory, not footage)

- Hook: animated circuit traces, travelling pulses and a stylised AM263Px package. Conceptual.
- Title and closing cards.
- Architecture diagram with packet animation, labelled "Illustrative diagram" on screen. Blocks shown are those present in this system: R5F application cores (wolfHSM client), isolated security subsystem with the hardware security module (wolfHSM server), AES engine, ECC (PKA), TRNG, key store, secure IPC, RL2 flash cache, OSPI flash (8D), host PC with the wolfHSM console over UART.
- Overlays: lower thirds, focus boxes, callouts, the published AES-GCM test-vector card (values from the GCM specification's test case 2), time-lapse badge, payoff tiles (crops of real frames).
- Soundtrack: synthesised score and effects (no stock audio). Narration: macOS synthetic voice (Daniel, en_GB).

## Accuracy notes

- Not shown because the material does not contain them: BMC, server PSU, certificate chains or root CA validation, post-quantum cryptography, secure key exchange, and secure boot. The SHE secure-boot check on this board reports no secure boot (no BOOT_MAC_KEY), so the film makes no secure-boot claim.
- "Isolated hardware security module" refers to the AM263Px HSM subsystem; the diagram does not name the HSM CPU core, to avoid an unverified claim.
- "Keys created inside the HSM and used by reference": the demo key is generated in the HSM key cache and used by ID. It is not a non-exportable key; the film does not claim keys can never leave the HSM.
- Hardware engines: the diagram shows AES, ECC (PKA) and TRNG engines, which this wolfHSM build uses (WH_HW_CRYPTO=yes). SHA runs in software on the HSM and is not drawn as an engine.
- "More than nine in ten fetches never touch the flash" is the RL2 hit rate measured over the self-test interval (95.9%); just after boot the cache is cold (about 50% hits), which the film shows first.
- Boot time covers boot loader start to console ready; the ROM stage before the boot loader is not measured or claimed.
- Self-test numbers are from a fresh boot: 108 passed, 0 failed, 4 informational items (board provisioning and once-per-boot SHE steps), 20 s. The informational items are not called failures or hidden; they are simply not discussed.
- The voice is a synthetic macOS voice; premium or human narration is recommended for customer release. The script is in `script.json`.
