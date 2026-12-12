108 security checks. 0 failures. All of it running straight from flash.

I ported wolfHSM to the hardware security module of the TI AM263Px, and every number in this video was read live from a LaunchPad.

What the video shows:

🔐 Keys stay in hardware. wolfHSM runs inside the AM263Px's isolated HSM with its own crypto engines and key store. The Arm Cortex-R5F application only sends requests and gets results back.

⚡ The application executes in place from external OSPI flash in 8D mode. It uses 26% of its 1 MB flash window, and under load the RL2 cache serves 95.9% of instruction fetches from on-chip RAM.

⏱️ 105.3 ms from boot loader start to a ready console, 77.4 ms of which is the HSM firmware being loaded and started first.

✅ Results you can check. AES-GCM computed by the HSM matches the published test vector, ciphertext and tag. A P-256 key created inside the HSM signs, the signature verifies, and changing a single bit of the message makes verification fail.

🧪 A self-test that covers hashing, AES, key derivation, key storage, ECC, key wrapping, NVM and SHE: 108 passed, 0 failed, in about 20 seconds, with the code executing in place.

Under the hood: the key store is written through the chip's FOTA flash engine, so keys can be saved while code keeps running from the same flash. The board is driven by an 84-command UART console with a browser UI.

Thanks to the wolfSSL team for wolfHSM.

#EmbeddedSystems #HardwareSecurity #Cybersecurity #wolfSSL #AM263Px
