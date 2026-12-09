# wolfHSM port: TI AM26xx (AM263Px)

This port runs the wolfHSM server inside the TI TIFS HSM runtime (HSMRt) on the
HSM Cortex-M4, as one more service next to the baseline TIFS services. wolfHSM
clients run on the R5F cores and reach the server through the TI HSM client
driver (MCU+ SDK `HsmClient`). It is tested on the AM263Px LaunchPad (HS-SE),
booted over UART.

## Architecture

### Message path

A wolfHSM request frame is carried as the payload of one `HSM_MSG_WOLFHSM_SERVICE`
(serType `0xA002`) message:

```
R5F (client)                                         HSM (Cortex-M4, TIFS)
  wh_Client_*()
    -> wolfHSM comm
       -> transport Send:
          HsmClient_WolfHsmService() ---- SIPC ---> HsmServer_WolfHsmServiceHandler()
                                                      -> service router
                                                         (svcId, checks, copies)
                                                      -> wh_Am26xx_ServerWolfHsmSvc()
                                                      -> wh_Server_HandleRequestMessage()
  transport Recv: response frame <------- SIPC ACK --- response in HSM private memory
```

- Client: `port/ti/am26xx/wh_transport_am26xx_client.c` sends each frame with
  `HsmClient_WolfHsmService()` (MCU+ SDK, `security_common/drivers/hsmclient/hsmclient.c`).
  The call blocks until the HSM has answered. `Recv` returns the stored response.
- Router: `source/modules/hsmserver/hsm_wolfhsm_service_router.{c,h}`, a TIFS
  module kept in the separate `wolfhsm-tifs-am263px` repository (see Changes in
  the TI SDK trees). It dispatches on `svcId` (`HSM_WOLFHSM_SVC_ID_WOLFHSM`, `0x0001`) and
  checks the request and response buffers with the TIFS memory validator. It
  computes CRC16 over the args struct and over both payloads. It copies the
  request into HSM-private buffers before the handler runs, so the client cannot
  change it. Handler failure is reported in `crcResp` with
  `HSM_WOLFHSM_ERR_HANDLER_FAILED`.
- Server: `port/ti/am26xx/wh_am26xx.h` and `wh_transport_am26xx_server.c`.
  `wh_Am26xx_ServerWolfHsmSvc()` picks the channel by the SIPC core ID that
  came from the mailbox, not from the payload, and runs one frame through
  `wh_Server_HandleRequestMessage()`.

### Requests and channels

- Requests are handled in the SIPC ISR, one at a time, like the other TIFS
  services. One request buffer and one response buffer are shared by all
  channels.
- There is one wolfHSM server context per client core, listed in
  `WH_AM26XX_HSMRT_CLIENT_CORES` (default `{CORE_ID_R5FSS0_0}`). Each channel
  accepts only the wolfHSM client ID set by `WH_AM26XX_HSMRT_CLIENT_ID` (default 1).
- A COMM CLOSE disconnects the server context. A frame arriving later on that
  channel reconnects it. The server still requires COMM INIT first.

### Crypto

- Crypto uses the normal wolfHSM crypto API. On the HSM, wolfCrypt uses the
  hardware through the wolfSSL TI AM26xx port
  (`wolfcrypt/src/port/ti-am26xx`), with `WH_HW_CRYPTO=yes` (the default):

  | Algorithm | Runs on | How |
  |---|---|---|
  | AES ECB/CBC/CTR/GCM/direct | DTHE | `WOLFSSL_TI_CRYPT`: `ti-aes.c`, `ti-gcm.c` replace `aes.c` |
  | AES-CMAC, CMAC-KDF | DTHE (block cipher) | software `cmac.c` / `kdf.c` over the DTHE AES |
  | ECC P-256 sign/verify/ECDH/keygen/make-pub/key check | PKA | `WOLFSSL_TI_ECC`: crypto callback device `WOLFSSL_TI_PKA_DEV_ID`, the server `devId` |
  | RSA up to 2048 bits (optional, `WH_RSA=yes`) | PKA | `WOLFSSL_TI_RSA`: `ti-rsa.c`. Public and private modular exponentiation, with software blinding (`WOLFSSL_TI_RSA_BLINDING`) and the port's fault check. Padding, ASN.1 and key generation stay in software `rsa.c` |
  | RNG seed | TRNG | `WOLFSSL_TI_RNG`: `wolfSSL_TI_GenerateSeed()` feeds Hash_DRBG |
  | SHA-2, HMAC, HKDF, Curve25519 | software | see below |

  With `WOLF_CRYPTO_CB_ONLY_ECC`, wolfCrypt's software ECC math is compiled out (about 15 KB). Every ECC operation must go through the TI port (`ti-ecc.c`). The port's key check (`tiEccCheckPub`) does the range and point-on-curve checks with mp_int arithmetic, and d*G == Q on the PKA.

  With `WH_RSA=yes`, RSA key generation runs in software on the HSM M4, because TIFS does not implement PKA key generation. It takes on the order of a minute or more per 2048-bit key. It runs inside the HSM server interrupt, so other HSM services and clients wait meanwhile. Prefer generating RSA keys elsewhere and importing them if that matters.

- SHA-2 stays in software. `WOLFSSL_TI_HASH` replaces `wc_Sha256` and the
  other hash structures with the port's own, but the wolfHSM server restores
  the client's hash state into the software structure (`digest`, `loLen`,
  `hiLen`, `buffLen`) between requests. `ti-hmac.c` also does not provide
  HKDF. Curve25519 has no PKA path in the port.
- HSMRt opens DTHE, TRNG and PKA instance 0 in `main_nortos.c`
  (`gShaHandle`, `gRngHandle`, `gAsymCryptHandle`). The port uses those
  handles (`WOLFSSL_TI_EXTERN_HANDLES`) and never opens or closes them. TIFS
  services and wolfHSM requests both run from the HSM server interrupt, so
  they never use the engines at the same time.
- `WH_HW_CRYPTO=no` builds all-software wolfCrypt, seeded from the TRNG through
  the TIFS RNG module (`wh_Am26xx_GenerateSeed()` in `tifs/wh_am26xx_hsmrt.c`).
- On the R5F, the client wolfCrypt seed (`wh_Am26xx_ClientGenerateSeed()`,
  `mcu/wh_am26xx_client_seed.c`) pulls raw TRNG bytes from the HSM through
  `HsmClient_getRandomNum()`.

### Other HSM services

Services other than crypto use one wolfHSM custom callback
(`WH_AM26XX_SVC_CB_ID`, `wh_am26xx_svc*.c`). It dispatches on `svcId` and
`subSvcId`, the same way the TIFS crypto service dispatches on `algoId`.
Arguments travel inline in the callback buffer, so the server does not
dereference client pointers for these services.

| svcId | Service | Sub-services |
|---|---|---|
| `0x0001` | VERSION: HSMRt and wolfHSM versions | none |
| `0x0002` | UID: device unique ID (64 bytes) | none |
| `0x0003` | OTP: extended OTP (eFuse) rows | GET_ROW_COUNT, READ_ROW, GET_ROW_PROT; WRITE_ROW and LOCK_ROW only with `WH_AM26XX_SVC_ENABLE_OTP_WRITE` |
| `0x0004` | SWREV: software revision (anti-rollback) | READ; WRITE only with `WH_AM26XX_SVC_ENABLE_SWREV_WRITE` |
| `0x0005` | DEVKEY: device key status (read-only, see Device keys) | none |
| `0x0006` | KEYRING: sealed NVM keyring export for persistence | STATUS, EXPORT, READ (see Key persistence in OSPI) |
| `0x0007` | DICE: measured boot chain and attestation token | STATUS, L0, EXTEND, SEAL, PUBKEY, TOKEN, READ (see DICE) |
| `0x8000` and up | Application services | Registered with `wh_Am26xx_SvcRegisterHandler()` |

OTP writes and locks are irreversible eFuse writes. Keep
`WH_AM26XX_SVC_ENABLE_OTP_WRITE` off unless that is intended.

### SHE

AutoSAR SHE runs in the HSM server. It is on by default (`WH_SHE=yes`). That
sets `WH_AM26XX_SHE`, and `config/wolfhsm_cfg_common.h` then defines
`WOLFHSM_CFG_SHE_EXTENSION`.

- One SHE context per client channel, in extension RAM. The key cache has 16
  slots with SHE (9 without).
- Without `WH_SHE_TEST`, the HSM SHE UID is read-only. It is the first 15 bytes
  of the device unique ID that the ROM passes to TIFS (`gAssetInfo.uniqueID`,
  the same source as the UID service). `getUidCb` in `tifs/wh_am26xx_hsmrt.c`
  supplies it. `WH_SHE_SET_UID` then returns write-protected. This production
  path is build-tested only.
- `WH_SHE_TEST=yes` (HSM default `no`; the client sets it with
  `WOLFHSM_TEST=suite` or `shepersist`) adds `WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT`. That is
  key pre-programming that bypasses the M1-M5 update protocol. It also makes
  the HSM SHE UID settable once per boot (in-context UID, not persisted). Test
  images only, never production.
- SHE keys live in the RAM-sim NVM, in extension RAM. They survive a reset only
  through the keyring (see Key persistence in OSPI). The firewall keeps other
  cores out (see Device keys).
- The suite's R5F local server also gets a SHE context.

### Device keys

The device keys come from one hardware root. Only the HSM uses the root. Clients
never see it or the derived keys.

- Root: the device KEK on the DTHE key bus. The HSM uses it only inside the TIFS
  SP 800-108 CMAC KDF (`KDF_deriveCMACCBC`, KEK mode).
- Label: `0xA5 || "wolfHSM" || purpose || version`. `version` is
  `WH_AM26XX_DEVKEY_VERSION` (1 now).
- Context: the first 32 bytes of the device UID.
- Derived keys live only in HSM private RAM (`.bss`). They are never in OCRAM.

Domain separation. This TIFS change needs `HSM_WOLFHSM_SERVICE_ENABLED`. The TIFS
DKEK service (`HSM_MSG_GET_DKEK`, `HsmClient_getDKEK`) refuses any client label
whose first byte is `0xA5` (`HSM_WOLFHSM_KDF_DOMAIN` in
`hsm_wolfhsm_service_router.h`). The KDF input starts with the first label byte,
so no client can reproduce a wolfHSM derivation. Normal DKEK labels still work.

Purposes:

| Value | Purpose | Status |
|---|---|---|
| `0x01` | STORE | In use. Seals the NVM keyring image (see Key persistence in OSPI). |
| `0x02` | WRAP | In use. wolfHSM keywrap server key. |
| `0x03` | SHE_SECRET | Reserved. SHE SECRET_KEY derived from the KEK (P4). |
| `0x04` | DICE_UDS | In use. DICE unique device secret (see DICE). Derived on demand into a stack buffer of the DICE service and zeroized there, never stored. |

Device wrap key. It is a fixed, by-value port key, ID 1
(`WH_AM26XX_PORTKEY_DEVWRAP`). Clients use `WH_CLIENT_KEYID_MAKE_PORT(1)`. All
clients share it. Its usage is WRAP only. It is trusted: clients can wrap and
unwrap with it, so blobs are bound to this device. Clients cannot read, export,
replace or destroy it.

The server crypto callback `_ServerCryptoCb` (`tifs/wh_am26xx_hsmrt.c`) serves the
key to the keywrap code. It handles `WC_ALGO_TYPE_KEYSTORE` export requests
itself. It passes everything else to the TI PKA callback
(`wolfSSL_TI_PkaCryptoCb`, public in the TI port).

Build needs:

- `WOLFHSM_CFG_PORTKEY` (`config/wolfhsm_cfg_common.h`).
- `WOLF_CRYPTO_CB_KEYSTORE` and `WOLF_PRIVATE_KEY_ID` (`config/user_settings_common.h`).
- All of the above on both sides, and `wc_keystore.c`.

Isolation. At init, before anything is written there, the HSM rewrites OCRAM
bank 1 firewall region 0 (`0x70080000`-`0x700FFFFF`, the extension RAM) to
HSM-only:

| Setting | Value |
|---|---|
| AID mask | M4 only (`0x2`). No external AID. |
| Execute | No. |
| Debug access | No, unless `WH_AM26XX_EXT_RAM_DEBUG_ACCESS`. |

The HSM reads the settings back. If the readback fails, the wolfHSM service does
not start.

The TIFS firewall service's secure-asset exclusion list includes the extension
RAM, so clients cannot reopen it. The router refuses args, request and response
pointers into it. The bounds come from the fragment as
`HSM_WOLFHSM_EXT_RAM_BASE` and `HSM_WOLFHSM_EXT_RAM_SIZE`.

Status. The read-only port service `WH_AM26XX_SVC_DEVKEY` (`0x0005`,
`wh_Am26xx_SvcGetDevKeyStatus`) reports:

- flags: keys derived and self-test, firewall, port key
- firewall readback: AID mask and permission bits
- key version
- key load: state, store sequence, NVM objects restored and refused (see Key persistence in OSPI)

It never returns key material.

Remaining phases:

| Phase | Scope | Status |
|---|---|---|
| P4 | SHE SECRET_KEY from the KEK | Decided. Needs a manufacturing-only export policy, so a backend can authorise the first M1-M5 loads. |
| P5 (option a) | NVM at rest: the NVM keyring sealed under the storage key, stored in OSPI | Done. Covers all NVM objects, including SHE keys. See Key persistence in OSPI. |
| P5 (rollback) | Rollback protection | Not done. A monotonic counter is left out by decision. |

### Key persistence in OSPI

Keys and NVM objects that the application stores can survive a reset. The model
follows TIFS `keyringInit` on F29H85x and F29P32x, which keep the key store in
HSM-internal flash. AM263Px has no such flash, so the store sits in OSPI NOR
flash, owned by the R5F application.

The store holds one sealed keyring, not one blob per key. The HSM seals all NVM
objects into one image, and the R5F writes that image as one entry.

- The R5F loads keys into the HSM with the standard wolfHSM APIs
  (`wh_Client_KeyCache`). `wh_Client_KeyCommit` makes a key persistent, in the
  HSM's wolfHSM NVM. SHE `LoadKey` (M1-M5) can also overwrite a committed key,
  as wolfHSM allows.
- The HSM counts every NVM change (the generation): commits, erases, SHE key
  slot and counter updates, and NVM objects. The count is kept by a wrapper on
  the NVM backend callbacks (`g_nvmCb` in `tifs/wh_am26xx_hsmrt.c`). The keyring
  code is in `tifs/wh_am26xx_keyring.{c,h}`.
- When the R5F asks for a persist, the HSM seals a snapshot of all NVM objects
  (metadata and data) and hands it to the R5F, which stores it in OSPI.
- The HSM never writes the flash. The R5F and the flash only ever hold
  AES-GCM ciphertext under the device storage key.
- SHE keys and SHE counters are NVM objects, so they go into the keyring too. A
  SHE key loaded in one boot is usable after a reset, with its counter, and needs
  no new M1-M5 load (verified on the board, see SHE key persistence under Smoke test).
- wolfHSM counters are NVM objects of length 0: the value is in the metadata.
  The keyring export and import handle zero-length objects (commit `fa35889`),
  so counters go into the keyring and keep their value across a reset. Before
  this fix an export with any counter present failed. The HSM image must be
  rebuilt to get the fix.

Sealed image:

| Part | Contents |
|---|---|
| Header | magic `'WHKR'`, version 1, seq, objects, ctLen, iv[12]. It is the AES-GCM AAD. |
| Tag | tag[16] |
| Ciphertext | All NVM objects, metadata and data |

- Key: AES-GCM under the storage key (device key purpose `0x01`, STORE).
- IV: fresh for each export, from the server DRBG.
- Size: at most `WH_AM26XX_KEYRING_MAX` (8 KB). A persist fails if the NVM grows past this.
- Import: at boot the HSM verifies and decrypts the image, adds the objects back
  to the NVM and resets the change count.

Persist (`wh_Am26xx_KeyringPersist(client, force, &seq)`, `mcu/wh_am26xx_blobstore.c`):

1. Read the keyring STATUS: generation, exported generation, seq, objects.
2. If nothing changed and `force` is not set, do nothing (`seq` is 0).
3. Otherwise EXPORT, then READ the image in chunks of at most
   `WH_AM26XX_SVC_DATA_MAX`, since service messages are 256 bytes, into a static
   8 KB buffer.
4. Store the image as the one blob store entry `0xFFFF`, remove any other
   entries, and commit (A/B).

Boot order:

1. The UART SBL (`sbl_uart_multicore_elf`, `am263px-lp`) opens OSPI0 in 1S-1S-1S
   mode with direct access (DAC) enabled, in `Drivers_open()`. This happens before
   the SBL loads HSMRt. Its `example.syscfg` has the OSPI0 instance, with the same
   settings as `ospi_flash_diag` plus `dacEnable = true`.
2. HSMRt starts. `HsmServer_wolfHsmInit()` loads the keyring (see HSM reader)
   before it sends the boot notify.

The `hsm_services` app also has OSPI0 with `dacEnable = true`.

Flash layout:

| Item | Value |
|---|---|
| Copy A | Flash offset `0xFE0000`, one 64 KB sector |
| Copy B | Flash offset `0xFF0000`, one 64 KB sector |
| Base offset | `WH_AM26XX_BLOBSTORE_OFFSET` |
| Location | Top of the first 16 MB, because the 1S APIs use 3-byte addresses |

The store sits far from the boot images. The R5F refuses to write unless the
JEDEC ID reports at least 16 MB.

Format (`wh_am26xx_blobstore_fmt.{c,h}`, built on both sides):

| Part | Fields |
|---|---|
| Header | magic `'WHBS'`, version 1, count, seq, payloadLen, CRC-32 |
| Entry | keyId, blobLen, blob |

The payload is capped at 8448 bytes (`WH_AM26XX_BLOBSTORE_MAX_PAYLOAD`), enough for
one keyring image and its entry header. Persist writes one entry, keyId `0xFFFF`
(`WH_AM26XX_KEYRING_ENTRY_ID`), and removes any other entries.

R5F writer (`mcu/wh_am26xx_blobstore.c`). It uses only these `ospi_flash_diag`
calls: `OSPI_norFlashSetCmds` (0x03, 0x02, 0xD8), `OSPI_norFlashInit1s1s1s`,
`OSPI_norFlashReadId`, `OSPI_norFlashErase`, `OSPI_norFlashWrite` and
`OSPI_norFlashRead`. It does not use the PHY or DMA.

| Function | Purpose |
|---|---|
| `Init` | Starts the flash and reads the JEDEC ID. Writes need at least 16 MB. |
| `Count`, `Seq` | Entry count and sequence number of the active copy. |
| `Put`, `Get`, `Remove` | Change or read entries. Flash changes only at `Commit`. |
| `Commit` | Erases and writes the inactive copy, reads it back and compares. The copy becomes active with seq + 1. An interrupted commit leaves the old copy valid. |
| `KeyringPersist` | Exports the keyring and stores it as entry `0xFFFF` (see Persist above). |
| `WrapAndPut`, `RestoreAll` | Older per-key helpers. Not used. |

HSM reader (`tifs/wh_am26xx_keyload.c`). It runs once in `HsmServer_wolfHsmInit()`,
before the boot notify. The NVM is shared by all channels, so the load is not
per channel:

1. Reads OSPI0 `CONFIG_REG` (0x53808000). If the controller or direct access is
   not enabled, it skips the load and does not read the window.
2. Copies both copies from `0x60FE0000` and `0x60FF0000` into HSM-private,
   firewalled memory.
3. Checks magic, version, bounds, CRC and the entry walk on the private copies.
   It picks the newest valid copy, re-reads it and checks it again.
4. Imports the keyring entry (`0xFFFF`) into the NVM. It verifies and decrypts the
   sealed image and adds the objects back. Any other entry is refused.

Status. The DEVKEY service (`loadState`) reports:

| Value | Meaning |
|---|---|
| 0 | Not run |
| 1 | OSPI not in DAC mode |
| 2 | No valid store |
| 3 | Done |

It also reports `loadSeq`, `keysLoaded` (NVM objects restored) and `keysFailed`.

Limitation. There is no rollback protection. The SHE counters persist across resets
now, but an older keyring image written back to flash would restore older counters,
and it still loads. A monotonic counter (TIFS anti-rollback or OTP, irreversible
writes) is left out by decision.

### Memory

- HSM RAM is 256 KB, shared with HSMRt. The wolfHSM build raises the HSMRt
  code/data region to 196 KB with `WH_RSA=yes`, 200 KB with `WH_RSA=no` (default),
  204 KB without HW crypto
  (`WH_HSMRT_CODE_DATA_SIZE`, default 150 KB), and
  shrinks the HSMRt malloc heap to 2 KB (`WH_HSMRT_HEAP_SIZE`, default 16 KB).
  Both are set with `-Wl,--define` only in the wolfHSM build.
- Current use with HW crypto and the defaults (`WH_RSA=no`, `WH_SHE=yes`):
  - Code/data, 200 KB region: test image (`WH_SHE_TEST=yes`) 0x2ede8 used
    of 0x32000 (12.5 KB free), with device keys and the OSPI keyring. Production image (`WH_SHE_TEST=no`) 0x2d240
    used (19.4 KB free), before device keys.
  - Uninitialised data 0x8c00 of 0x96b8 used (2.7 KB free). With `WH_RSA=yes`,
    the TI port's RSA operand buffers add 4.5 KB.
  - Extension RAM 0x6c010 of 512 KB used (about 80 KB free). The keyring buffers
    (plaintext and image, about 16 KB) and the load copy buffer are in this region.
  - SHE costs about 8.6 KB of HSM code (`wh_server_she` 6.6 KB, SHE messages
    1.4 KB, other 0.4 KB; the test API adds 0.7 KB) and 5.8 KB of extension RAM.
  - Device keys cost about 3.6 KB of HSM code (devkey module 0.7 KB, wolfHSM
    port-key code 0.7 KB, the rest in the wolfHSM server and keywrap) and 44 B of
    HSM RAM.
  - wolfCrypt, wolfHSM and TI port objects are built with `-Oz`. TIFS sources
    stay at `-Os`.
- HSM extension RAM is OCRAM bank 1, `0x70080000`-`0x700FFFFF` (512 KB, NOLOAD,
  section `.hsm_ext_ram`). It holds the server contexts (one SHE context per client channel), the RAM-sim NVM
  (256 KB) and the wolfCrypt heap (128 KB, `XMALLOC_USER` on the TI `HeapP`).
  It is cleared by `wh_Am26xx_ExtRamInit()` at start. Derived device keys are
  not here. They stay in HSM private RAM (see Device keys).
- **Firewalled to the HSM.** At init the HSM sets this region to HSM-only (see
  Device keys). Other cores cannot read or write it. Contents are plaintext:
  keys, SHE keys and NVM. The server DMA callback and the service router refuse
  client addresses in this range. The generated TIFS validator table still allows
  read/write over OCRAM `0x70000000`-`0x70300000`, so the router's explicit check
  is what blocks clients.
- OCRAM bank 2 (`0x70100000`) must not be used. HSM writes to it were not
  retained on the test board. The cause is not identified.

### Configuration

- `config/wolfhsm_cfg_common.h` and `config/user_settings_common.h` are shared by
  the server and the clients, and must match on both sides. The wolfHSM tests
  enable themselves from these, and the client offloads only the algorithms
  listed here.
- Enabled: NVM (RAM-sim), global keys, key wrap (`WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE`
  1792), counters, comm data 2048 bytes (`WOLFHSM_CFG_COMM_DATA_LEN`), AES
  (CBC, CTR, ECB, GCM), CMAC, SHA-224/256/384/512, HMAC, HKDF, CMAC-KDF,
  ECC P-256, Curve25519 (X25519), AutoSAR SHE (`WH_SHE`, see SHE).
- RSA is off by default (`WH_RSA=no`): `NO_RSA`, `SP_INT_BITS` 256. `WH_RSA=yes`
  enables RSA-2048 on the PKA (`WOLFSSL_TI_RSA`, `WOLFSSL_TI_RSA_BLINDING`) with
  `SP_INT_BITS` 2048 and `WOLFSSL_KEY_TO_DER`.
- `NO_CERTS` is defined only with `WH_RSA=no`. With RSA on it is not defined,
  because it hid asn.c's key encoders, such as
  `wc_RsaKeyToPublicDer`. The linker drops unused certificate code.
- Left out to fit HSM RAM: Ed25519, `WOLFHSM_CFG_DMA` (the port supports it
  through `wh_Am26xx_ServerDmaCb` and `wh_Am26xx_ClientDmaCb`), certificate
  manager, PQC.
- The per-side files are `config/server/wolfhsm_cfg.h` (server) and
  `config/client/wolfhsm_cfg.h` (client). The client file also enables the server
  when `WH_AM26XX_TEST_SUITE` is set.

## Files

All files are in `port/ti/am26xx/`.

| File | Purpose |
|---|---|
| `wh_transport_am26xx.h` | Transport API for both sides: frame sizes, service ID, client and server context types, transport callback tables. |
| `wh_transport_am26xx_client.c` | R5F transport: `Send` through `HsmClient_WolfHsmService()`, `Recv` returns the stored response, client DMA callback (`wh_Am26xx_ClientDmaCb`). |
| `wh_transport_am26xx_server.c` | HSM transport: feeds one request frame to a server context and collects the response. Registers the wolfHSM service with the router. Server DMA callback (`wh_Am26xx_ServerDmaCb`). |
| `wh_am26xx.h` | Server channel and server types, `wh_Am26xx_ServerRegister()`, `wh_Am26xx_ServerWolfHsmSvc()`, and the DMA callback prototypes. |
| `wh_am26xx_svc.h` | Custom callback service API: service IDs, sub-service IDs, error codes, message layout, typed client wrappers, and application handler registration. |
| `wh_am26xx_svc_server.c` | HSM side of the service path: the dispatcher and built-in services (VERSION, UID, OTP, SWREV, DEVKEY, KEYRING), plus the application handler table. |
| `wh_am26xx_svc_client.c` | R5F side of the service path: the generic `wh_Am26xx_SvcRequest()` and the typed wrappers. |
| `wh_am26xx_blobstore_fmt.{c,h}` | OSPI blob store format, shared by the R5F writer and the HSM reader: header, entries, CRC-32 and size limits. |
| `tifs/wh_am26xx_hsmrt.c` | Server setup inside HSMRt: `HsmServer_wolfHsmInit()`, one server context per client core, RAM-sim NVM with the change-count wrapper (`g_nvmCb`), TRNG seed source, SHE UID callback (`getUidCb`), server crypto callback (`_ServerCryptoCb`). |
| `tifs/wh_am26xx_hsmrt.h` | Extension RAM macro (`WH_AM26XX_EXT_RAM`) and the internal helper prototypes of the HSMRt side. |
| `tifs/wh_am26xx_devkey.c`, `tifs/wh_am26xx_devkey.h` | Device key derivation (KEK through the TIFS KDF) and the extension RAM firewall setup. |
| `tifs/wh_am26xx_keyload.{c,h}` | HSM reader: at boot, checks the OSPI blob store and imports the keyring entry into the NVM. |
| `tifs/wh_am26xx_keyring.{c,h}` | Keyring: NVM change count, export (seal all NVM objects under the storage key) and import (verify and decrypt). Zero-length NVM objects (wolfHSM counters) are included. |
| `tifs/wh_am26xx_heap.c` | Extension RAM clearing, and the wolfCrypt heap (`XMALLOC`/`XFREE`/`XREALLOC`) on TI `HeapP`. |
| `tifs/user_settings.h` | wolfCrypt settings of the HSM server: TI port offloads (`WH_AM26XX_HW_CRYPTO`), TRNG seed, `XMALLOC_USER`. |
| `tifs/wolfcrypt_shadow/` | Empty `wolfcrypt/src/port/ti/ti-ccm.c` and `ti-hash.c`, ahead of wolfSSL on the include path: `wc_port.c` includes those TM4C port files when `WOLFSSL_TI_CRYPT` is set. |
| `CHANGED_FILES.md` | The files changed in the TIFS-MCU SDK, the MCU+ SDK and wolfSSL, and what changed in each. |
| `tifs/wolfhsm_hsmrt.mak` | Makefile fragment of the HSMRt build: the wolfHSM, wolfCrypt and port sources, include paths, defines, and linker overrides. |
| `config/wolfhsm_cfg_common.h` | wolfHSM options shared by server and clients (comm size, key wrap, key cache, custom callback count). |
| `config/user_settings_common.h` | wolfCrypt algorithm selection shared by server and clients. |
| `config/server/wolfhsm_cfg.h` | Server-side wolfHSM options (`WOLFHSM_CFG_ENABLE_SERVER`). |
| `config/client/wolfhsm_cfg.h` | Client-side wolfHSM options (`WOLFHSM_CFG_ENABLE_CLIENT`, timeout, optional server for the test suite). |
| `mcu/user_settings.h` | wolfCrypt settings of the R5F client: seed from the HSM TRNG. |
| `mcu/wh_am26xx_client.h` | Client helpers: seed source, smoke test, and suite entry point. |
| `mcu/wh_am26xx_client_seed.c` | R5F seed (`wh_Am26xx_ClientGenerateSeed()`) from `HsmClient_getRandomNum()`. |
| `mcu/wh_am26xx_blobstore.{c,h}` | R5F writer for the OSPI blob store (`Init`, `Put`, `Commit`, `KeyringPersist`, ...). Uses only the `ospi_flash_diag` driver calls. |
| `mcu/wh_am26xx_client_test.c` | Smoke test run from the MCU+ SDK HSM client example, and the `_ShePersistChecks` step in `shepersist` mode. |
| `mcu/wh_am26xx_test_suite.c` | Full test suite: misc and server groups on the R5F, client group against the HSM. |
| `mcu/wh_am26xx_autosar_demo.c` | Board demo of the AUTOSAR Crypto Driver (`WOLFHSM_TEST=autosar`): runs the driver test table and the two-boot key 0 check. |
| `autosar/` | AUTOSAR CP R4.3.1 Crypto Driver over wolfHSM: `include/`, `src/`, `cfg/` (driver and demo configuration), `test/host/` (host tests). See `autosar/README.md` and `autosar/COVERAGE.md`. |
| `mcu/wh_am26xx_printf.h` | Prototype of the test suite printf, force-included into the suite build. |
| `mcu/wolfhsm_client.mak` | Makefile fragment added to the MCU+ SDK HSM client example with `WOLFHSM_PATH`. Selects smoke, suite or shepersist, sources, defines, the test exclusion list (`WH_TEST_EXCLUDE`), and the linker script. |
| `mcu/linker_wh_test.cmd` | Linker script for the suite build: OCRAM bank 0 for the test, code and heap in banks 4-5. |

### Changes in the TI SDK trees

The port needs changes in the TIFS-MCU SDK, the MCU+ SDK and wolfSSL.
[CHANGED_FILES.md](CHANGED_FILES.md) lists every changed file and what
changed in it.

The TIFS tree is used unmodified. The TIFS files the port changes or adds, and
the HSMRt makefile, are TI files, so they are not part of wolfHSM. They are
kept in a separate local-only repository, `wolfhsm-tifs-am263px` (never pushed
or published), at their TIFS paths. Its HSMRt makefile includes this port's
`tifs/wolfhsm_hsmrt.mak` and builds over `TIFS_PATH`: the custom source
directories come first in the source search path (`vpath`), and the custom
include roots first in the include path. The TIFS sources include the changed
headers with `<...>` paths, so every object sees the custom copies.

## Building

The HSMRt is built by the makefile of the local-only `wolfhsm-tifs-am263px`
repository over an unmodified TIFS tree (`TIFS_PATH`). The R5F builds use the MCU+ SDK makefiles,
with `WOLFHSM_PATH` pointing at the wolfHSM checkout.

Prerequisites:

- TI TIFS SDK and MCU+ SDK for AM263Px
- TI ARM Clang
- wolfSSL. wolfHSM needs a recent wolfSSL (it uses `wc_HmacGenerate_ex`), and
  HW crypto needs the TI AM26xx port: branch `ti-am26xx-wolfhsm` in the
  wolfssl-upstream worktree. It is the `ti-am26xx` branch (AM26xx port, rebased
  on upstream) plus uncommitted port changes: shared-handle mode
  (`WOLFSSL_TI_EXTERN_HANDLES`), aes.c helpers in `ti-aes.c` and `ti-gcm.c`, and
  the ECC key check and private-only verify in `ti-ecc.c`.
  The build defaults to `WOLFSSL_PATH=<wolfHSM>/../wolfssl/wolfssl-upstream`.
  Set `WOLFSSL_PATH` to override it.

Build order:

1. HSMRt, from the `wolfhsm-tifs-am263px` repository. The output
   (`tifs_am263px_hs_se.release.hs.hsmimage`, `hsmRtImg.h`) stays in the build
   directory; `install` copies both into the MCU+ SDK.

   ```sh
   cd <wolfhsm-tifs-am263px>/hsm_firmware/am263px/hsse/hsm0-0_nortos/ti-arm-clang
   make TIFS_PATH=<tifs> MCU_PLUS_SDK_PATH=<mcu_plus_sdk> WOLFHSM_PATH=<wolfHSM> DEVICE_TYPE=HS all
   make TIFS_PATH=<tifs> MCU_PLUS_SDK_PATH=<mcu_plus_sdk> WOLFHSM_PATH=<wolfHSM> DEVICE_TYPE=HS install
   ```

   The paths can go in `local.mak` in that directory instead (see
   `local.mak.example`; not committed). `WOLFHSM_PATH` defaults to a `wolfHSM`
   checkout next to the repository. On a clean build directory, run `make` twice:
   the SysConfig output does not exist yet when make first resolves the
   generated sources (same as the TI makefiles).

   The build stops if the TIFS SysConfig opens the DTHE_SLV crypto accelerator
   firewall (AES/SHA, PKA, TRNG) to any core besides the HSM.

   For the suite or `shepersist`, build the HSM with `WH_SHE_TEST=yes`. The
   default `no` gives the production SHE UID path.

2. HS UART secondary bootloader, `sbl_uart_multicore_elf` for `am263px-lp`. Its
   makefile does not track `hsmRtImg.h`, so delete the old object first.

   ```sh
   cd <mcu_plus_sdk>/examples/drivers/boot/sbl_uart_multicore_elf/am263px-lp/r5fss0-0_nortos/ti-arm-clang
   rm -f obj/release/main.obj
   make DEVICE_TYPE=HS DEBUG_TIFS=no DEBUG_OPTION=DBG_PUBLIC_ENABLE all
   ```

3. MCU+ SDK security library (carries `HsmClient_WolfHsmService()`).

   ```sh
   cd <mcu_plus_sdk>/source/security
   make -f makefile.am263px.r5f.ti-arm-clang.nortos
   ```

4. Client app, the `hsm_services` example.

   ```sh
   cd <mcu_plus_sdk>/examples/drivers/hsmclient/hsm_services/am263px-cc/r5fss0-0_nortos/ti-arm-clang
   make WOLFHSM_PATH=<wolfHSM> DEVICE_TYPE=HS [WOLFHSM_TEST=suite] all
   ```

   `WOLFHSM_TEST` is `smoke` by default. Set it to `suite` for the full test
   suite, `shepersist` for the SHE persistence check (run it in two boots), or
   `autosar` for the AUTOSAR Crypto Driver demo (see AUTOSAR Crypto Driver
   below).

Make variables:

| Variable | Where | Default | Meaning |
|---|---|---|---|
| `TIFS_PATH` | TIFS | none | Unmodified TIFS SDK for AM263Px. |
| `MCU_PLUS_SDK_PATH` | TIFS, client | from the SDK `imports.mak` | MCU+ SDK for AM263Px: SysConfig product, `install` target. |
| `WOLFHSM_PATH` | TIFS, client | TIFS: `../wolfHSM` next to `wolfhsm-tifs-am263px`; client: none | wolfHSM checkout. |
| `WOLFSSL_PATH` | TIFS, client | `<wolfHSM>/../wolfssl/wolfssl-upstream` | wolfSSL source tree. |
| `WH_HSM_EXT_RAM_BASE` | TIFS | `0x70080000` | Extension RAM start. |
| `WH_HSM_EXT_RAM_SIZE` | TIFS | `0x80000` | Extension RAM size (512 KB). |
| `WH_HW_CRYPTO` | TIFS | `yes` | Hardware AES/ECC/TRNG through the wolfSSL TI AM26xx port, and RSA with `WH_RSA=yes`; `no` for software wolfCrypt. |
| `WH_RSA` | TIFS, client | `no` | `yes`: RSA-2048 on the PKA. `no`: `NO_RSA` and `NO_CERTS`. Must match in both builds. |
| `WH_SHE` | TIFS, client | `yes` | `yes`: AutoSAR SHE (`WOLFHSM_CFG_SHE_EXTENSION`). Must match in both builds. |
| `WH_SHE_TEST` | TIFS, client | `no` (TIFS); `yes` in the client with `WOLFHSM_TEST=suite`, `shepersist` or `autosar` | Test only: SHE key pre-programming and a settable UID. Never production. |
| `WH_HSMRT_CODE_DATA_SIZE` | TIFS | `(200*1024)`; `(196*1024)` with `WH_RSA=yes`; `(204*1024)` without HW crypto | HSM RAM for code and data. |
| `WH_HSMRT_HEAP_SIZE` | TIFS | `2048` | HSMRt malloc heap. |
| `WH_LIB_OPT` | TIFS | `-Oz` | Optimisation for the wolfCrypt, wolfHSM and TI port objects. |
| `WH_EXTRA_DEFINES` | TIFS | empty | Extra defines for experiments, e.g. `-DWOLF_CRYPTO_CB_ONLY_ECC`. |
| `WOLFHSM_TEST` | client | `smoke` | `smoke` (client smoke test only), `suite` (full test suite), `shepersist` (smoke test plus the two-boot SHE key persistence check, see Smoke test) or `autosar` (AUTOSAR Crypto Driver test table, see AUTOSAR Crypto Driver). |
| `WH_CLIENT_EXTRA_DEFINES` | client | empty | Extra defines for the client build, e.g. the keyring test switches and `WH_AM26XX_AUTOSAR_CLEAN` (see Debug aids). |

Gotchas:

- The TI makefiles track neither header dependencies nor flag changes. The
  HSMRt fragment writes a stamp, `obj/<profile>/wolfhsm_service.stamp`, and
  rebuilds its objects when the fragment, a config header or a header of
  `wolfhsm-tifs-am263px` changes. Changing
  `WH_HW_CRYPTO`, `WH_RSA`, `WH_SHE`, `WH_SHE_TEST`, `WH_EXTRA_DEFINES` or `WH_LIB_OPT` also rebuilds through the
  stamp.
- The stock HSMRt is still built in the TIFS tree itself; the two builds do
  not share objects.
- Source paths in assert messages are mapped to `tifs/`, `wolfhsm/` and
  `wolfssl/` (`-fmacro-prefix-map`), so the image holds no build machine paths.
- When switching `WOLFHSM_TEST` modes in the client app, delete the wolfHSM,
  wolfCrypt and test objects first.
- Do not run the `clean` target of a TIFS example or of the stock HSMRt. It
  writes an old image into the MCU+ SDK `hsmRtImg.h`. The port's HSMRt `clean`
  does not.

## DICE

The HSM runs a DICE chain for the boot loader (wolfBoot as the HS-signed SBL).
It measures the loader itself, holds all secrets, and builds and signs the
attestation token, so an untrusted application cannot forge claims. Service
`WH_AM26XX_SVC_DICE` (`0x0007`), code in `tifs/wh_am26xx_dice.{c,h}`, built with
`WH_DICE=yes` (default). The design and the wolfBoot side are in the wolfBoot
AM263Px documentation (`WOLFBOOT_DICE_HAL`).

```
wolfBoot (R5F, layer 0)                  HSM
HSM boot (before any client call)        H_HSM = SHA-256(HSMRt .text || .rodata), measured by the HSM itself
  hal_hsm_init_connect()
    STATUS ------------------------------> state IDLE, L0 range, HSMRt version
    L0 ----------------------------------> H_L0 = SHA-256(OCRAM[L0_ADDR, +L0_LEN) || le32(SBL sw rev) || H_HSM)
                                           UDS = device key purpose 0x04
                                           CDI_0 = HKDF(UDS, salt H_L0, "WOLFBOOT-CDI-0")
                                           UEID = 0x01 || SHA-256(UDS); UDS zeroized
  verify the boot image (wolfHSM SHA-256, ECDSA)
    EXTEND(hash, signer, version, name) -> CDI_1 = HKDF(CDI_0, salt hash, "WOLFBOOT-CDI")
    SEAL --------------------------------> IAK d = HKDF(HKDF(CDI_1, "WOLFBOOT-IAK"), "WOLFBOOT-IAK-KEY"), mod n
                                           Q = d*G on the PKA, CDI zeroized, chain frozen
  jump to the application
application
    PUBKEY / TOKEN(challenge) / READ ----> COSE_Sign1 (ESP256) built and signed by the HSM
```

Same labels and claim layout as wolfBoot `src/dice/dice.c` (pin 957ebf44), with
one more component (`hsm-firmware`, below). The host test compares the public
key with that code and the token with it minus that component.

HSM firmware binding (2026-12-07). The HSM measures itself once per HSM boot,
at `wh_Am26xx_DiceInit()` (the platform hook `whAm26xxDicePlat.hsmMeasure`,
implemented in `tifs/wh_am26xx_hsmrt.c`), before any L0 call can succeed:

```
H_HSM = SHA-256( HSMRt .text || HSMRt .rodata )
H_L0  = SHA-256( OCRAM[L0_ADDR, L0_ADDR + L0_LEN) || le32(certSwRevR5SBL) || H_HSM )
CDI_0 = HKDF-SHA256(ikm UDS, salt H_L0, info "WOLFBOOT-CDI-0")      (unchanged)
```

The ranges come from the linker symbols `__HSM_TEXT_START/END` and
`__HSM_RODATA_START/END` (`RUN_START`/`RUN_END` of the `.text` and `.rodata`
output sections in the HSMRt `linker.cmd`, wolfhsm-tifs-am263px). `.vectors`
(the DPL can patch the M4 vector table), `.data`, `.bss`, stacks, heap and the
extension RAM are not measured. The measurement is deterministic across power
cycles and changes with any change to HSM code or read-only data (including
the TIFS parts and the HSMRt version constant). A failing measurement leaves
the chain failed. The 64 bit HSMRt version (`HsmClient_getVersion`,
`HSMRT_VERSION`) is returned by STATUS (`hsmVerLo`, `hsmVerHi`) and is not in
the token: dice.c components have no version claim.

The token has three sw-components, in this order: `hsm-firmware`
{sha-256, H_HSM, signer-id zeros}, `wolfboot` {sha-256, H_L0, zeros}, `boot-image`
{sha-256, image hash, signer}. wolfBoot's layer 0 range must not depend on the
HSMRt image: its size and the linker symbol `_end` are kept out of it (the
image size is a `.data` variable, `_end` is the end of the HSMRt region), so a
rebuilt HSMRt changes the key only through H_HSM.

State and errors:

| State | Reached by | Allowed next |
|---|---|---|
| IDLE | HSM boot | STATUS, L0 |
| L0 | L0 | STATUS, EXTEND, SEAL |
| EXTENDED | EXTEND | STATUS, SEAL |
| SEALED | SEAL | STATUS, PUBKEY, TOKEN, READ |
| FAILED | a crypto step failed | STATUS only |

A call in the wrong state returns `WH_AM26XX_SVC_ERR_STATE` (5) and changes
nothing. Only POR resets the chain. TOKEN and PUBKEY are refused before SEAL.

Wire format (little endian, `wh_am26xx_svc.h`):

| Sub-service | Args | Out |
|---|---|---|
| STATUS `0` | none | `whAm26xxSvcDiceStatus` (state, layers, flags, l0Addr, l0Len, appVersion, tokenLen, hsmVerLo, hsmVerHi) |
| L0 `1` | none (`WH_DICE_L0_SELF_REPORT`: hash[32]) | none |
| EXTEND `2` | `whAm26xxSvcDiceExtend`: hash[32], signer[32], version u32, name[16] | none |
| SEAL `3` | none | none |
| PUBKEY `4` | none | 65 bytes, X9.63 |
| TOKEN `5` | challenge, 32, 48 or 64 bytes | `whAm26xxSvcDiceToken`: tokenLen u32 |
| READ `6` | `whAm26xxSvcDiceRead`: offset, len | token bytes (at most `WH_AM26XX_SVC_DATA_MAX`) |

Client: `wh_Am26xx_DiceStatus/L0/Extend/Seal/GetPubKey/GetToken()`
(`GetToken` sends TOKEN and loops READ).

Secrets. UDS, CDI and the IAK private key are never returned, logged or stored
outside HSM RAM. The UDS lives on the stack of the L0 handler and is zeroized
at the end of L0. The CDI is in `.bss` and is zeroized at SEAL. The IAK private
key is in `.bss`, used only by TOKEN, and is not a wolfHSM key: no client can ask
it to sign anything else. Everything else DICE keeps is in HSM `.bss` too: the
state machine, the platform hooks (a function pointer), the records the HSM
signs, the UEID, the public key and the token buffer. None of it depends on
the extension RAM firewall.

Initialisation. `wh_Am26xx_DiceInit(NULL)` runs first thing in
`HsmServer_wolfHsmInit()`, so the service starts failed (`.bss` is zero, but
zero is not a valid state: every call but STATUS returns `ERR_STATE`, STATUS
reports FAILED). The real `wh_Am26xx_DiceInit(&plat)` runs only after the
device keys initialised, which is after `wh_Am26xx_ExtRamLock()` applied the
bank 1 firewall. It also refuses a platform without `deriveUds`, `getSwRev` or
the layer 0 range. A failing step zeroizes everything and the chain stays
failed until reset.

Layer 0. `WH_AM26XX_DICE_L0_ADDR` / `WH_AM26XX_DICE_L0_LEN` (HSM makefile
variables of the same name, default `0x70002000` and `0x18000`) name the OCRAM
range the HSM hashes itself, with the M4 reading bank 0 directly. wolfBoot's
linker script places `.vectors`, `.text` and `.rodata` contiguously in it, zero
padded, with `.data`, `.bss`, stacks and heap after it
(`AM263PX_DICE_L0_LEN` in the wolfBoot makefile). The two must agree: wolfBoot
reads the range from STATUS before L0 and refuses to boot on a mismatch. Any
change to wolfBoot's code or read-only data, or to the SBL software revision,
changes the layer 0 hash and so every later key.

Trust argument. Only MPK-signed SBLs run. Each calls L0, verifies, EXTENDs and
SEALs before it jumps, and on a failed verify it SEALs without EXTEND (the token
shows no boot image) and halts. Code that runs after SEAL cannot change the
chain. A signed SBL that skipped SEAL could still EXTEND later, so wolfBoot
must always SEAL, and the HSM refuses TOKEN until sealed.

Not in the token. The boot image version and signer are reported by EXTEND and
shown in the token as the signer of `boot-image`. The version is only returned
by STATUS: dice.c has no version claim and the claim layout is kept identical to
it. The CDI does not include signer or version, as in dice.c.

`WH_DICE_L0_SELF_REPORT=yes` (bring-up only, off by default) lets the client
supply the layer 0 hash. The token's lifecycle claim then says
`0x4000`, not secured, and STATUS sets `WH_AM26XX_DICE_FLAG_SELF_REPORT`. Never
for a release.

HSM footprint (HW crypto, SHE test image, link map): 3952 bytes of code,
rodata and data (code/data region free 12880 -> 8928 bytes) and 1024 bytes of
`.bss` (uninit region free 2744 -> 1720 bytes: token buffer 640, records 176,
public data, state and the 64 bytes of secrets). No extension RAM. With the
HSM firmware measurement (`hsm-firmware` component, H_HSM, version):
+368 bytes of code and read-only data (free 8928 -> 8560 bytes) and +48 bytes
of `.bss` (taken from the slack the linker rounds `.bss` up with: 119 -> 71
bytes, so the uninit region free figure stays 1720 bytes).

Host test: `make -C port/ti/am26xx/test/dice_host WOLFSSL_DIR=<wolfssl>
WOLFBOOT_DIR=<wolfBoot> WOLFCOSE_DIR=<wolfCOSE at f907071b> run`. It runs the
service core on the host with a test UDS and compares the public key and the
token (all but the signature) with the unmodified wolfBoot `dice.c`, verifies
the COSE_Sign1 with wolfCOSE, and checks the state machine and zeroization.
The byte comparison with dice.c: the service's layer 0 region is
`L0 range || le32(rev) || H_HSM`, which is the region the reference hashes, so
the public key (and `wolfboot` measurement) are equal; the token has one more
component than dice.c's, so the test removes `hsm-firmware` from it (the array
count 3 -> 2 and the component bytes) and compares the remaining payload with
the reference payload, and verifies the signature with wolfCOSE. The test also
checks that H_HSM changes the key, is measured once at init, and that a
missing or failing `hsmMeasure` leaves the chain failed.
`tools/dice_verify.py` verifies a token from a UART log (`cryptography`,
`cbor2`) and checks the component order (`hsm-firmware`, `wolfboot`,
`boot-image`); `--expect-hsm-hash` pins H_HSM.

### Generic services, SPDM on the R5F (P6)

P6 (DICE-P6-SPEC.md in the wolfBoot AM263Px work folder) makes the DICE service a
generic one: it holds the keys, builds the alias certificate and signs under policy,
and speaks no protocol. The SPDM 1.2 responder, the transport and the certificate
storage live in the R5F app (wolfBoot `test-app/ti_am263px_dice/`, libspdm). The P5
responder (sub-op 10), the P4 PROVISION (9) and the certificate NVM objects
0xD0..0xD2 are gone; objects of a P4 keyring are destroyed once at HSM boot.

Derivation (changed against the text above, `WH_AM26XX_DICE_BOOT_AS_ROM=1`):

```
UDS     KEK-mode KDF, device key purpose 0x04 (unchanged)
CDI_0   HKDF(UDS, salt H_L0, "WOLFBOOT-CDI-0")        H_L0 = SHA-256(wolfBoot || SBL rev || H_HSM)
DeviceID  HKDF(CDI_0, ...) -> P-256 key, from CDI_0 (was HKDF(UDS, H_HSM)): bound to the UDS,
          wolfBoot, the SBL revision and the HSM firmware
CDI_1   HKDF(CDI_0, app hash)  ->  IAK (unchanged)
```

The boot firmware (HSM + wolfBoot) is treated as locked ROM: it is bound into the keys
but not reported. The alias certificate carries one FWID (the app hash) and the
DiceTcbInfo flags; MEAS returns the app hash; the COSE token has the boot-image
component only. A modified wolfBoot or HSM changes CDI_0, so the DeviceID key no longer
matches the factory DeviceID certificate and the chain fails. With
`WH_DICE_BOOT_AS_ROM=0` the P5 reporting (boot hashes in the cert, MEAS and token)
returns.

| Sub-service | Args | Out | Policy |
|---|---|---|---|
| STATUS `0` | none | state, layers, flags (LOCKED 2, DEBUG 4, BOOT_AS_ROM 8), l0Addr/len, aliasCertLen, aliasCertNew, aliasSigns, rstAtSeal, rstRaw, dbgBits | any |
| L0 `1`, EXTEND `2`, SEAL `3` | as before | none | R5F0_0 only, state order |
| PUBKEY `4`, DEVID_PUBKEY `7`, READ `6` | as before | public data | any core |
| TOKEN `5` | challenge 32/48/64 | tokenLen | SEALED, not LOCKED, R5F0_0 |
| CERT_ALIAS `8` | offset, len | slice of the alias cert | SEALED, any core |
| MEAS `11` | none | flags, appVersion, appHash (+ boot hashes with BOOT_AS_ROM=0) | SEALED, any core |
| LSIGN `12` | label id, hash[32] | r\|\|s (64) | SEALED, not LOCKED, R5F0_0, id in the table |

Errors: 5 STATE, 2 INVALID_ARGS, 3 FAILED, 1 UNSUPPORTED, `10 LOCKED`, `11 CORE`
(6..9 were the P4 PROVISION codes and are not reused).

LSIGN labels (the HSM builds the label block, the caller only names the id; signed data
is SHA-256(label block || hash), there is no raw signing of the IAK anywhere):
1 = SPDM 1.2 `responder-challenge_auth signing`, 2 = `responder-measurements signing`
(100 byte block: `dmtf-spdm-v1.2.*` x4, zero pad, context string).

Alias certificate and the certificate chain storage. At SEAL the HSM builds the
expected alias TBS from the fixed template (`tools/gen_alias_template.py`: IAK public
key, UEID in the issuer, AKI from the DeviceID key, FWID, flags). It reads the newest
valid record of the certificate chain storage in OSPI (0xFD0000, two 4 KB sectors A/B,
format `wh_am26xx_cstore_fmt.h`, written only by the R5F) through the DAC window; when
the stored alias cert has a byte-identical TBS it is reused and nothing is signed
(`aliasCertNew=0`), otherwise the HSM signs a new one with the DeviceID key
(`aliasCertNew=1`, the R5F then updates the storage). The stored signature is not
verified by default (`WH_DICE_ALIAS_VERIFY=yes` adds it; measured on the PKA: sign
2.5 ms, verify 2.8 ms net of the IPC). The HSM never writes flash; the DeviceID private
key is zeroized at SEAL.

IAK lock. The HSM-owned register `HSM_SOC_CTRL.HSM_R5SS0_RST_INTAGG_STATUS_RAW`
latches R5SS0 resets: POR (bit 0), CORE0 (1), CORE0_VIM (3) (and core 1 bits 2, 4).
On the board the bits read set after the boot itself, are write-1-to-clear in the RAW
register (the STATUS register ignores writes), and read 0 in the app after SEAL cleared
them. LSIGN and TOKEN read the latch first; any of bits 0, 1, 3 zeroizes the IAK and
returns `ERR_LOCKED` until the next HSM reset. The runtime debug request
(`HSM_MSG_OPEN_DBG_FIREWALLS`) locks in the HSMRt (local copy of `hsm_srv_debug.c` in
`wolfhsm-tifs-am263px`). Debug open at boot (`SecMgr` state: closed device reads 0x08,
`DBG_PUBLIC_ENABLE` boot reads 0x20) sets the DiceTcbInfo `flags.debug` bit and the
MEAS flag; the device still boots and a verifier rejects it.

Core binding. The mailbox core id (`wh_Am26xx_ServerCallerCore()`) is passed to the
handler, never taken from the payload. Only R5F0_0 has a wolfHSM channel on this
device; the handler checks it as well.

Host tests: `make -C port/ti/am26xx/test/dice_host ... run` (277 checks: derivation
against wolfBoot `dice.c`, DeviceID from CDI_0, alias certificate, sign-only-when-needed
with the storage format, LSIGN labels and the sweep for raw signing, MEAS, lock, core
binding, state machine; also built with `-DWH_AM26XX_DICE_BOOT_AS_ROM=0` and
`-DWH_AM26XX_DICE_ALIAS_VERIFY`) and `make spdm_ref` (the R5F responder code on the
host against `tools/spdm_attest.py`). `tools/spdm_attest.py` takes the chain from SPDM
GET_CERTIFICATE and enforces the verifier rules (root byte compare, chain, signatures,
block 1 against the alias FWID, flags.debug, accepted app hashes). `tools/dice_pki.py`
issues the DeviceID certificate (the bench stand-in for the TI factory CA, with a
certificate database keyed by UEID).

HSM footprint (link map): code/data region free 1008 -> 5584 bytes, `.bss` free
1336 -> 1592 bytes, extension RAM for the alias cert 2304 -> 640 bytes.

## Running and tests

### Boot

Boot the board over UART (sysboot `0001`). Load the HS secondary bootloader
(`.hs.tiimage`) and the application (`.mcelf.hs`) with the MCU+ SDK
`tools/boot/uart_bootloader.py`. Open the UART console within about 5 seconds
of reset.

### Smoke test

`WOLFHSM_TEST=smoke` (the default) runs `wh_Am26xx_ClientTest()`. Each step
prints one line. A passing run looks like this (values vary):

```
[wolfHSM] AM263Px client test start
[wolfHSM] init and comm init: PASS
[wolfHSM] client id 1, server id 56
[wolfHSM] echo: PASS
[wolfHSM] wolfHSM version <version>, HSM version bytes <hex>
[wolfHSM] service version: PASS
[wolfHSM] UID (first 8 bytes) <hex>
[wolfHSM] service UID: PASS
[wolfHSM] service OTP row count: <n> rows of <m> bits
[wolfHSM] crypto RNG: PASS
[wolfHSM] crypto SHA-256: PASS
[wolfHSM] crypto AES-GCM: PASS
[wolfHSM] crypto ECC P-256: PASS
[wolfHSM] devkey status: PASS flags 0x7, fwAid 0x2, fwPerm 0x5B
[wolfHSM] boot key load: state 3, store seq 1, 1 loaded, 0 refused
[wolfHSM] blob store init: PASS
[wolfHSM] keyring boot load by HSM: PASS
[wolfHSM] keyring persist: PASS
[wolfHSM] keyring overwrite: PASS
[wolfHSM] keyring NVM compaction: PASS
[wolfHSM] comm close: PASS
[wolfHSM] cleanup: PASS
All tests passed!
```

What each step checks:

- `init and comm init`: the client context starts and COMM INIT succeeds over the
  HSM channel.
- `echo`: a frame round trip. The payload comes back unchanged.
- `service version`, `service UID`: the built-in services answer. The UID line
  prints the first 8 bytes of the device UID.
- `service OTP row count`: reported only. A failure here does not fail the run,
  because the OTP service may be disabled on the HSM.
- `crypto RNG`, `SHA-256`, `AES-GCM`, `ECC P-256`: wolfCrypt calls offloaded to
  the HSM through `WH_DEV_ID`. SHA-256 and AES-GCM check against known answers.
  ECC signs and verifies with an ephemeral key made on the HSM.
- `devkey status`: the DEVKEY service reports the flags (keys derived and
  self-test, firewall, port key), the firewall readback and the key version.
- `boot key load`: the key load state from DEVKEY: state, store sequence, keys
  loaded and refused. State 2 is expected on an empty store. State 3 means the
  load ran.
- `blob store init`: the R5F writer opens OSPI and reads the flash ID.
- `keyring boot load by HSM`: the HSM restores the keyring at boot. The committed
  test key, id 0x40, is usable in the HSM without the app caching it. AES-GCM
  through the HSM matches a local software result. SKIP if there is no keyring.
- `keyring persist`: the test key is cached and committed if needed, then the
  keyring is persisted. A second persist is a no-op. The store, read back, holds
  exactly the keyring.
- `keyring overwrite`: a second key value is cached and committed, persisted and
  checked. The original value is then put back and persisted.
- `keyring NVM compaction`: `wh_Client_NvmDestroyObjects` with an empty list is a
  compaction request, followed by a persist. Without it, superseded objects make
  the upstream `whTest_Counter` fail its avail_objects baseline check. A destroy
  list with only absent IDs does not compact.
- `DKEK reserved label`: a DKEK request with a label starting with `0xA5` is
  refused.
- `DKEK normal label`: a DKEK request with a normal label succeeds.
- `keywrap with device key`: wrap and unwrap with port key 1 round-trip. A
  tampered blob is rejected.
- `device wrap key protected`: export of port key 1, and caching over it, are
  refused.
- `firewall request on extension RAM` (last step): a request with a pointer into
  extension RAM is refused.

The last line is `Some tests have failed!` if any step failed. The TI test
automation looks for these two final lines.

#### SHE key persistence

`WOLFHSM_TEST=shepersist` builds the smoke test with `-DWH_AM26XX_SHE_PERSIST_TEST`
(no suite). It adds the `_ShePersistChecks` step, run right after the keyring
steps and before the crypto checks, which checks that a SHE key and its
counter survive a reset. Run it in two boots, with a POR and a UART load
between them. Each boot sets the SHE UID (example UID `00..01`) and runs SHE
secure boot with no `BOOT_MAC_KEY` configured. `WH_SHE_ERC_NO_SECURE_BOOT` is
accepted, so SHE commands are allowed.

| Boot | Line | Meaning |
|---|---|---|
| 1 | `SHE key from previous boot: SKIP` | No key yet. |
| 1 | `SHE provision: PASS` | Pre-programs SECRET_KEY (test API). Loads KEY_7 with full M1-M5, counter 1, authorised by SECRET_KEY. Checks M4/M5 and an SHE ECB result against software AES. |
| 1 | `SHE keyring persist: PASS` | Exports the keyring. |
| 2 | `SHE key from previous boot: PASS` | KEY_7 works with no load this boot. ECB checked against software AES. |
| 2 | `SHE replay rejected: PASS` | The counter-1 M1-M3 are refused, because the persisted counter is at least 1. |

Boots after the first repeat the boot 2 lines.

The SHE UID is set once per boot, and the upstream `whTest_She` sets it itself,
so this check cannot run in the same boot as the suite. It uses only SECRET_KEY
and KEY_7. `whTest_She` re-programs SECRET_KEY and never uses KEY_7, so a suite
boot after it is not disturbed.

### Test suite

`WOLFHSM_TEST=suite` builds the wolfHSM test-refactor framework
(`test-refactor/`) into the R5F app. It runs after the smoke test, and prints a
summary at the end.

- misc group: runs standalone on the R5F.
- server group: runs against a local, in-process wolfHSM server on the R5F
  (memory transport, RAM-sim flash of 192 KB in OCRAM bank 0, with a SHE context).
- client group: runs against the real HSM through `HsmClient`. It includes the
  wolfCrypt test (`whTest_WolfCryptTest`), which runs with `WC_USE_DEVID` so the
  wolfCrypt calls go to the HSM.

The suite build adds `-DXPRINTF=wh_Am26xx_Printf` (so the wolfCrypt test's
per-algorithm lines reach the UART), `-DUSE_CERT_BUFFERS_2048` and
`-DUSE_CERT_BUFFERS_256` (test keys).

With the default `WH_RSA=no`, a run takes about 50 s. With `WH_RSA=yes`, RSA
key generation makes the suite slow. Allow about 30 minutes for that run, and
set the capture silence limit to 15 minutes.

Six tests are left out of the suite. Five need their own fixed 1 MB RAM flash,
more than the OCRAM left for the test. The sixth, `wh_test_she_no_nvm`
(`whTest_SheNoNvm`), tests wolfHSM server mode without NVM (`whServerConfig.nvm ==
NULL`). The port's HSM always has an NVM, restored from the sealed keyring at boot,
so that mode is never used. All six are reported as skipped. The five 1 MB tests
are `wh_test_multiclient`, `wh_test_keystore_reqsize`,
`wh_test_she_keywrap` (`whTest_SheKeywrapInterop`), `wh_test_portkey` and
`wh_test_portkey_crypto`. The SHE keywrap test reports skipped through the weak
stub. Override the list with `WH_TEST_EXCLUDE`. `whTest_PortKeyServer` still runs
on the R5F local server. The POSIX-only, pthread and file-based tests are not
built.

R5F memory layout for the suite (`mcu/linker_wh_test.cmd`):

- OCRAM bank 0, `0x70040000`-`0x7007FFFF`: boot code, stacks, and the local
  test server flash (`.bss.wh_test_ext`).
- OCRAM banks 4-5, `0x70200000`-`0x702FFFFF`: code, data, bss, heap (224 KB) and
  stack (32 KB).
- Banks 1 and 2 are never used by the R5F app. Bank 1 is the HSM extension RAM.
- Suite app: `OCRAM_HI` 0xe05c8 used of 1 MB. The keyring persist path uses a
  static 8 KB buffer.

### AUTOSAR Crypto Driver

`WOLFHSM_TEST=autosar` runs the AUTOSAR Crypto Driver test table (63 of the 64
host tests) on the board, against the HSM. The driver, its demo configuration
and the board demo are in `autosar/` and `mcu/wh_am26xx_autosar_demo.c`. See
[autosar/README.md](../autosar/README.md) for the driver, the build and host
test steps, the board steps, and the vendor decisions. Coverage and test
results are in [autosar/COVERAGE.md](../autosar/COVERAGE.md).

Run order with the wolfHSM suite. The demo and the suite share one HSM NVM and
one OSPI keyring. The suite expects counter 1 to be absent, so after a demo run
do one demo boot with `WH_CLIENT_EXTRA_DEFINES=-DWH_AM26XX_AUTOSAR_CLEAN`
(see Debug aids) before the suite. The first suite boot after that may report
the keyring check once.

### Debug aids

Test switches, passed as defines in `WH_CLIENT_EXTRA_DEFINES`, for bisecting a
failure:

| Switch | Effect |
|---|---|
| `WH_AM26XX_AUTOSAR_CLEAN` | `WOLFHSM_TEST=autosar` only. Destroys the secure counters before the keyring is exported, so the wolfHSM suite finds counter 1 absent. Use it on the demo boot that precedes a suite run. |
| `WH_AM26XX_NO_KEYRING_TEST` | Leaves out the keyring steps. |
| `WH_AM26XX_KEYRING_TEST_SKIP` | Links the keyring step but does not run it (prints SKIP). |
| `WH_AM26XX_KR_SKIP_PERSIST` | Makes every persist a no-op. |
| `WH_AM26XX_KR_SKIP_OVERWRITE` | Skips the overwrite step. |

The suite's R5F exception hooks (data and prefetch abort, undefined instruction, in
`mcu/wh_am26xx_test_suite.c`) print the fault on the UART. Without them the core
loops silently.

`ti-sdk/ccs_scripts/debug_r5.js` attaches to the R5F. The CCS GEL connect script
resets the core, so it cannot yet show where a hang is.

### Latest results

AM263Px LaunchPad (HS-SE), UART boot, 2026-11-25, with device keys and the OSPI
keyring. HW crypto with callback-only ECC (`WOLF_CRYPTO_CB_ONLY_ECC`), `WH_RSA=no`,
`WH_SHE=yes`, and the HSM image built with `WH_SHE_TEST=yes`. Each run is a POR and a UART load.

2026-12-03, with the HSMRt built from the separate TIFS-files repository over
an unmodified TIFS tree (TIFS nightly 2026-11-04), wolfSSL branch
`wolfHSM-integration-edits`, and the MCU+ SDK changes of the fork branch
`add-ti-am26xx-device` (OSPI in 1S-1S-1S mode). `WOLFHSM_TEST=suite`, three
consecutive POR + UART loads:

| Boot | Key load at boot | Result |
|---|---|---|
| 1 | state 3, store seq 88, 1 loaded, 0 refused | 35 passed, 44 skipped, 0 failed of 79 |
| 2 | state 3, store seq 91, 1 loaded, 0 refused | 35 passed, 44 skipped, 0 failed of 79 |
| 3 | state 3, store seq 94, 1 loaded, 0 refused | 35 passed, 44 skipped, 0 failed of 79 |

Each run takes about 50 s. Device keys PASS (firewall AID 0x2, HSM only),
keyring persist, overwrite and compaction PASS.

Before that, after the SheNoNvm exclusion:

- `WOLFHSM_TEST=shepersist`, boot 1: SHE provision PASS, SHE keyring persist PASS (keyring seq 38), `All tests passed!`.
- `WOLFHSM_TEST=shepersist`, boot 2: boot key load state 3, 3 loaded, 0 refused; SHE key from previous boot PASS; SHE replay rejected PASS; `All tests passed!`.
- `WOLFHSM_TEST=suite`, normal boot on top of the persisted SHE state: whTest_She, whTest_SheUidClient and whTest_SheUidCb pass; whTest_SheNoNvm skipped.

```
35 passed, 44 skipped, 0 failed of 79 tests
All tests passed!
```

The suite run takes about 50 s.

Before the SheNoNvm exclusion, three consecutive suite boots gave the keyring results below:

| Boot | Key load at boot | Keyring steps |
|---|---|---|
| 1 | state 3, 1 loaded, 0 refused | persist, overwrite, compaction PASS |
| 2 | state 3, 1 loaded, 0 refused | persist, overwrite, compaction PASS |
| 3 | state 3, 1 loaded, 0 refused | persist, overwrite, compaction PASS |

Suite result, each of the three runs (before the SheNoNvm exclusion):

```
36 passed, 43 skipped, 0 failed of 79 tests
All tests passed!
```

History:

- With the OSPI keyring, boot load, persist, overwrite and compaction: 36 passed in 50 s.
- With device keys: 36 passed in 48 s.
- SHE, before device keys: 35 passed in 48 s.
- `WH_RSA=no`, no SHE: 25 passed in 48 s.
- `WH_RSA=yes`, no SHE: 26 passed in 1525 s, almost all of it RSA key generation.
- First port (no RSA, no SHE): 25 passed in 49 s on HW, 121 s with software crypto.

| Group | Passed |
|---|---|
| misc (R5F local) | ClientDevId, ClientIdBinding, Comm, MessageNvmTranslate |
| server (R5F local server) | NvmOptional, NvmPolicyChecked, SheMasterEcuKeyFallback, SheReqSizeChecking, SheLoadKeyOversizedSlot, SheStateGate, ShePrngSeedPersistence, SheSaveReclaim, PortKeyServer |
| self-contained | SheUidCb |
| client (HSM via HsmClient) | Counter, Crypto_Aes, CryptoAesKeyUsagePolicies, Crypto_Cmac, Crypto_Curve25519, Crypto_Ecc, Crypto_Hmac, Crypto_Kdf, Crypto_KeyPolicy, Crypto_KeyWrap, Crypto_Keystore, Crypto_Rng, Crypto_Sha, Crypto_WcId, KeyWrap, Echo, NvmOps, ServerInfo, WolfCryptTest, She, SheUidClient |

The wolfCrypt test (`WolfCryptTest`) passes, including ECC, ECC buffer,
Curve25519, CMAC and the crypto callback test. Its RSA part runs only with
`WH_RSA=yes`.

The skipped tests cover features this configuration leaves out (DMA, Ed25519,
SHA-3, PQC, certificates, image manager, authentication, logging, locking), RSA
(off with `WH_RSA=no`), and the six excluded tests (five that need 1 MB of static
flash, and `whTest_SheNoNvm`). The skipped count is 44 in the current run.

## Known limitations and next steps

- SHA-2/HMAC are software (see Crypto). DTHE hashing would need a wolfHSM
  server change or a hash crypto callback in the TI port that works on the
  software structures.
- Ed25519, DMA and the certificate manager are off. RSA is off by default
  (`WH_RSA=no`). With `WH_RSA=yes`, RSA key generation is slow (software, inside
  the HSM interrupt).
- NVM is RAM-sim and lost at reset. It survives only through the keyring: the app
  must call persist, and the keyring then holds all NVM objects, SHE keys included
  (see Key persistence in OSPI). SHE UID provisioning is lost at reset. The
  firewall blocks other cores, but the RAM-sim NVM itself is still RAM-only.
- The keyring image is limited to 8 KB. A persist fails when the NVM grows past it.
- The production SHE UID path (`WH_SHE_TEST=no`) is build-tested only. It has not
  run on the board.
- Keys and NVM objects in the extension RAM are plaintext. The firewall protects
  them at runtime. The OSPI keyring image is AES-GCM under the device storage key.
  There is no rollback protection: an older keyring image written back to flash
  still loads, and its SHE counters go back with it (see Key persistence in OSPI).
- Open issue: an intermittent R5F stall in `whTest_SheUidCb` was seen 5 times in
  earlier builds. It came only in builds without the R5F exception hooks, depends on
  code layout, and no exception was reported. It has not come back in the 9 runs
  since. The root cause is not found.
- A late response that arrives after an HsmClient timeout can be taken as the
  reply to the next request. This is existing TI driver behaviour.
- OCRAM bank 2 writes are not retained on the test board. Cause not identified.
- The multiclient, keystore-reqsize, SHE keywrap interop, portkey and portkey
  crypto tests are not run. Each needs 1 MB of static flash.
