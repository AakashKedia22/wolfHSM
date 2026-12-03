# AUTOSAR Crypto Driver over wolfHSM (TI AM263Px)

This directory holds an AUTOSAR CP R4.3.1 Crypto Driver (the `Crypto_*` API)
for the AM263Px R5F. Each service runs on the wolfHSM server inside the TIFS
HSM runtime. The R5F keeps no secret key material unless a key element allows
it.

The coverage matrix, with the requirement IDs and the test results, is in
[COVERAGE.md](COVERAGE.md).

Status: synchronous driver, tested on the host (64 tests) and on the board
(63 tests, see Board run below).

## Architecture

- **Driver (R5F).** Plain C99. It implements the API, the job state machine,
  the key element store and the key management. It has no MCU+ SDK
  dependency. Its types come from `include/Std_Types.h` and `include/Det.h`.
- **Data path.** Primitives call wolfCrypt with `devId = WH_DEV_ID`. The
  wolfHSM client crypto callback then runs them on the HSM. Hash, MAC, AES,
  ECDSA and random output all take this path.
- **Key management.** Key calls use the wolfHSM client API directly
  (`wh_Client_Key*`, `wh_Client_Ecc*`, `wh_Client_Counter*`, `wh_Client_She*`).
- **Secrets.** Secret elements live only in the HSM, in the wolfHSM key cache
  or NVM. The driver keeps a table per key. Each element maps to either a
  wolfHSM key ID or an R5F RAM buffer.
- **Element placement.** Elements 1, 7 and 9 are HSM-resident. The HSM key ID
  is `0x40 + 3 * cryptoKeyId + slot`, with slot 0 for element 1, slot 1 for
  element 9 and slot 2 for element 7. `cryptoKeyId` must be below 64. All other
  elements live in a static 2048-byte RAM pool.
- **Transport.** Nothing in TIFS changes. Requests travel over the existing
  `HSM_MSG_WOLFHSM_SERVICE`.
- **Hardware.** AES runs on DTHE, ECC P-256 on PKA and the RNG seed comes from
  the TRNG. SHA-2, HMAC, HKDF and X25519 run in software on the HSM M4. That is
  still inside the HSM boundary.

## File layout

Paths are relative to `port/ti/am26xx/autosar/`.

| Path | Purpose |
|---|---|
| `include/Crypto.h` | Public API: 19 functions, prototypes as in the R4.3.1 Crypto Driver spec. |
| `include/Crypto_GeneralTypes.h` | Return codes, algorithm family and mode values, job and key types. |
| `include/Crypto_Cfg.h` | Compile-time switches and limits (DET on, version info on, one-shot max 1024, counter step max 256). |
| `include/Std_Types.h`, `include/Det.h` | Minimal AUTOSAR standard types and the DET interface. |
| `src/Crypto.c` | `Crypto_Init`, `Crypto_GetVersionInfo`, init state, DET helpers. |
| `src/Crypto_Job.c` | `Crypto_ProcessJob` checks and state machine, per-object context, `Crypto_CancelJob`, empty `Crypto_MainFunction`. |
| `src/Crypto_Key.c` | Key table: element set, get, copy, IDs, validity, persistence and restore. |
| `src/Crypto_KeyMgmt.c` | `Crypto_KeyGenerate`, `Crypto_KeyDerive`, key exchange, `Crypto_RandomSeed`, certificate stubs. |
| `src/Crypto_Prim_Hash.c` | HASH (SHA-2 family). |
| `src/Crypto_Prim_Mac.c` | MACGENERATE and MACVERIFY (CMAC, HMAC). |
| `src/Crypto_Prim_Cipher.c` | ENCRYPT, DECRYPT, AEADENCRYPT, AEADDECRYPT (AES ECB, CBC, CTR, GCM). |
| `src/Crypto_Prim_Sign.c` | SIGNATUREGENERATE and SIGNATUREVERIFY (ECDSA P-256, SHA-256). |
| `src/Crypto_Prim_Misc.c` | RANDOMGENERATE and the secure counter services. |
| `src/Crypto_Wh.{c,h}` | wolfHSM binding: client hook, error map, byte-order converters, key ID scheme. |
| `src/Crypto_Int.h` | Internal declarations and limits (`CRYPTO_MAX_OBJECTS`, `CRYPTO_MAX_KEYS`, `CRYPTO_KEY_RAM_POOL`). |
| `src/Crypto_Stubs.c` | Weak default DET implementation that records the last error (used by the tests). |
| `cfg/Crypto_DemoCfg.c` | Demo configuration: one object, the 17 keys (0-16) listed below. |
| `test/host/` | Host test build: the test functions, the test table (`crypto_test_list.c`), the harness (`crypto_test_main.c`), the Makefile and the wolfHSM and wolfCrypt configuration used by the host build. |
| `../mcu/wh_am26xx_autosar_demo.c` | Board demo. Runs the same test table on the HSM and checks key 0 across boots. |

The `test/host` sources also build on the board. `crypto_test_main.c` is
excluded there. `mcu/wolfhsm_client.mak` lists the files for
`WOLFHSM_TEST=autosar`.

## Demo configuration

`cfg/Crypto_DemoCfg.c` defines one object (object 0, synchronous only) and the
keys below. Sizes are in bytes. RA and WA are the read and write access of the
element. "HSM" marks an element in the HSM (elements 1, 7, 9). "partial"
allows partial writes or reads of the element.

| Key | Type | Elements (ID, size, RA / WA, placement, notes) |
|---|---|---|
| 0 | AES-128 | 1 (16, DENIED / ALLOWED, HSM, persistent); 5 (16, ALLOWED / ALLOWED, RAM, partial) |
| 1 | AES-128, exportable | 1 (16, ALLOWED / ALLOWED, HSM); 5 (16, ALLOWED / ALLOWED, RAM, partial) |
| 2 | AES-128, wrapped | 1 (16, ENCRYPTED / ENCRYPTED, HSM); 5 (16, ALLOWED / ALLOWED, RAM, partial) |
| 3 | ECC P-256 private | 1 (96, DENIED / ALLOWED, HSM); 10 (64, ALLOWED / DENIED, RAM) |
| 4 | ECC P-256 public | 1 (64, ALLOWED / ALLOWED, RAM) |
| 5 | ECDH P-256 | 1 (32, DENIED / DENIED, HSM); 9 (32, INTERNAL / DENIED, HSM); 10 (64, ALLOWED / DENIED, RAM); 12 (1, DENIED / DENIED, RAM, init 0x00); 5 (16, ALLOWED / ALLOWED, RAM) |
| 6 | HKDF input | 1 (32, DENIED / ALLOWED, HSM, partial); 13 (32, ALLOWED / ALLOWED, RAM, partial); 14 (4, ALLOWED / ALLOWED, RAM); 15 (1, ALLOWED / ALLOWED, RAM, init 0x01) |
| 7 | AES-128 random | 1 (16, DENIED / DENIED, HSM); 17 (1, ALLOWED / ALLOWED, RAM, init 0x00) |
| 8 | ECDH P-256 | Same layout as key 5 |
| 9 | HMAC key | 1 (32, DENIED / ALLOWED, HSM, partial) |
| 10 | ECC P-256 generated | 1 (96, DENIED / DENIED, HSM); 10 (64, ALLOWED / DENIED, RAM); 17 (1, ALLOWED / ALLOWED, RAM, init 0x01) |
| 11 | X25519 | 1 (32, DENIED / DENIED, HSM); 9 (32, INTERNAL / DENIED, HSM); 10 (32, ALLOWED / DENIED, RAM); 12 (1, DENIED / DENIED, RAM, init 0x01) |
| 12 | X25519 | Same layout as key 11 |
| 13 | CMAC-KDF input | 1 (16, DENIED / ALLOWED, HSM, partial); 13 (32, ALLOWED / ALLOWED, RAM, partial); 15 (1, ALLOWED / ALLOWED, RAM, init 0x02) |
| 14 | SHE PRNG seed | 4 (1, ALLOWED / ALLOWED, RAM, init 0x01) |
| 15 | AES, 42-byte output | 1 (42, ALLOWED / DENIED, RAM) |
| 16 | SHE key, slot 4 | 1 (64, DENIED / ALLOWED, HSM, BIN_SHEKEYS: M1\|M2\|M3); 2 (48, ALLOWED / DENIED, RAM: M4\|M5 proof); 1000 (1, DENIED / DENIED, RAM, init 0x04: SHE slot) |

Two counters, IDs 1 and 2, are secure counters (`Crypto_Config.secureCounterIds`).
Both are wolfHSM NVM counters.

Algorithm selector elements (1 byte, vendor-defined):

| Element | Key operation | Values |
|---|---|---|
| 12 | Key exchange | `0x00` ECDH NIST P-256, `0x01` X25519 |
| 15 | Key derive | `0x01` HKDF-SHA256, `0x02` CMAC-KDF |
| 17 | Key generate | `0x00` symmetric random (length = element 1 size), `0x01` ECC P-256, `0x02` X25519 |
| 4 | Random seed (RNG) | `0x00` HSM DRBG (no external seed), `0x01` SHE PRNG |

## Vendor decisions and known limitations

1. **Synchronous only** (decision of 2026-12-03). Asynchronous jobs return
   `E_NOT_OK` with DET `CRYPTO_E_PARAM_VALUE`. There is no job queue and no
   CryIf callback. `Crypto_MainFunction` is empty.
   `Crypto_CancelJob` resets an ACTIVE streaming job. An HSM call that is in
   flight cannot be aborted. Its result is discarded and the job returns
   `CRYPTO_E_JOB_CANCELED`. That path is implemented but not tested.
2. **Byte order.** ECDSA P-256 output is raw `r|s`, 32 + 32 bytes, big-endian.
   ECC keys are little-endian: public `X|Y` (64 B), private `X|Y|d` (96 B).
   X25519 values are 32 B little-endian.
3. **Hash and MAC truncation** keeps the first `resultLength` bytes. The
   MAC verify `secondaryInputLength` is in **bytes**. The R4.3.1 CSM
   `macLength` is in bits, so the CSM or CryIf layer must convert.
4. **One-shot limit.** `CRYPTO_WH_ONESHOT_MAX` is 1024 bytes for HMAC, AES-GCM
   and SHE MAC and cipher. The HSM runs these one-shot, so the driver buffers
   the input. Hash, CMAC, AES-ECB, CBC and CTR, and ECDSA stream.
5. **Cipher.** No padding: ECB and CBC totals must be whole 16-byte blocks.
   The IV comes from element 5 (CBC and CTR 16 B, GCM 12 to 16 B). The GCM tag
   is 16 B on output and 12 to 16 B accepted on decrypt. On a tag mismatch the
   driver returns `E_OK`, verify is `NOT_OK`, the output is wiped and its
   length is 0.
6. **Secure counters.** 32-bit wolfHSM NVM counters, created by
   `Crypto_Init`. Step limit is 256 per call (`CRYPTO_WH_COUNTER_MAX_STEP`).
   Overflow is checked before the increment, so the counter does not wrap.
   Counters persist across a reset through the sealed keyring.
7. **Algorithm selectors.** The values are in the table above. Those values
   are vendor choices, not from the spec.
8. **Not supported:** PBKDF2 key derivation, external seeding of the HSM DRBG,
   certificate parse and verify (the HSM image is built with `NO_CERTS`), SHE
   keys with HMAC, CTR or GCM, and restoring SHE key state in the driver after
   a re-init.
9. **Access rights.** `RA_` and `WA_` values: ALLOWED, DENIED, ENCRYPTED
   (wrapped with the HSM device wrap key, AES-GCM) and INTERNAL.
   - `RA_ENCRYPTED` elements must be exportable inside wolfHSM, because the
     wrap export refuses non-exportable keys. Another wolfHSM client with the
     same client ID could therefore export such an element in plaintext.
   - A `WA_ENCRYPTED` blob must carry the element's key ID in its metadata.
10. **Key validity.** Every element Set, Copy or internal write invalidates the
    key. Set the IVs and other elements first, then call `Crypto_KeySetValid`.
    Persistent elements are committed to the HSM NVM at `SetValid`. If power is
    lost between Set and SetValid, the old value comes back. Restored
    persistent elements report `len = maxSize`. The existence probe at Init is
    a wrap export and releases no plaintext.
11. **Copy.** An HSM element can be copied only if `RA_ALLOWED`. A RAM element
    can be copied if `RA_ALLOWED` or `RA_INTERNAL`. The target must be
    `WA_ALLOWED` or `WA_INTERNAL`. `Crypto_KeyCopy` stops at the first element
    that fails.
12. **Static limits.** `CRYPTO_MAX_OBJECTS` 2, `CRYPTO_MAX_KEYS` 32,
    `CRYPTO_MAX_KEY_ELEMENTS` 8, RAM element pool 2048 bytes. HSM keys need
    `cryptoKeyId` below 64. The HSM key cache has 16 slots and the driver
    never evicts, so the configuration must fit in the cache. The keyring
    limit is 8192 sealed bytes. The algorithm match uses family, secondary
    family and mode. `keyLength` is ignored. `RANDOMGENERATE` accepts
    `SINGLECALL` only. `Crypto_DeInit` exists for the demo only and is not an
    AUTOSAR service.
13. **Hardware.** See Architecture.

## Build and run the host tests

The host build uses clang or gcc with a wolfSSL source tree and the wolfHSM
memory transport. The harness runs the client and the server in one process,
with a RAM-simulated flash NVM.

```sh
make -j8 -C port/ti/am26xx/autosar/test/host WOLFSSL_DIR=<wolfssl-upstream> run
```

Run `clean` as a separate call:

```sh
make -C port/ti/am26xx/autosar/test/host clean
```

`WOLFHSM_DIR` defaults to the wolfHSM checkout that contains this directory.
`WOLFSSL_DIR` defaults to `<wolfHSM>/../wolfssl/wolfssl-upstream`. Pass it
explicitly when the wolfSSL tree is elsewhere.

The last line of the run is `N passed, M failed`. The expected result is
`64 passed, 0 failed`.

## Board run

The board runs the same test table as the host, through the real wolfHSM
server in the TIFS HSM runtime. The demo (`mcu/wh_am26xx_autosar_demo.c`) runs
63 of the 64 tests. It leaves out `test_persist_restore`, because the
persistence check runs as a two-boot check instead (see below).

Requirements:

- MCU+ SDK `hsm_services` example (`am263px-cc`, `r5fss0-0_nortos`,
  `ti-arm-clang`), with the MCU+ SDK changes of the fork branch.
- HSM image built from the TIFS-files repository with the keyring fix from
  commit `fa35889` (zero-length NVM objects). The image must be built with
  `WH_SHE_TEST=yes` for the SHE tests.
- UART boot (sysboot `0001`).

Build. Start from a clean tree and run `make` twice:

```sh
cd <mcu_plus_sdk>/examples/drivers/hsmclient/hsm_services/am263px-cc/r5fss0-0_nortos/ti-arm-clang
rm -rf obj
make WOLFHSM_PATH=<wolfHSM> DEVICE_TYPE=HS WOLFHSM_TEST=autosar all
make WOLFHSM_PATH=<wolfHSM> DEVICE_TYPE=HS WOLFHSM_TEST=autosar all
```

Load the HS secondary bootloader and the application with
`tools/boot/uart_bootloader.py`. Open the UART console within about 5 seconds
of reset. A passing run prints `63 passed, 0 failed` for the table, then, after the
key 0 step, `[autosar] boot complete, 0 failed`.

### Persistence check (two boots)

The demo replaces `test_persist_restore` with a check across boots:

- Each boot starts with `Crypto_Init` and checks whether key 0 came back from
  the sealed keyring. The check uses one AES-ECB block with key 0 and compares
  it with the same block in software AES. The key is never read.
- At the end of every boot, the demo destroys the test SHE keys, sets key 0
  to a fixed pattern, marks it valid and exports the keyring with
  `wh_Am26xx_KeyringPersist`.

Expected output:

```
first boot:  [autosar] key0 restored: no     (then "key0 set, keyring persisted, seq N")
later boots: [autosar] key0 restored: yes
```

Reset the board (POR) between boots and load the image again.

### Shared NVM with the wolfHSM suite

The autosar demo and the wolfHSM suite (`WOLFHSM_TEST=suite`) share one HSM NVM
and one OSPI keyring. The suite expects counter 1 to be absent.

Before you run the suite after the demo, do one demo boot built with
`WH_CLIENT_EXTRA_DEFINES=-DWH_AM26XX_AUTOSAR_CLEAN`. That build destroys the
secure counters before the keyring is exported. The first suite boot after it
may report the keyring check once.

### Memory

Autosar build, R5F application:

- OCRAM bank 0: `0x25d0` used of `0x40000`.
- OCRAM_HI: `0x7b8e8` used of `0x100000`. This includes the 224 KB heap and
  the 32 KB stack.

HSM image, after the keyring fix: about 12.9 KB free for code and data, about
2.7 KB free for uninitialised data and about 81 KB of extension RAM.

## Related files

- [COVERAGE.md](COVERAGE.md): coverage matrix and test evidence.
- `../README.md`: the port README (build variables, boot, keyring).
- `../mcu/wh_am26xx_autosar_demo.c`: board demo.
- `../mcu/wolfhsm_client.mak`: `WOLFHSM_TEST=autosar` selection.
