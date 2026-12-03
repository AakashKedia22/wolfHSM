# AUTOSAR Crypto Driver over wolfHSM: coverage

Scope: AUTOSAR CP R4.3.1 Crypto Driver (`Crypto_*`), implemented in
`port/ti/am26xx/autosar/` on the AM263Px R5F, with the wolfHSM server in the
TIFS HSM runtime (this HSM image). Driver overview and build steps are in
[README.md](README.md).

Requirement IDs (`SWS_Crypto_xxxxx`) are the IDs cited in the driver source
and the host tests. They are not re-checked here against the spec text.
Where a function has no ID cited, the column says so.

## Summary

| Area | Result |
|---|---|
| APIs | 19 functions: 14 full, 2 partial, 2 not supported, `Crypto_MainFunction` provided empty |
| Services | 12 of 12, synchronous |
| Algorithm families | 9 supported, 7 in wolfHSM but not in this HSM image, 14 not available (30 values in `Crypto_AlgorithmFamilyType`, excluding NOT_SET) |
| Host tests | 64 passed, 0 failed |
| Board tests | 63 passed, 0 failed (AM263Px LaunchPad, HS-SE, UART boot) |

## APIs

| API | Status | SWS IDs cited | Mechanism and notes |
|---|---|---|---|
| `Crypto_Init` | Full | 00045 | Liveness check of the HSM. Restores persistent keys from NVM (existence probe, no plaintext). |
| `Crypto_GetVersionInfo` | Full | none cited | Tests: `test_version_info`, `test_version_null`. |
| `Crypto_ProcessJob` | Full, for the services and algorithms in this matrix | 00020, 00023, 00025, 00034, 00057-00072, 00118, 00123-00125, 00136-00146, 00181, 00183 | Job state machine in `Crypto_Job.c`; primitives through wolfCrypt with `WH_DEV_ID`. |
| `Crypto_CancelJob` | Full for synchronous jobs | 00181, 00183 | Resets an ACTIVE streaming job. An in-flight HSM call cannot be aborted; its result is discarded (`CRYPTO_E_JOB_CANCELED`). The in-flight path is implemented but not tested. |
| `Crypto_MainFunction` | Provided, empty | none cited | Synchronous processing only. |
| `Crypto_KeyElementSet` | Full | 00039, 00075-00093 | HSM `KeyCache`, `Evict`, `Commit`, `KeyWrapExport` and `UnwrapAndCache` for HSM elements; RAM pool for the rest. Access rights ALLOWED, DENIED, ENCRYPTED, INTERNAL. |
| `Crypto_KeySetValid` | Full | 00039, 00139, 00140 | Validates the key; persistent elements are committed to the HSM NVM here. |
| `Crypto_KeyValidSet` (obsolete) | Full | none cited | Same as `Crypto_KeySetValid`. |
| `Crypto_KeyElementGet` | Full | 00039, 00075-00093 | Denied and internal elements return `CRYPTO_E_KEY_READ_FAIL`. Wrapped elements unwrap through the device wrap key. |
| `Crypto_KeyElementCopy` | Full | 00139, 00140, 00146 | Secret copy only when the source is readable (`RA_ALLOWED`, or `RA_INTERNAL` for RAM elements). |
| `Crypto_KeyCopy` | Full | 00139, 00140, 00146 | Stops at the first failing element. |
| `Crypto_KeyElementIdsGet` | Full | none cited | Tests: `test_ids_get`. |
| `Crypto_KeyGenerate` | Full | none cited | Symmetric random, ECC P-256 and X25519. HSM `KeyCacheRandom`, `EccMakeCacheKey`, `Curve25519MakeCacheKey`. |
| `Crypto_KeyExchangeCalcPubVal` | Full | none cited | ECDH P-256 and X25519. HSM `MakeCacheKeyAndExportPublic`. |
| `Crypto_KeyExchangeCalcSecret` | Full | none cited | The shared secret stays in the HSM (`SharedSecretCacheKey`). |
| `Crypto_KeyDerive` | Partial | none cited | HKDF-SHA256 and CMAC-KDF. PBKDF2 not available (`NO_PWDBASED`). |
| `Crypto_RandomSeed` | Partial | none cited | SHE PRNG seed only (`SheExtendSeed`). The HSM DRBG reseeds from the TRNG and takes no external seed. |
| `Crypto_CertificateParse` | Not supported | none cited | Returns `E_NOT_OK` after the DET checks. HSM image built with `NO_CERTS`. |
| `Crypto_CertificateVerify` | Not supported | none cited | Returns `E_NOT_OK` after the DET checks. |

Tests for the key store group are in `test/host/test_key.c` (header cites
00039, 00075-00093, 00139, 00140, 00146, 00148, 00155, 00160, 00196, 00197).
The IDs 00148, 00155 and 00160 are cited in the plan as API signature IDs.

## Services

All 12 services of `Crypto_ServiceInfoType` are supported:

| Service | Primitive | Streaming | Notes |
|---|---|---|---|
| HASH | SHA-224, SHA-256, SHA-384, SHA-512 | yes | Truncation keeps the first `resultLength` bytes (00065). |
| MACGENERATE | CMAC (AES), HMAC (SHA-2) | CMAC yes; HMAC one-shot | HMAC input limit 1024 bytes. |
| MACVERIFY | CMAC (AES), HMAC (SHA-2) | CMAC yes; HMAC one-shot | `secondaryInputLength` in bytes (00065, 00136). |
| ENCRYPT | AES ECB, CBC, CTR | yes | No padding. |
| DECRYPT | AES ECB, CBC, CTR | yes | No padding. |
| AEADENCRYPT | AES-GCM | one-shot, 1024 bytes | Tag 16 B. |
| AEADDECRYPT | AES-GCM | one-shot, 1024 bytes | Tag 12 to 16 B. Mismatch: `E_OK`, verify `NOT_OK`, output wiped, length 0. |
| SIGNATUREGENERATE | ECDSA P-256, SHA-256 | yes | Output raw `r\|s`, 32 + 32 bytes, big-endian. |
| SIGNATUREVERIFY | ECDSA P-256, SHA-256 | yes | ECC keys little-endian (00190, 00191). |
| SECCOUNTERINCREMENT | wolfHSM NVM counter, 32-bit | n/a | Step limit 256 per call. Overflow checked before increment (00137). |
| SECCOUNTERREAD | wolfHSM NVM counter, 32-bit | n/a | Counters 1 and 2 in the demo configuration. |
| RANDOMGENERATE | HSM DRBG | n/a | `SINGLECALL` only. |

## Algorithm families

Values from `Crypto_AlgorithmFamilyType` (30 values, excluding NOT_SET).

| Status | Count | Families |
|---|---|---|
| Supported | 9 | AES (128, 256; DTHE), SHA2_224, SHA2_256, SHA2_384, SHA2_512 (software on the HSM M4), ECCNIST (P-256 only; PKA), RNG (Hash_DRBG, TRNG seed), SECURECOUNTER (wolfHSM NVM), CUSTOM (X25519, SHE) |
| In wolfHSM, not in this HSM image | 7 | RSA (needs `WH_RSA=yes`), ED25519, SHA1, SHA3_224, SHA3_256, SHA3_384, SHA3_512. Enabling them costs HSM RAM (about 28 KB free without RSA). |
| Not available | 14 | 3DES, CHACHA, SHA2_512_224, SHA2_512_256, SHAKE128, SHAKE256, RIPEMD160, BLAKE_1_256, BLAKE_1_512, BLAKE_2s_256, BLAKE_2s_512, BRAINPOOL, SIPHASH, ECIES |

## Modes

| Mode | Status |
|---|---|
| ECB, CBC, CTR, GCM, CMAC, HMAC | Supported |
| RSAES_OAEP, RSAES_PKCS1_v1_5, RSASSA_PSS, RSASSA_PKCS1_v1_5 | Only with `WH_RSA=yes` |
| CFB, OFB, XTS, GMAC, CTRDRBG, 8/12/20ROUNDS, SIPHASH_2_4, SIPHASH_4_8 | Not available. The HSM DRBG is Hash_DRBG. |

## Key formats

| Format | Status |
|---|---|
| `BIN_OCTET` (symmetric; ECC `X\|Y` public, `X\|Y\|d` private; X25519 32 B) | Supported (00190, 00191, 00192) |
| `BIN_SHEKEYS` (SHE M1\|M2\|M3) | Supported |
| RSA formats | Only with `WH_RSA=yes` |
| PKCS8, IDENT_PUBLICKEY, X.509, CVC | Not supported |

## Key management and behaviour

| Feature | Status | Notes |
|---|---|---|
| Key validity | Supported | Keys used before `Crypto_KeySetValid` return `CRYPTO_E_KEY_NOT_VALID` (00039), also after a restore from NVM. |
| Partial access, init values | Supported | |
| Virtual elements | Not supported | Only used by certificates. |
| Persistent keys (`CryptoKeyElementPersist`) | Supported | wolfHSM NVM, sealed keyring in OSPI. No rollback protection. |
| Secret isolation | Supported | Secret elements stay in the HSM unless `RA_ALLOWED`. Derived and agreed secrets are created inside the HSM. |
| Synchronous processing | Supported | |
| Asynchronous processing, job queue, priority, CryIf callback (00027-00033, 00119, 00121, 00179) | Not implemented | Async jobs return `E_NOT_OK` with DET `CRYPTO_E_PARAM_VALUE`. Decision of 2026-12-03. |
| Busy object (00034) | Supported for the synchronous case | One active job per object; a second job returns `CRYPTO_E_BUSY`. |
| n jobs in parallel on n objects (00117) | Not met | One HSM channel, serialised in the HSM service ISR. |
| Hardware use | AES (DTHE), ECC P-256 (PKA), RNG seed (TRNG) | SHA-2, HMAC, HKDF and X25519 run in software on the HSM M4, inside the HSM boundary. |

## Requirement IDs used by the driver

| ID | Where | Meaning in this driver |
|---|---|---|
| 00020 | `Crypto_Job.c` | START from IDLE or ACTIVE resets the job. |
| 00023 | `Crypto_Job.c` | FINISH ends in IDLE. |
| 00025 | `Crypto_Job.c` | Any error discards the job data. |
| 00034 | `Crypto_Job.c` | One streaming job per object. |
| 00039 | `Crypto_Int.h`, `test_cipher.c`, `test_key.c` | Key validity check, `CRYPTO_E_KEY_NOT_VALID`. |
| 00040, 00194 | `Crypto.h` | DET and runtime error codes. |
| 00043 | `Crypto_GeneralTypes.h` | Return code values. |
| 00045 | `Crypto.c` | HSM liveness check at init. |
| 00057-00072 | `Crypto_Job.c`, `test_job.c` | Job, service and algorithm checks (00064 service, 00067 algorithm, 00070 and 00142 pointers and lengths, 00071 input to output on every UPDATE). |
| 00065 | `Crypto_Prim_Hash.c`, `Crypto_Prim_Mac.c` | Truncation keeps the leading bytes. |
| 00118 | `Crypto_Job.c` | UPDATE or FINISH without a started job. |
| 00123-00125 | `test_job.c` | Cited in the job test header; no code comment. |
| 00136-00146 | `Crypto_Job.c`, `test_hash_mac.c`, `test_cipher.c` | Streaming and output rules (00143 job return, 00144, 00181, 00183). |
| 00137 | `Crypto_Prim_Misc.c`, `test_sign_counter.c` | Counter overflow: counter unchanged on failure. |
| 00181, 00183 | `Crypto_Job.c` | A canceled job's result is discarded. |
| 00190, 00191 | `Crypto_Wh.h` | ECC P-256 key material, little-endian. |
| 00192 | `test_sign_counter.c` | X25519 public value, 32 B little-endian. |

## Deviations from the spec

| Item | Deviation | Where documented |
|---|---|---|
| Processing mode | Synchronous only (decision of 2026-12-03). Async IDs are not met. | README, limitation 1 |
| SWS_Crypto_00117 | Not met (one HSM channel). | COVERAGE above |
| MAC verify length | `secondaryInputLength` is in bytes. The R4.3.1 CSM `macLength` is in bits; the CSM or CryIf layer converts. | README, limitation 3 |
| ECDSA output | Raw `r\|s`, not DER. | README, limitation 2 |
| Cipher padding | None. ECB and CBC totals must be whole blocks. | README, limitation 5 |
| GCM verify | Tag mismatch returns `E_OK` with verify `NOT_OK`. | README, limitation 5 |
| One-shot algorithms | HMAC, AES-GCM and SHE MAC and cipher are limited to 1024 bytes of input. | README, limitation 4 |
| Certificates, PBKDF2, DRBG seeding | Not supported. | README, limitation 8 |
| `Crypto_DeInit` | Exists for the demo only; not an AUTOSAR service. | README, limitation 12 |

## Test evidence

Host build (`make -j8 -C port/ti/am26xx/autosar/test/host WOLFSSL_DIR=<wolfssl-upstream> run`):

```
64 passed, 0 failed
```

Board, AM263Px LaunchPad (HS-SE), UART boot, 2026-12-03. The HSM image holds the
keyring fix (commit `fa35889`) and is built with `WH_SHE_TEST=yes`.

| Run | Result |
|---|---|
| `WOLFHSM_TEST=autosar`, boot 1 | `63 passed, 0 failed`, `counter1 0 -> 3`, `key0 restored: no` |
| `WOLFHSM_TEST=autosar`, boot 2 (after POR) | `63 passed, 0 failed`, `counter1 at boot 3`, `key0 restored: yes` |
| `WOLFHSM_TEST=suite`, twice | `35 passed, 44 skipped, 0 failed of 79 tests` on each run, keyring boot load PASS |

The UART logs are kept locally and are not in the repository.
