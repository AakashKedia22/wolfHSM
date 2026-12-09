# Files changed outside wolfHSM

The AM26xx port needs changes in three other trees. This list names the files
and what changed in each, so the changes can be found and re-applied; it holds
no code from those trees. The TIFS files (TI internal-use licence) and images
built from them are never published: they stay in local repositories only.
The MCU+ SDK (BSD-3-Clause) changes are on a public fork.

Keep this list up to date whenever a file in one of these trees changes.

## TIFS-MCU SDK for AM263Px (TI)

Base: TIFS-MCU nightly 2026-11-04 (26.01). The TIFS tree itself stays
unmodified. The changed and added files, at their TIFS paths, are kept in the
local-only repository `wolfhsm-tifs-am263px` (never pushed), whose HSMRt
makefile builds them over the unmodified TIFS tree.

| File | Status | Change |
|---|---|---|
| `hsm_firmware/am263px/hsse/hsm0-0_nortos/ti-arm-clang/makefile` | changed | HSMRt makefile: builds over `TIFS_PATH` with the local files first, includes `port/ti/am26xx/tifs/wolfhsm_hsmrt.mak`, refuses a SysConfig that opens the DTHE_SLV crypto accelerators to a core other than the HSM, keeps outputs local, `install` target, `__FILE__` prefix maps. |
| `hsm_firmware/am263px/hsse/hsm0-0_nortos/ti-arm-clang/linker.cmd` | changed | `HSM_RAM_CODE_DATA_SIZE` and `HSM_HEAP_SIZE` overridable from the link command line; optional `.hsm_ext_ram` section (`HSM_EXT_RAM`). |
| `hsm_firmware/src/main_nortos.c` | changed | Calls `HsmServer_wolfHsmInit()` before `HsmServer_sendBootNotify()` (`HSM_WOLFHSM_SERVICE_ENABLED`). |
| `source/modules/hsmserver/hsm_wolfhsm_service_router.c` | new | `HSM_MSG_WOLFHSM_SERVICE` router: argument and buffer checks (memory validator, extension RAM refused), private copies, CRCs, dispatch by `svcId`. |
| `source/modules/hsmserver/hsm_wolfhsm_service_router.h` | new | Router API, `WolfHsmServiceReq_t`, error codes, `HSM_WOLFHSM_KDF_DOMAIN` (`0xA5`). |
| `source/modules/hsmserver/hsm_service.h` | changed | `HSM_MSG_WOLFHSM_SERVICE` (`0xA002`). |
| `source/modules/hsmserver/tifs/hsse/soc/am263px/hsm_defines.h` | changed | `NUM_HSM_ISR` 26 with the service. |
| `source/modules/hsmserver/tifs/hsse/soc/am263px/hsm_defines.c` | changed | Service ID and handler at index 25. |
| `source/modules/dkek/dkek.c` | changed | Refuses DKEK labels starting with `0xA5`. |
| `source/modules/hsmserver/hsm_srv_debug.c` | changed (P6) | The debug-firewall open handler calls `wh_Am26xx_DiceLock()` first (with `WH_AM26XX_DICE`), so the DICE attestation key is locked until the next HSM reset. |
| `source/modules/firewall/soc/am263px/secure_asset_exclusion_list.h` | changed | List size 4 with the extension RAM. |
| `source/modules/firewall/soc/am263px/secure_asset_exclusion_list.c` | changed | Extension RAM (`HSM_WOLFHSM_EXT_RAM_BASE/SIZE`) added to the exclusion list. |
| `tools/boot/signing/mcu_rom_image_gen.py` | changed | Accepts OpenSSL 1.1.1, 3.x and 4.x (used by the HSMRt build). |
| `tools/boot/signing/mcu_appimage_x509_cert_gen.py` | changed | `subjectKeyIdentifier = none` (OpenSSL 3/4). |
| `tools/debug_cert/debug_image_gen.py` | changed | `subjectKeyIdentifier = none` (OpenSSL 3/4). |
| `tools/keyring_cert/keyring_cert_gen.py` | changed | `subjectKeyIdentifier = none` (OpenSSL 3/4). |
| `tools/root_of_trust_switching_cert/root_of_trust_switching_cert.py` | changed | OpenSSL 3/4 version check and certificate template. |

Not carried over: `imports.mak` (machine paths; set `TIFS_PATH` and
`MCU_PLUS_SDK_PATH` instead) and a debugger wait loop in the
`crypto_aes_cbc_128` example (debug aid, not part of the HSMRt).

## MCU+ SDK for AM263Px (TI, BSD-3-Clause)

Branch `add-ti-am26xx-device` of the fork
[AakashKedia22/mcu_plus_sdk_am263px](https://github.com/AakashKedia22/mcu_plus_sdk_am263px/tree/add-ti-am26xx-device),
on the SDK nightly 2026-11-04 (`b271c5094`). `hsmRtImg.h` (built from TIFS)
was pushed on 2026-12-03 at the owner's decision, despite the TIFS licence
limits on distributing binaries.

| File | Status | Change |
|---|---|---|
| `source/security/security_common/drivers/hsmclient/hsmclient.c` | changed | `HsmClient_WolfHsmService()`: request CRC, cache maintenance, physical addresses through the driver host buffer, response struct and payload CRC checks. |
| `source/security/security_common/drivers/hsmclient/hsmclient.h` | changed | `WolfHsmServiceReq_t` (same layout as the TIFS router), `HSM_WOLFHSM_SVC_ID_*`, `HSM_WOLFHSM_ERR_*`, `HsmClient_WolfHsmService()` prototype. |
| `source/security/security_common/drivers/hsmclient/hsmclient_msg.h` | changed | `HSM_MSG_WOLFHSM_SERVICE` (`0xA002`). |
| `source/security/security_common/drivers/hsmclient/soc/am263px/hsmRtImg.h` | generated, on the fork (`d7d4ff55a`) | HSMRt image with the wolfHSM service (HS-SE, `WH_SHE_TEST=yes`, keyring fix), written by `make install` of the HSMRt build. The DICE service (`WH_DICE=yes`, `tifs/wh_am26xx_dice.c`) needs no TIFS file change, so a build with it changes this image only. |
| `examples/drivers/hsmclient/hsm_services/am263px-cc/r5fss0-0_nortos/ti-arm-clang/makefile` | changed | Includes `port/ti/am26xx/mcu/wolfhsm_client.mak` when `WOLFHSM_PATH` is set. |
| `examples/drivers/hsmclient/hsm_services/hsm_client_app.c` | changed | Runs `wh_Am26xx_ClientTest()` instead of the demo when `WH_AM26XX_CLIENT_TEST` is defined. |
| `examples/drivers/hsmclient/hsm_services/am263px-cc/r5fss0-0_nortos/example.syscfg` | changed | OSPI0, 1S-1S-1S, direct access (DAC) enabled, for the R5F blob store writer. |
| `examples/drivers/boot/sbl_uart_multicore_elf/am263px-lp/r5fss0-0_nortos/example.syscfg` | changed | OSPI0, 1S-1S-1S, DAC enabled, opened before the HSMRt starts so the HSM can read the key store at boot. |

## wolfSSL (TI AM26xx port)

Branch `wolfHSM-integration-edits` of the wolfSSL fork (one commit on top of
`ti-am26xx-wolfhsm`, the TI AM26xx port on upstream wolfSSL).

| File | Status | Change |
|---|---|---|
| `wolfcrypt/src/port/ti-am26xx/ti-am26xx.h` | changed | `WOLFSSL_TI_EXTERN_HANDLES` (use the handles HSMRt already opened); `wolfSSL_TI_PkaCryptoCb` declared public. |
| `wolfcrypt/src/port/ti-am26xx/ti-am26xx.c` | changed | `WOLFSSL_TI_EXTERN_HANDLES`: no driver open/close, HSMRt's DTHE/TRNG/PKA handles used. |
| `wolfcrypt/src/port/ti-am26xx/ti-pka.c` | changed | `wolfSSL_TI_PkaCryptoCb` no longer static. |
| `wolfcrypt/src/port/ti-am26xx/ti-aes.c` | changed | `wc_AesInit_Id`, `wc_AesInit_Label` and `wc_local_CmacUpdateAes` (helpers that `aes.c` provides when it is not replaced). |
| `wolfcrypt/src/port/ti-am26xx/ti-gcm.c` | changed | `wc_local_AesGcmCheckTagSz`. |
| `wolfcrypt/src/port/ti-am26xx/ti-ecc.c` | changed | `tiEccCheckPub` (public key check for `EC_CHECK_PUB_KEY`); verify with a private-only key via `wc_ecc_make_pub_ex`. |

## AUTOSAR Crypto Driver

The AUTOSAR driver (`autosar/`, `mcu/wh_am26xx_autosar_demo.c`) needs no change
in TIFS, the MCU+ SDK or wolfSSL beyond the files listed above.

The HSM image must be rebuilt from the TIFS-files repository to pick up the
keyring fix in `tifs/wh_am26xx_keyring.c` (zero-length NVM objects, commit
`fa35889`). Without it, the keyring export fails once a wolfHSM counter exists.
