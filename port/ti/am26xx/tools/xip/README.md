# wolfHSM test suite and console executing in place (XIP)

These scripts build the R5F wolfHSM client (`hsm_services` with `WOLFHSM_TEST=suite` or
`console`) so that its code and constants execute in place from the OSPI flash, read
in 8D with the PHY through the R5F cache and the RL2 flash cache, and the 8D OSPI SBL
that boots it.

What changes for XIP:

| Piece | RAM image | XIP image |
|---|---|---|
| `.text`, `.rodata` | OCRAM_HI | OSPI flash window at `0x6010 0000` (1 MB); `.rodata` on its own 128 KB-aligned segment (the flash writer takes XIP segments only on an erase block) |
| MPU table (`.rodata.cfg`) | OCRAM | OCRAM (needed before the MPU and caches are up) |
| MPU | | 128 MB region at `0x6000 0000`, cached |
| RL2 | | 128 KB bank at `0x7000 0000` (SBL RAM, free after boot) caching `0x6010 0000`-`0x6020 0000` |
| OSPI driver | `CONFIG_OSPI0` | none: the SBL leaves the controller in 8D with PHY, and the keyring store uses the FOTA engine (`WH_BLOBSTORE=flsopskd`) |

The files:

- `variant.py`: SysConfig variant of the `hsm_services` example (`ram`, `xip`, `xip_rl2`).
- `xip_linker.py`: XIP linker script from `mcu/linker_wh_test.cmd`.
- `sbl_ospi_multicore_elf_8d.syscfg`: the 8D-8D-8D OSPI SBL configuration for the
  AM263Px LaunchPad (IS25LX256: internal PHY read capture, grid max-margin tuner,
  tune cache), from the MCU+ SDK branch `optimise-flash-phy-support`.
- `build.sh`: builds both.

## Build

```sh
export MCU_PLUS_SDK_PATH=<mcu_plus_sdk_am263px>
export TI_ENV=<ti-sdk>/.ti-build-env.sh          # optional: SDK environment script
tools/xip/build.sh app xip_rl2                    # the suite, XIP with RL2
tools/xip/build.sh app xip_rl2 WOLFHSM_TEST=console   # with the console app branch
tools/xip/build.sh sbl <dir with hsmRtImg.h>      # 8D SBL with the wolfHSM HSMRt
```

The SBL must carry the wolfHSM HSMRt image (from `wolfhsm-tifs-am263px`, not installed
into the SDK): pass the directory that contains it in the SDK layout
(`security/security_common/drivers/hsmclient/soc/am263px/hsmRtImg.h`).

## Flash and boot

With `tools/boot/uart_uniflash.py` from the MCU+ SDK, the UART uniflash writer, and a
configuration such as:

```
--flash-writer=<sbl_uart_uniflash.release.hs.tiimage>
--file=out/sbl_ospi_8d.hs.tiimage --operation=flash --flash-offset=0x0
--file=out/wh_xip_rl2.mcelf.hs --operation=flash --flash-offset=0x81000
--file=out/wh_xip_rl2.mcelf_xip --operation=flash-mcelf-xip
--file=out/wh_xip_rl2.mcelf_xip --operation=flashverify-mcelf-xip
--file=out/sbl_ospi_8d.hs.tiimage --operation=flashverify --flash-offset=0x0
--file=out/wh_xip_rl2.mcelf.hs --operation=flashverify --flash-offset=0x81000
```

Then set the board to OSPI boot and power-cycle it (on the test automation header of
this setup: `auto sysboot 0003`, then `auto por`).

## Results (AM263Px LaunchPad, 2026-12-11)

- wolfHSM suite, XIP with L1 and RL2: 35 passed, 44 skipped, 0 failed, keyring
  persisted and reloaded by the HSM across power cycles.
- Console `run-all` from a fresh boot (console mode, branch
  `wolfhsm-am263px-console-app`): 108 passed, 0 failed, 20 s.
- Boot, boot loader start to console ready: 105.3 ms (HSM firmware load 77.4 ms,
  application to ready 20.7 ms).
- RL2: about 50% hits just after boot, 95.9% over the self-test.
- Flash window use 26% (268 KB of 1 MB), RAM 28%.
