/*
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfHSM.
 *
 * wolfHSM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfHSM is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfHSM.  If not, see <http://www.gnu.org/licenses/>.
 */
/*
 * port/ti/am26xx/tifs/wh_am26xx_dice.h
 *
 * DICE service of the wolfHSM server in the TIFS HSM runtime (service
 * WH_AM26XX_SVC_DICE). The HSM holds the unique device secret (UDS) and the
 * compound device identifiers (CDI), measures layer 0 (the first mutable
 * code, wolfBoot in OCRAM) itself, takes the layer 1 measurement (the boot
 * image) from layer 0, and builds and signs the attestation token (EAT,
 * COSE_Sign1, the claim layout of wolfBoot src/dice/dice.c) with a key
 * derived from the final CDI that no client can use for anything else.
 *
 *   INIT    H_HSM = SHA-256(HSM .text || HSM .rodata), measured by the HSM
 *           itself once per HSM boot (platform hook hsmMeasure)
 *   L0      H_L0  = SHA-256(L0 range || le32(SBL software revision) || H_HSM)
 *           CDI_0 = HKDF-SHA256(ikm UDS, salt H_L0, info "WOLFBOOT-CDI-0")
 *           UEID  = 0x01 || SHA-256(UDS), then the UDS is zeroized
 *   EXTEND  CDI_1 = HKDF-SHA256(ikm CDI_0, salt image hash, info "WOLFBOOT-CDI")
 *   SEAL    seed  = HKDF(ikm CDI, salt "WOLFBOOT-IAK", info "WOLFBOOT-IAK")
 *           d     = HKDF(ikm seed, salt "WOLFBOOT-IAK", info "WOLFBOOT-IAK-KEY"),
 *                   reduced into [1, n-1]; the CDI is zeroized
 *   TOKEN   COSE_Sign1 over the claims, ESP256, signed with d
 *
 * Device identity (P6, DICE-P6-SPEC.md):
 *   L0      DeviceID: seed = HKDF(CDI_0, salt "WOLFBOOT-DEVICEID", info
 *           "WOLFBOOT-DEVICEID"), d = HKDF(seed, ... "-KEY"), reduced into
 *           [1, n-1]; public key by the PKA. d lives until SEAL. Bound to the
 *           UDS, wolfBoot and the HSM firmware.
 *   SEAL    the alias certificate (X.509, DiceTcbInfo with the app hash and the
 *           debug flag) for the IAK is built from a fixed DER template. The
 *           newest valid record of the certificate chain storage in OSPI (read
 *           through the DAC window, R5F-written) is consulted: when its alias
 *           cert has byte-identical TBS it is reused (no signing), else the HSM
 *           signs a new one with the DeviceID key. The DeviceID private key is
 *           then zeroized. The HSM never writes flash.
 *   LSIGN   labeled signing with the IAK: SHA-256(label block || hash), the
 *           HSM builds the label block (SPDM 1.2 signing contexts).
 *   MEAS    what was measured; the R5F builds the SPDM measurement blocks.
 *   Lock    R5SS0 reset latch or runtime debug open -> IAK zeroized, LOCKED.
 *   Core    L0/EXTEND/SEAL/TOKEN/LSIGN only from R5F0_0 (mailbox core id).
 *
 * Calls out of order return WH_AM26XX_SVC_ERR_STATE and change nothing. A
 * failing step zeroizes all secrets and the chain stays failed until reset.
 *
 * The core (wh_am26xx_dice.c) only uses wolfCrypt. The platform, what the
 * HSM derives the UDS from and what it measures, is a whAm26xxDicePlat, so the
 * host unit test (port/ti/am26xx/test/dice_host) runs the same code.
 */

#ifndef PORT_TI_AM26XX_TIFS_WH_AM26XX_DICE_H_
#define PORT_TI_AM26XX_TIFS_WH_AM26XX_DICE_H_

#include <stdint.h>

#include "wolfhsm/wh_settings.h"
#include <wolfssl/wolfcrypt/random.h>

#include "port/ti/am26xx/wh_am26xx_svc.h"

/* Devkey purpose of the UDS (wh_am26xx_devkey.h) */
#define WH_AM26XX_DEVKEY_DICE_UDS 0x04u

/* Layer 0 range the HSM measures: wolfBoot code and read-only data in OCRAM,
 * padded with zeros up to the length. Must be the range wolfBoot's linker
 * script places .vectors, .text and .rodata in (AM263PX_DICE_L0_LEN in the
 * wolfBoot makefile): the HSM and wolfBoot builds must agree. */
#ifndef WH_AM26XX_DICE_L0_ADDR
#define WH_AM26XX_DICE_L0_ADDR 0x70002000u
#endif
#ifndef WH_AM26XX_DICE_L0_LEN
#define WH_AM26XX_DICE_L0_LEN 0x18000u
#endif

/* PSA lifecycle claim: secured (HS-SE device). A SELF_REPORT build reports
 * non-PSA RoT debug, so no verifier mistakes it for a measured chain. */
#define WH_AM26XX_DICE_LIFECYCLE_SECURED 0x3000u
#define WH_AM26XX_DICE_LIFECYCLE_SELF    0x4000u

/* 1: boot firmware (HSM + wolfBoot) is locked ROM, only the app hash is
 * reported (alias cert FWID, MEAS, token component). 0: the boot hashes are
 * reported as well (products with updatable boot firmware). */
#ifndef WH_AM26XX_DICE_BOOT_AS_ROM
#define WH_AM26XX_DICE_BOOT_AS_ROM 1
#endif

/* R5SS0 reset latch bits that lock the IAK: R5SS POR (0), CORE0 (1),
 * CORE0_VIM (3) of HSM_SOC_CTRL.HSM_R5SS0_RST_INTAGG_STATUS_RAW */
#define WH_AM26XX_DICE_RST_MASK 0x0Bu
/* all latch bits SEAL clears (adds CORE1 and CORE1_VIM, which also set at boot) */
#define WH_AM26XX_DICE_RST_CLEAR_ALL 0x1Fu
/* dbgState hook result: raw debug state bits in the low byte, and this bit
 * when the platform decides debug is open */
#define WH_AM26XX_DICE_DBG_OPEN 0x100u

/* implementation id claim: SHA-256 of this string */
#define WH_AM26XX_DICE_IMPL_ID_STRING "TI AM263Px wolfHSM DICE v1"

typedef struct {
    /* Derive the 32 byte UDS into uds. Returns 0 on success. */
    int (*deriveUds)(uint8_t uds[32]);
    /* Software revision of the SBL certificate, bound into H_L0 */
    uint32_t (*getSwRev)(void);
    /* Measure the HSM firmware itself (immutable code and read-only data, not
     * .data/.bss/stacks/heap/extension RAM) into out. Called once by
     * wh_Am26xx_DiceInit(); the chain stays failed if it is missing or fails. */
    int (*hsmMeasure)(uint8_t out[32]);
    /* 64 bit HSMRt version (HsmClient_getVersion); reported by STATUS only */
    uint64_t (*hsmVersion)(void);
    /* Layer 0 range */
    const uint8_t* l0Base;
    uint32_t       l0Len;
    /* Address reported in STATUS (the number l0Base was made from) */
    uint32_t l0Addr;
    /* Certificate chain storage in the OSPI DAC window (8 KB, A/B records of
     * wh_am26xx_cstore_fmt.h), or NULL when the window is not usable: then
     * every SEAL signs a new alias cert. */
    const uint8_t* (*certStore)(void);
    /* R5SS0 reset latch (HSM_R5SS0_RST_INTAGG_STATUS_RAW) and clearing of the
     * given bits. Optional (no lock without them). */
    uint32_t (*rstStatus)(void);
    void (*rstClear)(uint32_t bits);
    /* Debug state at SEAL: non-zero when debug is open. Optional. */
    uint32_t (*dbgState)(void);
#ifdef WH_AM26XX_DICE_TIMING
    /* TIMING builds only: free-running microsecond clock of the HSM */
    uint32_t (*timeUs)(void);
#endif
    /* RAM for the alias cert: WH_AM26XX_DICE_ALIAS_MAX bytes (public data, may
     * be extension RAM) */
    uint8_t* stage;
} whAm26xxDicePlat;

/* Reset the chain and set the platform. Call once at HSM start. */
void wh_Am26xx_DiceInit(const whAm26xxDicePlat* plat);

/* Service handler core. rng/devId are the server's. Returns
 * WH_AM26XX_SVC_ERR_* like a whAm26xxSvcHandler. */
/* callerCore is the core id of the hardware mailbox, never from the payload */
int32_t wh_Am26xx_DiceHandle(WC_RNG* rng, int devId, uint32_t callerCore,
                             uint32_t subSvcId, const uint8_t* in,
                             uint32_t inLen, uint8_t* out, uint32_t outCap,
                             uint32_t* outLen);

#ifdef WH_AM26XX_DICE_TIMING
/* TIMING builds only (T1): stage timestamps of the HSM clock (timeUs hook) of
 * this boot; out[0] = now, out[1..] = events: 0 init, 1 L0 start, 2 L0 end,
 * 3 EXTEND start, 4 EXTEND end, 5 SEAL start, 6 IAK derived, 7 alias TBS built,
 * 8 storage read and compared (or no storage), 9 alias signed (= 8 when
 * reused), 10 SEAL end (DeviceID key zeroized, latch cleared). 0 = not reached. */
#define WH_AM26XX_DICE_TM_N 12u
void wh_Am26xx_DiceTiming(uint32_t out[1 + WH_AM26XX_DICE_TM_N]);
#endif

/* Lock the IAK until the next HSM reset (called when debug is opened at
 * runtime). Safe in any state. */
void wh_Am26xx_DiceLock(void);

#endif /* !PORT_TI_AM26XX_TIFS_WH_AM26XX_DICE_H_ */
