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
 * Device identity certificates (P4, DICE-P4-SPEC.md):
 *   L0      DeviceID: seed = HKDF(UDS, salt H_HSM, info "WOLFBOOT-DEVICEID"),
 *           d = HKDF(seed, salt "WOLFBOOT-DEVICEID", info "...-KEY"), reduced
 *           into [1, n-1]; public key by the PKA. d lives until SEAL.
 *   SEAL    the alias certificate (X.509, DiceTcbInfo) for the IAK is built
 *           from a fixed DER template and signed with the DeviceID key; it is
 *           stored in NVM only when its TBS differs from the stored one. The
 *           DeviceID private key is then zeroized.
 *   PROVISION  root cert + DeviceID cert (written once, after checks)
 *
 * SPDM (P5, DICE-P5-SPEC.md): in the SEALED state sub-service SPDM answers
 * SPDM 1.2 requests (VERSION, CAPABILITIES, ALGORITHMS, CHALLENGE_AUTH,
 * MEASUREMENTS) with measurements from its own records, signed by the alias
 * key behind the SPDM signing prefix.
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
    /* Certificate storage (optional: without it the service has no alias cert,
     * PROVISION is refused with ERR_DISABLED). ids are WH_AM26XX_DICE_NVM_*.
     * nvmLen returns 0 and the object length when the object exists. nvmWrite
     * stores (or replaces) a server-internal object that clients can read but
     * not modify or destroy, and counts as a keyring change. */
    int (*nvmLen)(uint32_t id, uint32_t* len);
    int (*nvmRead)(uint32_t id, uint32_t off, uint8_t* out, uint32_t len);
    int (*nvmWrite)(uint32_t id, const uint8_t* data, uint32_t len);
    /* Staging RAM for the two certs of PROVISION: 3 * WH_AM26XX_DICE_CERT_MAX
     * bytes (root, DeviceID, scratch) (public data, may be extension RAM).
     * The third slot also holds the last SPDM response. */
    uint8_t* stage;
} whAm26xxDicePlat;

/* Reset the chain and set the platform. Call once at HSM start. */
void wh_Am26xx_DiceInit(const whAm26xxDicePlat* plat);

/* Service handler core. rng/devId are the server's. Returns
 * WH_AM26XX_SVC_ERR_* like a whAm26xxSvcHandler. */
int32_t wh_Am26xx_DiceHandle(WC_RNG* rng, int devId, uint32_t subSvcId,
                             const uint8_t* in, uint32_t inLen, uint8_t* out,
                             uint32_t outCap, uint32_t* outLen);

#endif /* !PORT_TI_AM26XX_TIFS_WH_AM26XX_DICE_H_ */
