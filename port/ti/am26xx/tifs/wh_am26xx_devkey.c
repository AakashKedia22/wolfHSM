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
 * port/ti/am26xx/tifs/wh_am26xx_devkey.c
 *
 * Device keys derived from the KEK, and the HSM-only firewall region of the
 * extension RAM. See wh_am26xx_devkey.h.
 */

#include "wolfhsm/wh_settings.h"

/* TI CSL and wolfCrypt both define PRAGMA */
#undef PRAGMA

#include <stdint.h>
#include <string.h>

#include <drivers/mpu_firewall/v0/mpu_firewall.h>
#include <drivers/hw_include/am263px/cslr_firewall_defines.h>
#include <modules/aes/aes_cmac.h>
#include <modules/kdf/aes_cmac_kdf.h>
#include <modules/asset/asset.h>
#include <modules/hsmserver/hsm_wolfhsm_service_router.h>

#include "wolfhsm/wh_utils.h"

#include "wh_am26xx_devkey.h"

#if !defined(HSM_WOLFHSM_EXT_RAM_BASE) || !defined(HSM_WOLFHSM_EXT_RAM_SIZE)
#error "HSM_WOLFHSM_EXT_RAM_BASE/SIZE must be set (tifs/wolfhsm_hsmrt.mak)"
#endif
/* The firewall region below covers exactly OCRAM bank 1 */
#if (HSM_WOLFHSM_EXT_RAM_BASE != 0x70080000U) || \
    (HSM_WOLFHSM_EXT_RAM_SIZE != 0x80000U)
#error "the HSM extension RAM must be OCRAM bank 1 (0x70080000, 512KB)"
#endif

/* OCRAM bank 1 firewall region that SysConfig opens to all cores at boot.
 * It is rewritten in place, so no overlapping region decides the outcome. */
#define EXT_RAM_FW_ID     CSL_FW_L2OCRAM_BANK1_SLV_ID
#define EXT_RAM_FW_REGION 0u

WH_UTILS_STATIC_ASSERT(WH_AM26XX_DEVKEY_CONTEXT_LEN <=
                           CONFIG_ASSET_UNIQUEID_LEN_BYTES,
                       "device UID shorter than the KDF context");

/* HSM private RAM (.bss), never in the extension RAM */
static uint8_t  g_kWrap[WH_AM26XX_DEVKEY_LEN] __attribute__((aligned(4)));
static uint8_t  g_kStore[WH_AM26XX_DEVKEY_LEN] __attribute__((aligned(4)));
static uint32_t g_flags  = 0;
static uint32_t g_fwAid  = 0;
static uint32_t g_fwPerm = 0;

static int _Derive(uint8_t purpose, uint8_t* out)
{
    uint8_t label[] = {HSM_WOLFHSM_KDF_DOMAIN, 'w', 'o', 'l', 'f', 'H', 'S',
                       'M', purpose, WH_AM26XX_DEVKEY_VERSION};
    uint8_t            unused[2] = {0}; /* key buffer, not read in KEK mode */
    KDF_CMACCBC_Params p;

    memset(&p, 0, sizeof(p));
    p.label       = label;
    p.label_len   = (uint8_t)sizeof(label);
    p.context     = &gAssetInfo.uniqueID[0];
    p.context_len = (uint8_t)WH_AM26XX_DEVKEY_CONTEXT_LEN;
    p.dkey        = out;
    p.dkey_len    = (uint8_t)WH_AM26XX_DEVKEY_LEN;
    p.key         = unused;
    p.key_mode    = KEK_MODE;

    return (KDF_deriveCMACCBC(&p) == KDF_RETURN_SUCCESS) ? 0 : -1;
}

static int _IsZero(const uint8_t* buf, uint32_t len)
{
    uint8_t  acc = 0;
    uint32_t i;

    for (i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0;
}

int wh_Am26xx_DevKeyDeriveDiceUds(uint8_t* out)
{
    uint8_t again[WH_AM26XX_DEVKEY_LEN];
    int     ret;

    if (out == NULL) {
        return -1;
    }
    ret = _Derive(WH_AM26XX_DEVKEY_DICE_UDS, out);
    /* The derivation repeats and does not give an all-zero secret */
    if (ret == 0) {
        ret = _Derive(WH_AM26XX_DEVKEY_DICE_UDS, again);
    }
    if ((ret == 0) && ((memcmp(again, out, sizeof(again)) != 0) ||
                       _IsZero(out, WH_AM26XX_DEVKEY_LEN))) {
        ret = -1;
    }
    wh_Utils_ForceZero(again, sizeof(again));
    if (ret != 0) {
        wh_Utils_ForceZero(out, WH_AM26XX_DEVKEY_LEN);
    }
    return ret;
}

int wh_Am26xx_DevKeyInit(void)
{
    uint8_t check[WH_AM26XX_DEVKEY_LEN];
    int     ret;

    ret = _Derive(WH_AM26XX_DEVKEY_WRAP, g_kWrap);
    if (ret == 0) {
        ret = _Derive(WH_AM26XX_DEVKEY_STORE, g_kStore);
    }
    /* Self-test: the derivation repeats, gives no all-zero key, and the two
     * purposes give different keys */
    if (ret == 0) {
        ret = _Derive(WH_AM26XX_DEVKEY_WRAP, check);
    }
    if ((ret == 0) &&
        ((memcmp(check, g_kWrap, sizeof(check)) != 0) ||
         _IsZero(g_kWrap, sizeof(g_kWrap)) ||
         _IsZero(g_kStore, sizeof(g_kStore)) ||
         (memcmp(g_kStore, g_kWrap, sizeof(g_kStore)) == 0))) {
        ret = -1;
    }

    wh_Utils_ForceZero(check, sizeof(check));
    if (ret != 0) {
        wh_Utils_ForceZero(g_kWrap, sizeof(g_kWrap));
        wh_Utils_ForceZero(g_kStore, sizeof(g_kStore));
        return ret;
    }
    g_flags |= WH_AM26XX_DEVKEY_FLAG_KEYS;
    return 0;
}

const uint8_t* wh_Am26xx_DevKeyWrap(void)
{
    return ((g_flags & WH_AM26XX_DEVKEY_FLAG_KEYS) != 0) ? g_kWrap : NULL;
}

const uint8_t* wh_Am26xx_DevKeyStore(void)
{
    return ((g_flags & WH_AM26XX_DEVKEY_FLAG_KEYS) != 0) ? g_kStore : NULL;
}

void wh_Am26xx_DevKeySetPortKeyReady(void)
{
    g_flags |= WH_AM26XX_DEVKEY_FLAG_PORTKEY;
}

/* Permission bits as reported by the status service */
static uint32_t _PermBits(const MPU_FIREWALL_RegionParams* r)
{
    return ((uint32_t)r->supervisorReadConfig << 0) |
           ((uint32_t)r->supervisorWriteConfig << 1) |
           ((uint32_t)r->supervisorExecConfig << 2) |
           ((uint32_t)r->userReadConfig << 3) |
           ((uint32_t)r->userWriteConfig << 4) |
           ((uint32_t)r->userExecConfig << 5) |
           ((uint32_t)r->nonSecureConfig << 6) |
           ((uint32_t)r->debugConfig << 7) | ((uint32_t)r->aidxConfig << 8);
}

int wh_Am26xx_ExtRamLock(void)
{
    MPU_FIREWALL_RegionParams r;
    MPU_FIREWALL_RegionParams rb;

    memset(&r, 0, sizeof(r));
    r.id           = EXT_RAM_FW_ID;
    r.regionNumber = EXT_RAM_FW_REGION;
    r.startAddress = HSM_WOLFHSM_EXT_RAM_BASE;
    r.endAddress   = HSM_WOLFHSM_EXT_RAM_BASE + HSM_WOLFHSM_EXT_RAM_SIZE - 1U;
    /* The HSM (M4) only. Data, no code. Secure/non-secure as SysConfig set
     * it, so the HSM's own accesses keep working. */
    r.aidConfig             = (uint32_t)1U << PRIV_ID_M4FSS0_0;
    r.aidxConfig            = 0;
    r.supervisorReadConfig  = 1;
    r.supervisorWriteConfig = 1;
    r.supervisorExecConfig  = 0;
    r.userReadConfig        = 1;
    r.userWriteConfig       = 1;
    r.userExecConfig        = 0;
    r.nonSecureConfig       = 1;
#ifdef WH_AM26XX_EXT_RAM_DEBUG_ACCESS
    r.debugConfig = 1; /* development: JTAG can read the extension RAM */
#else
    r.debugConfig = 0;
#endif

    if (MPU_FIREWALL_setRegion(&r) != FWL_DRV_RETURN_SUCCESS) {
        return -1;
    }

    memset(&rb, 0, sizeof(rb));
    rb.id           = EXT_RAM_FW_ID;
    rb.regionNumber = EXT_RAM_FW_REGION;
    if (MPU_FIREWALL_getRegion(&rb) != FWL_DRV_RETURN_SUCCESS) {
        return -1;
    }
    g_fwAid  = rb.aidConfig;
    g_fwPerm = _PermBits(&rb);
    if ((rb.aidConfig != r.aidConfig) || (rb.aidxConfig != 0) ||
        (rb.startAddress != r.startAddress) ||
        (rb.endAddress != r.endAddress)) {
        return -1;
    }
    g_flags |= WH_AM26XX_DEVKEY_FLAG_FIREWALL;
    return 0;
}

void wh_Am26xx_DevKeyGetStatus(uint32_t* flags, uint32_t* fwAid,
                               uint32_t* fwPerm)
{
    *flags  = g_flags;
    *fwAid  = g_fwAid;
    *fwPerm = g_fwPerm;
}
