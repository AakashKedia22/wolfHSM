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
 * port/ti/am26xx/tifs/wh_am26xx_hsmrt.c
 *
 * wolfHSM server inside the TIFS HSM runtime (HSMRt). Built by
 * wolfhsm_hsmrt.mak. The HSMRt main calls HsmServer_wolfHsmInit() after its
 * usual init flow and before HsmServer_sendBootNotify(); from then on wolfHSM
 * requests arrive as HSM_MSG_WOLFHSM_SERVICE messages through the TIFS service
 * router, next to the baseline TIFS services.
 *
 * One wolfHSM server context serves each client core listed in
 * WH_AM26XX_HSMRT_CLIENT_CORES. Crypto runs in software wolfCrypt seeded from
 * the TRNG through the TIFS RNG module. All channels share one NVM: a RAM-sim
 * flash (contents are lost at reset).
 *
 * With WH_AM26XX_HSM_EXT_RAM the large data (server contexts, NVM backing,
 * wolfCrypt heap) live in the OCRAM extension RAM, see wh_am26xx_hsmrt.h.
 */

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

/* wolfCrypt types.h (pulled in above) and the TI CSL both define PRAGMA();
 * give the TI headers below their own definition */
#undef PRAGMA

#include <stdint.h>
#include <string.h>

#include <kernel/dpl/SystemP.h>
#include <kernel/dpl/DebugP.h>
#include <security_common/drivers/secure_ipc_notify/sipc_notify.h>
#include <modules/hsmserver/hsm_wolfhsm_service_router.h>
#include <modules/crypto/crypto_rng_interface.h>
#include <modules/asset/asset.h>
#include <modules/hsmserver/hsm_version.h>

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/wc_port.h"
#include "wolfssl/wolfcrypt/random.h"
#include "wolfssl/wolfcrypt/cryptocb.h"
#include "wolfssl/wolfcrypt/error-crypt.h"
#ifdef WH_AM26XX_HW_CRYPTO
#include "wolfcrypt/src/port/ti-am26xx/ti-am26xx.h"
#endif

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_utils.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_server.h"
#include "wolfhsm/wh_flash_ramsim.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_nvm_flash.h"
#include "wolfhsm/wh_portkey.h"
#include "wolfhsm/wh_keyid.h"

#include "port/ti/am26xx/wh_transport_am26xx.h"
#include "port/ti/am26xx/wh_am26xx.h"
#include "port/ti/am26xx/wh_am26xx_svc.h"
#include "wh_am26xx_hsmrt.h"
#include "wh_am26xx_devkey.h"
#include "wh_am26xx_keyload.h"
#include "wh_am26xx_keyring.h"
#ifdef WH_AM26XX_DICE
#include "wh_am26xx_dice.h"
#endif

/* SIPC core IDs of the client cores, one wolfHSM server context each */
#ifndef WH_AM26XX_HSMRT_CLIENT_CORES
#define WH_AM26XX_HSMRT_CLIENT_CORES {CORE_ID_R5FSS0_0}
#endif

/* wolfHSM client ID accepted from every client core */
#ifndef WH_AM26XX_HSMRT_CLIENT_ID
#define WH_AM26XX_HSMRT_CLIENT_ID 1
#endif

/* wolfHSM server ID reported to clients */
#ifndef WH_AM26XX_HSMRT_SERVER_ID
#define WH_AM26XX_HSMRT_SERVER_ID 56
#endif

/* RAM-sim NVM flash geometry. The NVM uses two partitions of size / 2. */
#ifndef WH_AM26XX_HSMRT_NVM_SIZE
#define WH_AM26XX_HSMRT_NVM_SIZE (256 * 1024)
#endif
#ifndef WH_AM26XX_HSMRT_NVM_SECTOR_SIZE
#define WH_AM26XX_HSMRT_NVM_SECTOR_SIZE (32 * 1024)
#endif
#ifndef WH_AM26XX_HSMRT_NVM_PAGE_SIZE
#define WH_AM26XX_HSMRT_NVM_PAGE_SIZE 8
#endif

#define TRNG_BLOCK_SIZE 16u

static const uint8_t g_coreIds[] = WH_AM26XX_HSMRT_CLIENT_CORES;
#define CHANNEL_COUNT (sizeof(g_coreIds) / sizeof(g_coreIds[0]))

static const whTransportServerCb g_transportCb[1] = {
    WH_TRANSPORT_AM26XX_SERVER_CB};
static const whFlashCb g_flashCb[1] = {WH_FLASH_RAMSIM_CB};
/* The NVM flash backend, with object adds and removals counted so the
 * keyring export knows when the NVM changed (wh_am26xx_keyring.h).
 * whNvmConfig.cb is not const. */
static whNvmCb g_nvmCb[1] = {{
    .Init           = wh_NvmFlash_Init,
    .Cleanup        = wh_NvmFlash_Cleanup,
    .List           = wh_NvmFlash_List,
    .GetAvailable   = wh_NvmFlash_GetAvailable,
    .GetMetadata    = wh_NvmFlash_GetMetadata,
    .AddObject      = wh_Am26xx_KeyringNvmAddObject,
    .DestroyObjects = wh_Am26xx_KeyringNvmDestroyObjects,
    .Read           = wh_NvmFlash_Read,
}};

static whTransportAm26xxServerContext g_transport[CHANNEL_COUNT] WH_AM26XX_EXT_RAM;
static whCommServerConfig    g_commConfig[CHANNEL_COUNT] WH_AM26XX_EXT_RAM;
static whServerCryptoContext g_crypto[CHANNEL_COUNT] WH_AM26XX_EXT_RAM;
static whServerConfig        g_serverConfig[CHANNEL_COUNT] WH_AM26XX_EXT_RAM;
#ifdef WOLFHSM_CFG_SHE_EXTENSION
static whServerSheContext    g_she[CHANNEL_COUNT] WH_AM26XX_EXT_RAM;
#endif
static whServerContext       g_server[CHANNEL_COUNT] WH_AM26XX_EXT_RAM;

static uint8_t g_nvmMem[WH_AM26XX_HSMRT_NVM_SIZE]
    __attribute__((aligned(8))) WH_AM26XX_EXT_RAM;
static whFlashRamsimCtx   g_flashCtx[1] WH_AM26XX_EXT_RAM;
static whFlashRamsimCfg   g_flashCfg[1] WH_AM26XX_EXT_RAM;
static whNvmFlashContext  g_nvmFlashCtx[1] WH_AM26XX_EXT_RAM;
static whNvmFlashConfig   g_nvmFlashCfg[1] WH_AM26XX_EXT_RAM;
static whNvmConfig        g_nvmCfg[1] WH_AM26XX_EXT_RAM;
static whNvmContext       g_nvm[1] WH_AM26XX_EXT_RAM;

#ifdef WOLFHSM_CFG_DMA
static whServerDmaConfig g_dmaConfig[1] = {{.cb = wh_Am26xx_ServerDmaCb}};
#endif

#if defined(WOLFHSM_CFG_SHE_EXTENSION) && !defined(WH_AM26XX_SHE_TEST)
/* SHE UID: the first WH_SHE_UID_SZ bytes of the device unique ID that the
 * ROM hands to TIFS (gAssetInfo). Read-only, so WH_SHE_SET_UID reports
 * WH_SHE_ERC_WRITE_PROTECTED. */
WH_UTILS_STATIC_ASSERT(WH_SHE_UID_SZ <= CONFIG_ASSET_UNIQUEID_LEN_BYTES,
                       "device UID shorter than the SHE UID");

static int _SheGetDeviceUid(void* ctx, uint8_t* outUid)
{
    (void)ctx;
    if (outUid != NULL) {
        memcpy(outUid, &gAssetInfo.uniqueID[0], WH_SHE_UID_SZ);
    }
    return WH_ERROR_OK;
}

static whServerSheConfig g_sheConfig[1] = {
    {.getUidCb = _SheGetDeviceUid, .setUidCb = NULL, .uidCtx = NULL}};
#endif

static whAm26xxServerChannel g_channels[CHANNEL_COUNT];
static whAm26xxServer        g_am26xx[1];

/* wolfHSM server devId. Its crypto callback (_ServerCryptoCb) exports the
 * device port keys and, with WH_AM26XX_HW_CRYPTO, passes everything else to
 * the TI PKA callback, so keys the server creates run on the PKA. What no
 * callback handles falls back to software. */
#ifdef WH_AM26XX_HW_CRYPTO
#define SERVER_DEVID WOLFSSL_TI_PKA_DEV_ID
#else
#define SERVER_DEVID 0x2D
#endif

/* Port keys: the device keys clients may name (wh_am26xx_devkey.h) */
static whPortKeyContext g_portKey[1] WH_AM26XX_EXT_RAM;

/* WC_KEYSTORE_EXPORT_PLAIN for the by-value device wrap key. Runs inside
 * wh_PortKey_Resolve(): the bytes go to the server's keywrap code only. */
static int _ExportPortKey(wc_CryptoInfo* info)
{
    const uint8_t* key = wh_Am26xx_DevKeyWrap();
    whKeyId        id  = WH_KEYID_ERASED;
    word32*        sz  = info->keystore.op.exportPlain.keySz;

    if ((info->keystore.type != WC_KEYSTORE_EXPORT_PLAIN) ||
        (wh_PortKey_KeyRefToId(info->keystore.op.exportPlain.keyRef,
                               info->keystore.op.exportPlain.keyRefSz,
                               &id) != WH_ERROR_OK) ||
        (id != WH_AM26XX_PORTKEY_DEVWRAP)) {
        return CRYPTOCB_UNAVAILABLE;
    }
    if ((key == NULL) || (sz == NULL)) {
        return BAD_STATE_E;
    }
    if (info->keystore.op.exportPlain.key == NULL) {
        *sz = WH_AM26XX_DEVKEY_LEN; /* size query */
        return 0;
    }
    if (*sz < WH_AM26XX_DEVKEY_LEN) {
        return BUFFER_E;
    }
    memcpy(info->keystore.op.exportPlain.key, key, WH_AM26XX_DEVKEY_LEN);
    *sz = WH_AM26XX_DEVKEY_LEN;
    return 0;
}

static int _ServerCryptoCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    if (info == NULL) {
        return BAD_FUNC_ARG;
    }
    if (info->algo_type == WC_ALGO_TYPE_KEYSTORE) {
        return _ExportPortKey(info);
    }
#ifdef WH_AM26XX_HW_CRYPTO
    return wolfSSL_TI_PkaCryptoCb(devId, info, ctx);
#else
    (void)devId;
    (void)ctx;
    return CRYPTOCB_UNAVAILABLE;
#endif
}

#ifdef WH_AM26XX_DICE
#include "wolfssl/wolfcrypt/sha256.h"

static uint32_t _DiceSwRev(void)
{
    return gAssetInfo.certSwRevR5SBL;
}

/* Ranges of the HSMRt's immutable code and read-only data, from the linker
 * script (RUN_START/RUN_END of the .text and .rodata output sections, see
 * linker.cmd of the HSMRt makefile directory). .vectors (the M4 vector table,
 * which the DPL can patch), .data, .bss, the heap, the stacks and the
 * extension RAM are not measured. */
extern const uint8_t __HSM_TEXT_START[];
extern const uint8_t __HSM_TEXT_END[];
extern const uint8_t __HSM_RODATA_START[];
extern const uint8_t __HSM_RODATA_END[];

/* H_HSM = SHA-256(.text || .rodata), the HSM firmware as the M4 runs it */
static int _DiceHsmMeasure(uint8_t out[32])
{
    wc_Sha256 sha;
    int       ret;

    if (((uintptr_t)__HSM_TEXT_END <= (uintptr_t)__HSM_TEXT_START) ||
        ((uintptr_t)__HSM_RODATA_END <= (uintptr_t)__HSM_RODATA_START)) {
        return -1;
    }
    ret = wc_InitSha256(&sha);
    if (ret == 0) {
        ret = wc_Sha256Update(&sha, __HSM_TEXT_START,
                              (word32)((uintptr_t)__HSM_TEXT_END - (uintptr_t)__HSM_TEXT_START));
    }
    if (ret == 0) {
        ret = wc_Sha256Update(&sha, __HSM_RODATA_START,
                              (word32)((uintptr_t)__HSM_RODATA_END - (uintptr_t)__HSM_RODATA_START));
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&sha, out);
    }
    wc_Sha256Free(&sha);
    return ret;
}

/* The 64 bit version HsmClient_getVersion reports */
static uint64_t _DiceHsmVersion(void)
{
    return (uint64_t)HSMRT_VERSION;
}

/* Certificate objects of DICE (root, DeviceID, alias cert). They live in the
 * NVM under the id a client with WH_AM26XX_HSMRT_CLIENT_ID sees as
 * WH_AM26XX_DICE_NVM_*, so clients read them with wh_Client_NvmRead(). Flags
 * NONMODIFIABLE | NONDESTROYABLE make the checked client paths (AddObject,
 * Destroy) refuse them; the HSM itself writes them with the unchecked add. The
 * add goes through the counting NVM callback: the keyring is dirty. */
static uint8_t g_diceStage[3u * WH_AM26XX_DICE_CERT_MAX] WH_AM26XX_EXT_RAM;

static whNvmId _DiceNvmId(uint32_t id)
{
    return wh_KeyId_TranslateObjectIdFromClient(
        WH_KEYTYPE_NVM, WH_AM26XX_HSMRT_CLIENT_ID, (whKeyId)id);
}

static int _DiceNvmLen(uint32_t id, uint32_t* len)
{
    whNvmMetadata meta;

    if (wh_Nvm_GetMetadata(g_nvm, _DiceNvmId(id), &meta) != WH_ERROR_OK) {
        return -1;
    }
    *len = meta.len;
    return 0;
}

static int _DiceNvmRead(uint32_t id, uint32_t off, uint8_t* out, uint32_t len)
{
    return (wh_Nvm_Read(g_nvm, _DiceNvmId(id), off, len, out) == WH_ERROR_OK)
               ? 0
               : -1;
}

static int _DiceNvmWrite(uint32_t id, const uint8_t* data, uint32_t len)
{
    whNvmMetadata meta;
    static const char* const label[3] = {"dice-root", "dice-devid",
                                         "dice-alias"};

    memset(&meta, 0, sizeof(meta));
    meta.id     = _DiceNvmId(id);
    meta.access = WH_NVM_ACCESS_NONE;
    meta.flags  = WH_NVM_FLAGS_NONMODIFIABLE | WH_NVM_FLAGS_NONDESTROYABLE;
    meta.len    = (whNvmSize)len;
    memcpy(meta.label, label[id - WH_AM26XX_DICE_NVM_ROOTCERT],
           strlen(label[id - WH_AM26XX_DICE_NVM_ROOTCERT]));
    int rc;

    wh_Am26xx_KeyringNvmInternal(1);
    rc = wh_Nvm_AddObjectWithReclaim(g_nvm, &meta, (whNvmSize)len, data);
    wh_Am26xx_KeyringNvmInternal(0);
    return (rc == WH_ERROR_OK) ? 0 : -1;
}

/* The chain starts empty at every HSM boot, layer 0 is measured by DICE_L0 */
static void _DiceInit(void)
{
    whAm26xxDicePlat plat;

    memset(&plat, 0, sizeof(plat));
    plat.deriveUds = wh_Am26xx_DevKeyDeriveDiceUds;
    plat.getSwRev  = _DiceSwRev;
    plat.hsmMeasure = _DiceHsmMeasure;
    plat.hsmVersion = _DiceHsmVersion;
    plat.l0Base    = (const uint8_t*)(uintptr_t)WH_AM26XX_DICE_L0_ADDR;
    plat.l0Len     = WH_AM26XX_DICE_L0_LEN;
    plat.l0Addr    = WH_AM26XX_DICE_L0_ADDR;
    plat.nvmLen    = _DiceNvmLen;
    plat.nvmRead   = _DiceNvmRead;
    plat.nvmWrite  = _DiceNvmWrite;
    plat.stage     = g_diceStage;
    wh_Am26xx_DiceInit(&plat);
}
#endif

static int _DevKeysInit(void)
{
    whPortKeyConfig cfg;
    int             rc;

    rc = wh_Am26xx_DevKeyInit();
#ifdef WH_AM26XX_HW_CRYPTO
    if ((rc == 0) && (wolfSSL_TI_CommonInit() != 0)) {
        rc = -1;
    }
#endif
    if (rc == 0) {
        rc = wc_CryptoCb_RegisterDevice(SERVER_DEVID, _ServerCryptoCb, NULL);
    }
    if (rc == 0) {
        memset(&cfg, 0, sizeof(cfg));
        rc = wh_PortKey_Init(g_portKey, &cfg);
    }
    if (rc == 0) {
        /* Shared by all clients, usable only as a keywrap KEK */
        rc = wh_PortKey_RegisterFixed(
            g_portKey,
            WH_MAKE_KEYID(WH_KEYTYPE_PORT, 0, WH_AM26XX_PORTKEY_DEVWRAP),
            WH_NVM_FLAGS_USAGE_WRAP, WH_AM26XX_DEVKEY_LEN,
            WH_PORTKEY_ACCESS_BY_VALUE);
    }
    if (rc == 0) {
        wh_Am26xx_DevKeySetPortKeyReady();
    }
    return rc;
}

#ifndef WH_AM26XX_HW_CRYPTO
/* wolfCrypt seed source (CUSTOM_RAND_GENERATE_SEED): raw TRNG output through
 * the TIFS RNG module, which owns the TRNG in the HSM runtime */
int wh_Am26xx_GenerateSeed(unsigned char* output, unsigned int sz)
{
    uint8_t  block[TRNG_BLOCK_SIZE] __attribute__((aligned(4)));
    RNGReq_t req;
    uint32_t chunk;
    int      ret = 0;

    while ((ret == 0) && (sz > 0)) {
        memset(&req, 0, sizeof(req));
        req.resultPtr    = block;
        req.resultLength = TRNG_BLOCK_SIZE;
        req.DRBGMode     = 0xA5u; /* TRNG, no DRBG */

        if (RNG_handleGetRNGReq(&req) != RNG_INTR_RETURN_SUCCESS) {
            ret = -1;
            break;
        }
        chunk = (sz < TRNG_BLOCK_SIZE) ? sz : TRNG_BLOCK_SIZE;
        memcpy(output, block, chunk);
        output += chunk;
        sz -= chunk;
    }

    wc_ForceZero(block, sizeof(block));
    return ret;
}
#endif /* !WH_AM26XX_HW_CRYPTO */

static int _NvmInit(void)
{
    g_flashCfg->memory     = g_nvmMem;
    g_flashCfg->size       = sizeof(g_nvmMem);
    g_flashCfg->sectorSize = WH_AM26XX_HSMRT_NVM_SECTOR_SIZE;
    g_flashCfg->pageSize   = WH_AM26XX_HSMRT_NVM_PAGE_SIZE;
    g_flashCfg->erasedByte = 0xFF;

    g_nvmFlashCfg->cb      = g_flashCb;
    g_nvmFlashCfg->context = g_flashCtx;
    g_nvmFlashCfg->config  = g_flashCfg;

    g_nvmCfg->cb      = g_nvmCb;
    g_nvmCfg->context = g_nvmFlashCtx;
    g_nvmCfg->config  = g_nvmFlashCfg;

    return wh_Nvm_Init(g_nvm, g_nvmCfg);
}

int32_t HsmServer_wolfHsmInit(void)
{
    uint32_t i;
    int      rc;

    /* HSM-only access to the extension RAM before anything secret goes
     * there. Without it the port does not start. */
#ifdef WH_AM26XX_DICE
    /* DICE refuses everything until it is initialised with a platform */
    wh_Am26xx_DiceInit(NULL);
#endif
    rc = wh_Am26xx_ExtRamLock();
    if (rc != 0) {
        DebugP_log("\r\n [HSM_SERVER] wolfHSM: extension RAM firewall failed \r\n");
        return SystemP_FAILURE;
    }

    /* Everything placed in the extension RAM is used from here on */
    wh_Am26xx_ExtRamInit();

    rc = wh_Am26xx_HeapInit();
    if (rc == 0) {
        rc = wolfCrypt_Init();
    }
    if (rc == 0) {
        rc = _DevKeysInit();
    }
#ifdef WH_AM26XX_DICE
    /* A failed device key init leaves DICE failed (no hooks, no chain) */
    if (rc == 0) {
        _DiceInit();
    }
#endif
    if (rc == 0) {
        rc = _NvmInit();
    }

    for (i = 0; (rc == 0) && (i < CHANNEL_COUNT); i++) {
        g_commConfig[i].transport_cb      = g_transportCb;
        g_commConfig[i].transport_context = &g_transport[i];
        g_commConfig[i].transport_config  = NULL;
        g_commConfig[i].server_id         = WH_AM26XX_HSMRT_SERVER_ID;
        g_commConfig[i].client_id         = WH_AM26XX_HSMRT_CLIENT_ID;

        rc = wc_InitRng_ex(g_crypto[i].rng, NULL, INVALID_DEVID);
        if (rc != 0) {
            break;
        }

        g_serverConfig[i].comm_config = &g_commConfig[i];
        g_serverConfig[i].nvm         = g_nvm;
        g_serverConfig[i].crypto      = &g_crypto[i];
        g_serverConfig[i].devId       = SERVER_DEVID;
        g_serverConfig[i].portKey     = g_portKey;
#ifdef WOLFHSM_CFG_SHE_EXTENSION
        /* WH_AM26XX_SHE_TEST: in-context UID, settable once per boot */
        g_serverConfig[i].she = &g_she[i];
#ifndef WH_AM26XX_SHE_TEST
        g_serverConfig[i].sheConfig = g_sheConfig;
#endif
#endif
#ifdef WOLFHSM_CFG_DMA
        g_serverConfig[i].dmaConfig = g_dmaConfig;
#endif

        rc = wh_Server_Init(&g_server[i], &g_serverConfig[i]);
        if (rc == WH_ERROR_OK) {
            rc = wh_Am26xx_SvcServerRegister(&g_server[i]);
        }

        g_channels[i].server    = &g_server[i];
        g_channels[i].transport = &g_transport[i];
        g_channels[i].coreId    = g_coreIds[i];
    }

    /* The keyring the application stored in OSPI goes back into the NVM
     * (shared by all channels) before any client runs. Not fatal: see the
     * DEVKEY status. */
    if (rc == 0) {
        (void)wh_Am26xx_KeyLoadFromFlash(&g_server[0]);
    }

    if (rc == 0) {
        g_am26xx->channels     = g_channels;
        g_am26xx->channelCount = CHANNEL_COUNT;
        rc                     = wh_Am26xx_ServerRegister(g_am26xx);
    }

    if (rc != 0) {
        DebugP_log("\r\n [HSM_SERVER] wolfHSM init failed: %d \r\n", rc);
        return SystemP_FAILURE;
    }
    DebugP_log("\r\n [HSM_SERVER] wolfHSM service ready (%u client core(s)) \r\n",
               (unsigned)CHANNEL_COUNT);
    return SystemP_SUCCESS;
}
