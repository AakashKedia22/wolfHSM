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
#include <drivers/secmgr/secmgr.h>
#ifdef WH_AM26XX_DICE_TIMING
#include <kernel/dpl/ClockP.h>
#endif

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
#include "port/ti/am26xx/wh_am26xx_blobstore_fmt.h"
#include "wh_am26xx_keyring.h"
#ifdef WH_AM26XX_DICE
#include "wh_am26xx_dice.h"
#include "port/ti/am26xx/wh_am26xx_cstore_fmt.h"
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

/* Alias cert RAM (HSM extension RAM, public data) */
static uint8_t g_diceStage[WH_AM26XX_DICE_ALIAS_MAX] WH_AM26XX_EXT_RAM;

/* HSM_SOC_CTRL R5SS0 reset aggregator (HSM owned, the R5F cannot reach it) */
#define HSM_SOC_CTRL_BASE        0x40000000u
#define R5SS0_RST_INTAGG_MASK    (HSM_SOC_CTRL_BASE + 0xB0u)
#define R5SS0_RST_INTAGG_STATUS  (HSM_SOC_CTRL_BASE + 0xB4u)
#define R5SS0_RST_INTAGG_RAW     (HSM_SOC_CTRL_BASE + 0xB8u)

static uint32_t _DiceRstStatus(void)
{
    return *(volatile uint32_t*)R5SS0_RST_INTAGG_RAW;
}

#ifndef WH_AM26XX_DICE_RST_CLEAR_REG
#define WH_AM26XX_DICE_RST_CLEAR_REG R5SS0_RST_INTAGG_RAW /* write 1 clears (board, step 0) */
#endif

static void _DiceRstClear(uint32_t bits)
{
    /* STATUS_RAW bits are write-1-to-clear; the STATUS register ignores writes
     * (step 0, test-logs/p6-2026-12-09/step0.md) */
    *(volatile uint32_t*)WH_AM26XX_DICE_RST_CLEAR_REG = bits;
}

/* Debug state bits (diagnostic value in STATUS.dbgBits):
 *   0 SoC debug enabled   1 EMU enabled   2 trace enabled
 *   3 DebugSS firewall disabled   4 DMSC debug TAP enabled
 *   5 secure debug unlocked
 * Board (step 0): closed device reads 0x08, DBG_PUBLIC_ENABLE boot reads 0x20.
 * Open = any of bits 0,1,2,4,5, or the DebugSS firewall enabled (bit 3 clear). */
static uint32_t _DiceDbgState(void)
{
    CSL_SecMgrRegs* r = SecMgr_getBaseAddress();
    uint8_t         tr = 0, emu = 0, dbg = 0;
    uint32_t        v;

    SecMgr_getSOCDebugStatus(r, &tr, &emu, &dbg);
    v = (dbg ? 1u : 0u) | (emu ? 2u : 0u) | (tr ? 4u : 0u);
    v |= (SecMgr_isDebugSSFirewallDisabled(r) ? 8u : 0u);
    v |= (SecMgr_isDMSCDebugTAPDisabled(r) ? 0u : 16u);
    v |= (SecMgr_getLockSecureDebug(r) == SEC_MGR_BOOL_FALSE) ? 32u : 0u;
    if (((v & 0x37u) != 0u) || ((v & 8u) == 0u)) {
        v |= WH_AM26XX_DICE_DBG_OPEN;
    }
    return v;
}

/* The OSPI DAC window of the certificate chain storage, or NULL when the SBL
 * left OSPI0 without direct access */
#ifdef WH_AM26XX_DICE_TIMING
/* HSM time stamps for the T1 timing build: the Cortex-M4 DWT cycle counter, raw
 * core cycles (the app converts them to microseconds with the clock rate it
 * measures against the R5F clock). ClockP_getTimeUsec() of the HSM is not usable:
 * it scales the SysTick count as if it counted up and its tick period is not 1 ms
 * (the time it reports runs about 8 times too fast). The counter wraps after 2^32
 * cycles, deltas stay right. */
static void _DiceTimeInit(void)
{
    *(volatile uint32_t*)0xE000EDFCu |= (1u << 24); /* DEMCR.TRCENA */
    *(volatile uint32_t*)0xE0001000u |= 1u;         /* DWT_CTRL.CYCCNTENA */
}
static uint32_t _DiceTimeUs(void)
{
    return *(volatile uint32_t*)0xE0001004u; /* DWT_CYCCNT */
}
#endif

static const uint8_t* _DiceCertStore(void)
{
    uint32_t cfg = *(volatile const uint32_t*)0x53808000u; /* OSPI0 CONFIG_REG */

    if ((cfg & 0x81u) != 0x81u) { /* ENB_SPI | ENB_DIR_ACC */
        return NULL;
    }
    return (const uint8_t*)(uintptr_t)(0x60000000u + WH_AM26XX_CSTORE_OFFSET);
}

#ifdef WH_AM26XX_DICE_PROBE
/* Step 0 only: read/write the reset aggregator. op 0 read, 1 write STATUS,
 * 2 write RAW, 3 write MASK. */
int32_t wh_Am26xx_DiceProbe(uint32_t op, uint32_t val, uint32_t* o)
{
    switch (op) {
    case 1: *(volatile uint32_t*)R5SS0_RST_INTAGG_STATUS = val; break;
    case 2: *(volatile uint32_t*)R5SS0_RST_INTAGG_RAW = val; break;
    case 3: *(volatile uint32_t*)R5SS0_RST_INTAGG_MASK = val; break;
    default: break;
    }
    o[0] = *(volatile uint32_t*)R5SS0_RST_INTAGG_RAW;
    o[1] = *(volatile uint32_t*)R5SS0_RST_INTAGG_STATUS;
    o[2] = *(volatile uint32_t*)R5SS0_RST_INTAGG_MASK;
    o[3] = _DiceDbgState();
    return 0;
}
#endif

/* P4 stored the certificates as NVM objects 0xD0..0xD2 (client ids) of the
 * keyring. P6 keeps no certificate in the HSM: destroy leftovers once. The
 * unchecked destroy ignores NONDESTROYABLE; the counting callback marks the
 * keyring dirty so the application persists the cleaned keyring. */
static void _DiceLegacyCleanup(void)
{
    whNvmId       ids[3];
    whNvmMetadata meta;
    uint32_t      i, n = 0;

    for (i = 0; i < 3; i++) {
        whNvmId id = wh_KeyId_TranslateObjectIdFromClient(
            WH_KEYTYPE_NVM, WH_AM26XX_HSMRT_CLIENT_ID, (whKeyId)(0xD0u + i));

        if (wh_Nvm_GetMetadata(g_nvm, id, &meta) == WH_ERROR_OK) {
            ids[n++] = id;
        }
    }
    if (n != 0) {
        (void)wh_Nvm_DestroyObjects(g_nvm, (whNvmId)n, ids);
    }
}

#ifdef WH_AM26XX_DICE_PROBE
/* Test builds only (R11c root cause): the key load status of this HSM boot and
 * what the HSM sees now in the OSPI DAC window at the two blob store sectors */
int32_t wh_Am26xx_DiceProbeKeyload(uint32_t* o)
{
    uint32_t st, seq, ld, fl, i;
    volatile const uint32_t* a = (volatile const uint32_t*)(uintptr_t)(0x60000000u + 0xFE0000u);
    volatile const uint32_t* b = (volatile const uint32_t*)(uintptr_t)(0x60000000u + 0xFF0000u);

    static uint8_t pc[8704] __attribute__((aligned(8))) WH_AM26XX_EXT_RAM;
    uint32_t       pseq = 0, plen = 0;

    wh_Am26xx_KeyLoadGetStatus(&st, &seq, &ld, &fl);
    o[0] = st; o[1] = seq; o[2] = ld; o[3] = *(volatile uint32_t*)0x53808000u; /* CONFIG_REG at this request */
    for (i = 0; i < 4; i++) { o[4 + i] = a[i]; o[8 + i] = *(volatile uint32_t*)(0x53808004u + 4u * i); /* regs 04..10 now */ }
    /* what the key load does, now: memcpy of the whole copy, then CheckSector */
    memcpy(pc, (const void*)b, sizeof(pc));
    o[12] = (uint32_t)wh_Am26xx_BlobStoreCheckSector(pc, sizeof(pc), &pseq, &plen);
    o[13] = pseq;
    /* the same with 32 bit loads */
    for (i = 0; i < sizeof(pc) / 4u; i++) { ((uint32_t*)pc)[i] = b[i]; }
    o[14] = (uint32_t)wh_Am26xx_BlobStoreCheckSector(pc, sizeof(pc), &pseq, &plen);
    o[15] = plen;
    {
        extern uint32_t wh_am26xx_kl_dbg[28];
        for (i = 0; i < 28; i++) { o[16 + i] = wh_am26xx_kl_dbg[i]; }
    }
    return 0;
}
#endif

#ifdef WH_AM26XX_DICE_PROBE
/* Test builds only: create the three certificate objects the way P4 stored
 * them (client ids 0xD0..0xD2, NONMODIFIABLE | NONDESTROYABLE), to test the
 * migration (_DiceLegacyCleanup) on a board. */
int32_t wh_Am26xx_DiceProbeLegacy(void)
{
    uint32_t i;

    for (i = 0; i < 3; i++) {
        whNvmMetadata meta;
        uint8_t       data[16];

        memset(&meta, 0, sizeof(meta));
        memset(data, (int)(0xA0 + i), sizeof(data));
        meta.id     = wh_KeyId_TranslateObjectIdFromClient(
            WH_KEYTYPE_NVM, WH_AM26XX_HSMRT_CLIENT_ID, (whKeyId)(0xD0u + i));
        meta.access = WH_NVM_ACCESS_NONE;
        meta.flags  = WH_NVM_FLAGS_NONMODIFIABLE | WH_NVM_FLAGS_NONDESTROYABLE;
        meta.len    = sizeof(data);
        memcpy(meta.label, "legacy-cert", 11);
        if (wh_Nvm_AddObjectWithReclaim(g_nvm, &meta, (whNvmSize)sizeof(data),
                                        data) != WH_ERROR_OK) {
            return -1;
        }
    }
    return 0;
}
#endif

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
    plat.certStore = _DiceCertStore;
    plat.rstStatus = _DiceRstStatus;
    plat.rstClear  = _DiceRstClear;
    plat.dbgState  = _DiceDbgState;
#ifdef WH_AM26XX_DICE_TIMING
    _DiceTimeInit();
    plat.timeUs    = _DiceTimeUs;
#endif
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

/* Called before every wolfHSM request is served (cheap check: one register read
 * and compare). R11c root cause: the key load at HSM start reads the blob store
 * through the OSPI DAC window while OSPI0 DEV_INSTR_RD_CONFIG (offset 0x04) still
 * holds the value left by the earlier boot stage, 0x08000003 (opcode 0x03 with 8
 * dummy clocks); the flash then returns its data one byte late and both blob store
 * copies fail their check. After the R5F has configured the flash (opcode 0x03, no
 * dummy: 0x00000003) the same read is right. While no store was loaded, the load is
 * therefore tried again on the first request and whenever DEV_INSTR_RD_CONFIG has
 * changed. It is refused once a client changed the NVM (import assumes an empty
 * NVM, see wh_Am26xx_KeyLoadRetryAllowed). After a successful late load the legacy
 * certificate objects of a P4 keyring are removed. */
void wh_Am26xx_HsmrtFirstRequest(void)
{
    static uint32_t lastCfg = 0xFFFFFFFFu;
    static int      first   = 1;
    static int      gaveUp  = 0;
    uint32_t        st, sq, ld, fl, cfg;

    if (gaveUp != 0) {
        return;
    }
    cfg = *(volatile uint32_t*)0x53808004u; /* OSPI0 DEV_INSTR_RD_CONFIG */
    if ((first == 0) && (cfg == lastCfg)) {
        return; /* cheap path: one register read and compare */
    }
    {
        uint32_t gen, exp, ks;
        wh_Am26xx_KeyLoadGetStatus(&st, &sq, &ld, &fl);
        wh_Am26xx_KeyringGetStatus(&gen, &exp, &ks);
        if (wh_Am26xx_KeyLoadRetryAllowed(st, gen) == 0) {
            gaveUp = 1; /* loaded already, or a client changed the NVM */
            return;
        }
    }
    if (first != 0) {
        first   = 0;
        lastCfg = cfg; /* the HSM start load saw this configuration (or none yet) */
        /* the very first request: always try again */
    }
    lastCfg = cfg;
#ifdef WH_AM26XX_DICE_TIMING
    {
        extern uint32_t wh_am26xx_dice_kl_cycles;
        uint32_t t0 = _DiceTimeUs();

        (void)wh_Am26xx_KeyLoadFromFlash(&g_server[0]);
        wh_am26xx_dice_kl_cycles += _DiceTimeUs() - t0;
    }
#else
    (void)wh_Am26xx_KeyLoadFromFlash(&g_server[0]);
#endif
#ifdef WH_AM26XX_DICE
    wh_Am26xx_KeyLoadGetStatus(&st, &sq, &ld, &fl);
    if (st == WH_AM26XX_KEYLOAD_DONE) {
        _DiceLegacyCleanup();
    }
#endif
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
#ifdef WH_AM26XX_DICE
        _DiceLegacyCleanup();
#endif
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
