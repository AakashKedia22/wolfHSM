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
 * port/ti/am26xx/mcu/wh_am26xx_blobstore.c
 *
 * Persistent key-blob store of the AM263Px R5F wolfHSM client, on the OSPI NOR
 * flash. Two flash backends (WH_BLOBSTORE in wolfhsm_client.mak):
 *   - default: MCU+ SDK OSPI driver, 1S-1S-1S, 3-byte addresses, 0xD8 block
 *     erase, 256 byte page program, no PHY, no DMA. Needs CONFIG_OSPI0 in the
 *     SysConfig of the example and Drivers_open() called before init. The
 *     application must not run from the flash.
 *   - WH_AM26XX_BLOBSTORE_FLSOPSKD: FSS FOTA engine (FLSOPSKD), memory-mapped
 *     reads, 4 KB erase, in the protocol the SBL set up (e.g. 8D with PHY).
 *     No OSPI driver instance; safe for an application executing in place
 *     from another bank of the same flash. See the README.
 *
 * What is stored is the sealed keyring of the HSM: one AES-GCM image of all
 * the objects of the HSM's wolfHSM NVM (committed keys, SHE slots, ...), sealed
 * under a storage key derived from the device KEK, as the single entry
 * WH_AM26XX_KEYRING_ENTRY_ID. The R5F keeps keys in the HSM with the standard
 * wolfHSM API (cache, commit, SHE load) and wh_Am26xx_KeyringPersist() copies
 * the image the HSM exports to the flash when the HSM's NVM changed. The HSM
 * loads the image back into its NVM at boot. The image is opaque to the R5F and
 * the flash holds no plaintext key.
 *
 * The older per-key path (wh_Am26xx_BlobStoreWrapAndPut() and
 * wh_Am26xx_BlobStoreRestoreAll(): one wh_Client_KeyWrap() blob per key, one
 * entry each) is still here but the keyring model does not use it.
 *
 * Two 64 KB sectors, A and B, each with a complete copy. A commit writes the
 * inactive sector with seq + 1 and only after reading it back correctly it is
 * the active one, so an interrupted commit leaves the old copy valid. At init
 * the valid copy with the higher seq wins.
 *
 * Limitation: there is no rollback protection. An older copy (an old image of
 * the flash, or old sector contents) written back to the flash is a valid
 * store again, and an attacker with write access to the flash can erase it.
 * Blobs are authentic and secret, not fresh.
 *
 * The format (header, entries, crc) and its checks are shared with the HSM, which
 * reads the store at boot: wh_am26xx_blobstore_fmt.h and .c.
 *
 * The RAM image is the header plus WH_AM26XX_BLOBSTORE_MAX_PAYLOAD (8448 bytes
 * by default: the keyring of at most WH_AM26XX_KEYRING_MAX bytes and its entry
 * header with room to spare, a full 64 KB image is not needed).
 */

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#include <stdint.h>
#include <string.h>

/* wolfCrypt types.h and the TI CSL both define PRAGMA, keep the TI one */
#undef PRAGMA
#include <kernel/dpl/SystemP.h>
#if defined(WH_AM26XX_BLOBSTORE_FLSOPSKD)
/* FLSOPSKD backend: the FOTA engine of the FSS (8051 with TI firmware)
 * erases and programs the flash in the protocol the boot loader left in the
 * OSPI controller (1S or 8D, PHY on or off) and gives the bus back to the
 * memory-mapped (XIP) reads between its steps. The R5F never touches the OSPI
 * controller: no OSPI driver instance, no 1S switch, so the application can
 * run in place from the same flash. Reads are memory-mapped. */
#include <kernel/dpl/CacheP.h>
#include <kernel/dpl/ClockP.h>
#include <drivers/soc.h>
#include <drivers/flsopskd/v0/flsopskd.h>
#else
#include <drivers/ospi.h>
#include "ti_drivers_config.h"
#endif

#include "wolfhsm/wh_error.h"

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"

#include "port/ti/am26xx/wh_am26xx_svc.h"

#include "wh_am26xx_blobstore.h"

#define BS_HDR_SIZE    WH_AM26XX_BLOBSTORE_HDR_SIZE
#define BS_PAGE_SIZE   256u
#define BS_SECTOR_SIZE WH_AM26XX_BLOBSTORE_SECTOR_SIZE
/* 3-byte addressing: the first 16 MB */
#define BS_ADDR_LIMIT  0x1000000u
/* JEDEC capacity code (third ID byte), size is 1 << code */
#define BS_CODE_MIN    0x10u
#define BS_CODE_MAX    0x20u
#define BS_CODE_16MB   0x18u

#if (WH_AM26XX_BLOBSTORE_OFFSET % BS_SECTOR_SIZE) != 0u
#error "WH_AM26XX_BLOBSTORE_OFFSET must be 64 KB aligned"
#endif
#if (WH_AM26XX_BLOBSTORE_OFFSET + (2u * BS_SECTOR_SIZE)) > BS_ADDR_LIMIT
#error "WH_AM26XX_BLOBSTORE_OFFSET: the two sectors must be in the first 16 MB"
#endif
#if (WH_AM26XX_BLOBSTORE_MAX_PAYLOAD + BS_HDR_SIZE) > BS_SECTOR_SIZE
#error "WH_AM26XX_BLOBSTORE_MAX_PAYLOAD does not fit in a sector"
#endif
#if (WH_AM26XX_KEYRING_MAX + WH_AM26XX_BLOBSTORE_ENTRY_HDR_SIZE) > \
    WH_AM26XX_BLOBSTORE_MAX_PAYLOAD
#error "WH_AM26XX_BLOBSTORE_MAX_PAYLOAD does not hold a keyring entry"
#endif

/* Image buffer size, a multiple of the page size so whole pages can be read */
#define BS_IMAGE_SIZE                                              \
    (((WH_AM26XX_BLOBSTORE_MAX_PAYLOAD + BS_HDR_SIZE) + BS_PAGE_SIZE - 1u) & \
     ~(BS_PAGE_SIZE - 1u))

/* Largest blob WrapAndPut handles: GCM header, 32 byte key and metadata with
 * room to spare */
#define BS_WRAP_MAX 512u

/* RAM image: header (built at commit) and payload, as on the flash */
static uint8_t gImage[BS_IMAGE_SIZE] __attribute__((aligned(32)));
/* One page, for the flash reads of the check and the read back */
static uint8_t gPage[BS_PAGE_SIZE] __attribute__((aligned(32)));

#if !defined(WH_AM26XX_BLOBSTORE_FLSOPSKD)
static OSPI_Handle gOspi      = NULL;
#endif
static int         gReady     = 0;
static int         gActive    = -1; /* sector of the active copy, -1 none */
static uint32_t    gSeq       = 0;
static uint32_t    gPayload   = 0;  /* payload bytes in the RAM image */
static uint16_t    gCount     = 0;

static uint16_t _Get16(const uint8_t* p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static void _Put16(uint8_t* p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static void _Put32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t _SectorAddr(int sector)
{
    return WH_AM26XX_BLOBSTORE_OFFSET + ((uint32_t)sector * BS_SECTOR_SIZE);
}

/* Flash access. _FlashOpen() returns a WH_ERROR_ code, the others
 * SystemP_SUCCESS or an error. _FlashErase() erases at least [addr, addr +
 * len), _FlashWrite() takes a whole number of pages. */
#if defined(WH_AM26XX_BLOBSTORE_FLSOPSKD)

/* Flash commands of the FOTA engine: 4 KB sector erase with 4-byte address
 * (0x21; in 8D the extension byte is the opcode repeated), 256 byte pages.
 * The defaults fit the ISSI IS25LX256 of the AM263Px LaunchPad. */
#ifndef WH_AM26XX_FLSOPSKD_ERASE_OPCODE
#define WH_AM26XX_FLSOPSKD_ERASE_OPCODE 0x21u
#endif
#ifndef WH_AM26XX_FLSOPSKD_ERASE_EXOPCODE
#define WH_AM26XX_FLSOPSKD_ERASE_EXOPCODE WH_AM26XX_FLSOPSKD_ERASE_OPCODE
#endif
#ifndef WH_AM26XX_FLSOPSKD_ERASE_SIZE
#define WH_AM26XX_FLSOPSKD_ERASE_SIZE 4096u
#endif
/* Longest wait for one erase or page program, in microseconds. The TI
 * engine firmware reads the flash status about every 656 ms and, in 8D on the
 * IS25LX256 of the LaunchPad, needs up to 8 reads (5.25 s) for a 4 KB erase
 * the flash finishes in well under a second. A timeout shorter than that
 * leaves the engine running while the next request is written: never go
 * below the worst case. */
#ifndef WH_AM26XX_FLSOPSKD_TIMEOUT_US
#define WH_AM26XX_FLSOPSKD_TIMEOUT_US 10000000u
#endif

#if (BS_SECTOR_SIZE % WH_AM26XX_FLSOPSKD_ERASE_SIZE) != 0u
#error "WH_AM26XX_FLSOPSKD_ERASE_SIZE must divide the store sector size"
#endif

static FLSOPSKD_Handle gFlops;

/* Debug log of each flash operation (WH_AM26XX_BLOBSTORE_DEBUG) */
#if defined(WH_AM26XX_BLOBSTORE_DEBUG) || defined(WH_AM26XX_FLSOPSKD_RWW_PROBE) || \
    defined(WH_AM26XX_FLSOPSKD_GEOM_PROBE)
#include <kernel/dpl/DebugP.h>
#define BS_DBG(...) DebugP_log(__VA_ARGS__)
#else
#define BS_DBG(...) do { } while (0)
#endif
/* Start tick of a logged operation: unused without the debug log */
#define BS_T0() ClockP_getTicks()

/* Tick source of the FLSOPSKD driver's poll timeout. Weak: an application
 * that already defines it keeps its own. */
__attribute__((weak)) uint32_t FLSOPSKD_usrGetTicks(void)
{
    return ClockP_getTicks();
}

#if defined(WH_AM26XX_FLSOPSKD_RWW_PROBE)
/* Debug only, build with the code in RAM (flash is then uncached Device
 * memory): which parts of the flash return valid data to memory-mapped reads
 * while the FOTA engine erases a sector? Erases RWW_ERASE (default: the last
 * 4 KB of copy A's 64 KB sector, which a commit never uses) and, until the
 * engine reports done, reads RWW_WORDS words at each of gRwwAddr[] with the
 * L1 lines dropped, against snapshots taken before. */
#include <kernel/dpl/DebugP.h>
#include <kernel/dpl/HwiP.h>
#include <kernel/dpl/CycleCounterP.h>
#ifndef RWW_ERASE
#define RWW_ERASE 0xFEF000u
#endif
#define RWW_WORDS 8u
#define RWW_N     5u

static const uint32_t gRwwAddr[RWW_N] = {
    0x100000u, 0x7FF000u, 0x801000u, 0xF00000u, 0xFE0000u};

static void _RwwProbe(void)
{
    const CSL_fss_fota_genregsRegs* r =
        (const CSL_fss_fota_genregsRegs*)CSL_FSS_FOTA_GENREGS_REGS_BASE;
    uint32_t ref[RWW_N][RWW_WORDS];
    uint32_t bad[RWW_N] = {0};
    uint32_t samples = 0, gap = 0;
    uint32_t a, k, t0, t1, tp, tn;
    uintptr_t key;
    const volatile uint32_t* p;

    /* A first erase through the driver programs the erase opcodes */
    (void)FLSOPSKD_erase(&gFlops, RWW_ERASE);
    for (a = 0; a < RWW_N; a++) {
        p = (const volatile uint32_t*)(SOC_getFlashDataBaseAddr() + gRwwAddr[a]);
        CacheP_inv((void*)p, RWW_WORDS * 4u, CacheP_TYPE_ALL);
        for (k = 0; k < RWW_WORDS; k++) {
            ref[a][k] = p[k];
        }
    }

    CycleCounterP_reset();
    key = HwiP_disable();
    CSL_REG32_WR(&r->FOTA_GP0, 0x0001u); /* erase */
    CSL_REG32_WR(&r->FOTA_ADDR, RWW_ERASE);
    CSL_REG32_WR(&r->STS_IRQ.STATUS, 1u);
    t0 = CycleCounterP_getCount32();
    CSL_REG32_FINS(&r->FOTA_CTRL, FSS_FOTA_GENREGS_FOTA_CTRL_GO, 1u);
    tp = t0;
    while (CSL_REG32_RD(&r->STS_IRQ.STATUS_RAW) == 0u) {
        for (a = 0; a < RWW_N; a++) {
            p = (const volatile uint32_t*)(SOC_getFlashDataBaseAddr() +
                                           gRwwAddr[a]);
            CacheP_inv((void*)p, RWW_WORDS * 4u, CacheP_TYPE_ALL);
            for (k = 0; k < RWW_WORDS; k++) {
                if (p[k] != ref[a][k]) {
                    bad[a]++;
                    break;
                }
            }
        }
        samples++;
        tn = CycleCounterP_getCount32();
        if ((tn - tp) > gap) {
            gap = tn - tp;
        }
        tp = tn;
    }
    t1 = CycleCounterP_getCount32();
    HwiP_restore(key);

    DebugP_log("[wolfHSM] RWW probe: erase 0x%x, %u us, %u samples, longest "
               "sample %u us\r\n", RWW_ERASE, (t1 - t0) / 400u, samples,
               gap / 400u);
    for (a = 0; a < RWW_N; a++) {
        DebugP_log("[wolfHSM] RWW probe:   read 0x%07x: %u bad samples\r\n",
                   gRwwAddr[a], bad[a]);
    }
}
#endif /* WH_AM26XX_FLSOPSKD_RWW_PROBE */

#if defined(WH_AM26XX_FLSOPSKD_GEOM_PROBE)
/* Debug only: erase granularity and write correctness of the FOTA engine, in
 * a scratch area (GEO_BASE, 128 KB, nothing else is stored there). Erases
 * GEO_BASE, writes one marker page at the start of each 4 KB sector, checks
 * them, erases the sector at GEO_BASE + 64 KB and reports which markers are
 * gone. */
#include <kernel/dpl/DebugP.h>
#define GEO_BASE  0x1800000u
#define GEO_SECTS 32u

static uint32_t _GeoPage[BS_PAGE_SIZE / 4u] __attribute__((aligned(32)));

static void _GeoFill(uint32_t k)
{
    uint32_t i;
    for (i = 0; i < BS_PAGE_SIZE / 4u; i++) {
        _GeoPage[i] = 0xA5000000u | (k << 16) | i;
    }
}

/* bit k set: page of sector k matches the marker / is all 0xFF */
static void _GeoScan(uint32_t* match, uint32_t* blank, uint32_t* firstBad)
{
    uint32_t k, i, w;
    const volatile uint32_t* p;

    *match = 0; *blank = 0; *firstBad = 0;
    for (k = 0; k < GEO_SECTS; k++) {
        int m = 1, b = 1;
        p = (const volatile uint32_t*)(SOC_getFlashDataBaseAddr() + GEO_BASE +
                                       k * 0x1000u);
        CacheP_inv((void*)p, BS_PAGE_SIZE, CacheP_TYPE_ALL);
        _GeoFill(k);
        for (i = 0; i < BS_PAGE_SIZE / 4u; i++) {
            w = p[i];
            if (w != _GeoPage[i]) {
                if ((m != 0) && (*firstBad == 0u) && (w != 0xFFFFFFFFu)) {
                    *firstBad = w;
                }
                m = 0;
            }
            if (w != 0xFFFFFFFFu) {
                b = 0;
            }
        }
        if (m != 0) *match |= (1u << k);
        if (b != 0) *blank |= (1u << k);
    }
}

static void _GeoProbe(void)
{
    uint32_t k, t0, match, blank, bad, nw = 0;
    int32_t  st;

    t0 = ClockP_getTicks();
    st = FLSOPSKD_erase(&gFlops, GEO_BASE);
    DebugP_log("[geo] erase 0x%x: %d, %u ms, %u polls, downtime %u ns\r\n",
               GEO_BASE, (int)st, (unsigned)(ClockP_getTicks() - t0),
               (unsigned)gFlops.lastOperationPollCount,
               (unsigned)gFlops.lastOperationXipDowntime);
    _GeoScan(&match, &blank, &bad);
    DebugP_log("[geo] after erase 1: blank 0x%08x\r\n", (unsigned)blank);
    t0 = ClockP_getTicks();
    for (k = 0; k < GEO_SECTS; k++) {
        if ((blank & (1u << k)) == 0u) {
            continue; /* not erased, a write would not verify */
        }
        _GeoFill(k);
        st = FLSOPSKD_write(&gFlops, GEO_BASE + k * 0x1000u,
                            (uint8_t*)_GeoPage, BS_PAGE_SIZE);
        if (st != SystemP_SUCCESS) {
            DebugP_log("[geo] write sector %u: %d\r\n", (unsigned)k, (int)st);
        }
        nw++;
    }
    DebugP_log("[geo] %u page writes: %u ms\r\n", (unsigned)nw,
               (unsigned)(ClockP_getTicks() - t0));
    _GeoScan(&match, &blank, &bad);
    DebugP_log("[geo] after writes: match 0x%08x blank 0x%08x firstBad "
               "0x%08x\r\n", (unsigned)match, (unsigned)blank, (unsigned)bad);
    t0 = ClockP_getTicks();
    st = FLSOPSKD_erase(&gFlops, GEO_BASE + 0x10000u);
    DebugP_log("[geo] erase 0x%x: %d, %u ms, %u polls, downtime %u ns\r\n",
               GEO_BASE + 0x10000u, (int)st,
               (unsigned)(ClockP_getTicks() - t0),
               (unsigned)gFlops.lastOperationPollCount,
               (unsigned)gFlops.lastOperationXipDowntime);
    _GeoScan(&match, &blank, &bad);
    DebugP_log("[geo] after erase 2: match 0x%08x blank 0x%08x\r\n",
               (unsigned)match, (unsigned)blank);
}
#endif /* WH_AM26XX_FLSOPSKD_GEOM_PROBE */

static int _FlashOpen(void)
{
    FLSOPSKD_Params   params;
    volatile uint32_t version = 0;

    if (FLSOPSKD_Params_init(&params) != SystemP_SUCCESS) {
        return WH_ERROR_ABORTED;
    }
    params.eraseOpCode      = (uint8_t)WH_AM26XX_FLSOPSKD_ERASE_OPCODE;
    params.eraseExOpCode    = (uint8_t)WH_AM26XX_FLSOPSKD_ERASE_EXOPCODE;
    params.pageSizeInBytes  = (uint16_t)BS_PAGE_SIZE;
    params.eraseSizeInBytes = WH_AM26XX_FLSOPSKD_ERASE_SIZE;
    params.pollTimeout = ClockP_usecToTicks(WH_AM26XX_FLSOPSKD_TIMEOUT_US);
    if (FLSOPSKD_init(&gFlops, &params) != SystemP_SUCCESS) {
        return WH_ERROR_ABORTED;
    }
    if ((FLSOPSKD_getFwVersion(&gFlops, &version) != SystemP_SUCCESS) ||
        (version != FLSOPSKD_EXPECTED_FW_VERSION)) {
        return WH_ERROR_ABORTED;
    }
#if defined(WH_AM26XX_FLSOPSKD_GEOM_PROBE)
    _GeoProbe();
#endif
#if defined(WH_AM26XX_FLSOPSKD_RWW_PROBE)
    _RwwProbe();
#endif
    return WH_ERROR_OK;
}

/* Memory-mapped read in aligned 32-bit words: without an MPU region for the
 * flash it is Device memory, where unaligned accesses fault. The L1 lines of
 * the range are dropped first (an XIP image maps the flash cached). The store
 * is outside the RL2 range of the application, RL2 needs no maintenance. */
static int _FlashRead(uint32_t addr, uint8_t* buf, uint32_t len)
{
    const volatile uint32_t* src;
    uint32_t                 w;
    uint32_t                 i;

    if ((addr & 3u) != 0u) {
        return SystemP_FAILURE;
    }
    src = (const volatile uint32_t*)(SOC_getFlashDataBaseAddr() + addr);
    CacheP_inv((void*)src, len, CacheP_TYPE_ALL);
    for (i = 0; i < len; i += 4u) {
        w = src[i / 4u];
        buf[i] = (uint8_t)(w & 0xFFu);
        if ((i + 1u) < len) {
            buf[i + 1u] = (uint8_t)((w >> 8) & 0xFFu);
        }
        if ((i + 2u) < len) {
            buf[i + 2u] = (uint8_t)((w >> 16) & 0xFFu);
        }
        if ((i + 3u) < len) {
            buf[i + 3u] = (uint8_t)(w >> 24);
        }
    }
    return SystemP_SUCCESS;
}

static int _FlashErase(uint32_t addr, uint32_t len)
{
    uint32_t off;

    for (off = 0; off < len; off += WH_AM26XX_FLSOPSKD_ERASE_SIZE) {
        int32_t  st;
        uint32_t t0 = BS_T0();

        (void)t0;

        st = FLSOPSKD_erase(&gFlops, addr + off);
        BS_DBG("[blobstore] erase 0x%x: %d, %u ticks\r\n",
               (unsigned)(addr + off), (int)st,
               (unsigned)(ClockP_getTicks() - t0));
        if (st != SystemP_SUCCESS) {
            return SystemP_FAILURE;
        }
    }
    return SystemP_SUCCESS;
}

static int _FlashWrite(uint32_t addr, const uint8_t* buf, uint32_t len)
{
    if ((len == 0u) || ((len % BS_PAGE_SIZE) != 0u)) {
        return SystemP_FAILURE;
    }
    {
        int32_t  st;
        uint32_t t0 = BS_T0();

        (void)t0;

        st = FLSOPSKD_write(&gFlops, addr, (uint8_t*)buf, len);
        BS_DBG("[blobstore] write 0x%x len %u: %d, %u ticks\r\n",
               (unsigned)addr, (unsigned)len, (int)st,
               (unsigned)(ClockP_getTicks() - t0));
        return st;
    }
}

#else /* OSPI driver backend */

static int _FlashOpen(void)
{
    uint32_t manfId   = 0;
    uint32_t deviceId = 0;

    gOspi = OSPI_getHandle(CONFIG_OSPI0);
    if (gOspi == NULL) {
        return WH_ERROR_ABORTED;
    }
    OSPI_norFlashSetCmds(0x03, 0x02, 0xD8);
    if (OSPI_norFlashInit1s1s1s(gOspi) != SystemP_SUCCESS) {
        return WH_ERROR_ABORTED;
    }
    if (OSPI_norFlashReadId(gOspi, &manfId, &deviceId) != SystemP_SUCCESS) {
        return WH_ERROR_ABORTED;
    }
    /* deviceId is (second ID byte << 8) | third ID byte, the third one is
     * the capacity code. Refuse anything below 16 MB, the store lives at the
     * end of the 3-byte addressable range. */
    if (((deviceId & 0xFFu) < BS_CODE_MIN) ||
        ((deviceId & 0xFFu) > BS_CODE_MAX) ||
        ((deviceId & 0xFFu) < BS_CODE_16MB)) {
        return WH_ERROR_NOTIMPL;
    }
    return WH_ERROR_OK;
}

static int _FlashRead(uint32_t addr, uint8_t* buf, uint32_t len)
{
    return OSPI_norFlashRead(gOspi, addr, buf, len);
}

/* One 0xD8 block erase. Note: on a flash with 128 KB blocks (IS25LX256) it
 * also erases the other copy of the store. */
static int _FlashErase(uint32_t addr, uint32_t len)
{
    (void)len;
    return OSPI_norFlashErase(gOspi, addr);
}

static int _FlashWrite(uint32_t addr, const uint8_t* buf, uint32_t len)
{
    uint32_t off;

    for (off = 0; off < len; off += BS_PAGE_SIZE) {
        if (OSPI_norFlashWrite(gOspi, addr + off, (uint8_t*)&buf[off],
                               BS_PAGE_SIZE) != SystemP_SUCCESS) {
            return SystemP_FAILURE;
        }
    }
    return SystemP_SUCCESS;
}

#endif /* WH_AM26XX_BLOBSTORE_FLSOPSKD */

/* Read a sector copy into the RAM image and check it. Returns 1 when valid,
 * with seq and payloadLen of its header. */
static int _SectorLoad(int sector, uint32_t* seq, uint32_t* payloadLen)
{
    if (_FlashRead(_SectorAddr(sector), gImage,
                   BS_IMAGE_SIZE) != SystemP_SUCCESS) {
        return 0;
    }
    return (wh_Am26xx_BlobStoreCheckSector(gImage, BS_IMAGE_SIZE, seq,
                                           payloadLen) == WH_ERROR_OK);
}

/* Find the entry of keyId in the RAM image: offset in the payload and size */
static int _Find(uint16_t keyId, uint32_t* off, uint32_t* size)
{
    const uint8_t* payload = &gImage[BS_HDR_SIZE];
    uint32_t       o       = 0;
    uint16_t       i;

    for (i = 0; i < gCount; i++) {
        uint32_t sz = WH_AM26XX_BLOBSTORE_ENTRY_SIZE(_Get16(payload + o + 2u));

        if (_Get16(payload + o) == keyId) {
            *off  = o;
            *size = sz;
            return 1;
        }
        o += sz;
    }
    return 0;
}

static void _EmptyStore(void)
{
    gActive  = -1;
    gSeq     = 0;
    gPayload = 0;
    gCount   = 0;
}

int wh_Am26xx_BlobStoreInit(void)
{
    uint32_t seq[2]  = {0, 0};
    uint32_t len[2]  = {0, 0};
    int      ok[2]   = {0, 0};
    int      best;
    int      s;
    int      rc;

    if (gReady == 0) {
        rc = _FlashOpen();
        if (rc != WH_ERROR_OK) {
            return rc;
        }
        gReady = 1;
    }

    _EmptyStore();
    /* Check both copies, the newest valid one wins and is read again into
     * the RAM image */
    for (s = 0; s < 2; s++) {
        ok[s] = _SectorLoad(s, &seq[s], &len[s]);
    }
    best = -1;
    for (s = 0; s < 2; s++) {
        if ((ok[s] != 0) && ((best < 0) || (seq[s] > seq[best]))) {
            best = s;
        }
    }
    if ((best >= 0) && (_SectorLoad(best, &seq[best], &len[best]) != 0)) {
        uint32_t        pos = 0;
        uint16_t        keyId;
        uint16_t        blobLen;
        const uint8_t*  blob;

        while (wh_Am26xx_BlobStoreNextEntry(&gImage[BS_HDR_SIZE], len[best],
                                            &pos, &keyId, &blob, &blobLen) ==
               WH_ERROR_OK) {
            gCount++;
        }
        gActive  = best;
        gSeq     = seq[best];
        gPayload = len[best];
        return WH_ERROR_OK;
    }
    /* No valid copy: empty store */
    memset(gImage, 0, sizeof(gImage));
    return WH_ERROR_OK;
}

int wh_Am26xx_BlobStoreCount(void)
{
    if (gReady == 0) {
        return WH_ERROR_BADARGS;
    }
    return (int)gCount;
}

uint32_t wh_Am26xx_BlobStoreSeq(void)
{
    return gSeq;
}

int wh_Am26xx_BlobStorePut(uint16_t keyId, const uint8_t* blob,
                           uint16_t blobLen)
{
    uint8_t* payload = &gImage[BS_HDR_SIZE];
    uint32_t off     = 0;
    uint32_t size    = 0;
    uint32_t newSize;
    uint32_t used;

    if ((gReady == 0) || (blob == NULL) || (blobLen == 0)) {
        return WH_ERROR_BADARGS;
    }
    newSize = WH_AM26XX_BLOBSTORE_ENTRY_SIZE(blobLen);
    used    = gPayload;
    if (_Find(keyId, &off, &size) != 0) {
        used -= size;
    }
    if ((used + newSize) > WH_AM26XX_BLOBSTORE_MAX_PAYLOAD) {
        return WH_ERROR_NOSPACE;
    }

    /* Replace is remove and append, the old entry stays until it is known
     * that the new one fits (checked above) */
    if (size != 0u) {
        memmove(payload + off, payload + off + size,
                gPayload - off - size);
        gPayload -= size;
        gCount--;
    }
    _Put16(payload + gPayload, keyId);
    _Put16(payload + gPayload + 2u, blobLen);
    memcpy(payload + gPayload + 4u, blob, blobLen);
    /* Pad bytes are zero */
    memset(payload + gPayload + 4u + blobLen, 0, newSize - 4u - blobLen);
    gPayload += newSize;
    gCount++;
    return WH_ERROR_OK;
}

int wh_Am26xx_BlobStoreGet(uint32_t index, uint16_t* keyId,
                           const uint8_t** blob, uint16_t* blobLen)
{
    const uint8_t* payload = &gImage[BS_HDR_SIZE];
    uint32_t       off     = 0;
    uint32_t       i;

    if ((gReady == 0) || (keyId == NULL) || (blob == NULL) ||
        (blobLen == NULL)) {
        return WH_ERROR_BADARGS;
    }
    if (index >= gCount) {
        return WH_ERROR_NOTFOUND;
    }
    for (i = 0; i < index; i++) {
        off += WH_AM26XX_BLOBSTORE_ENTRY_SIZE(_Get16(payload + off + 2u));
    }
    *keyId   = _Get16(payload + off);
    *blobLen = _Get16(payload + off + 2u);
    *blob    = payload + off + 4u;
    return WH_ERROR_OK;
}

int wh_Am26xx_BlobStoreRemove(uint16_t keyId)
{
    uint8_t* payload = &gImage[BS_HDR_SIZE];
    uint32_t off     = 0;
    uint32_t size    = 0;

    if (gReady == 0) {
        return WH_ERROR_BADARGS;
    }
    if (_Find(keyId, &off, &size) == 0) {
        return WH_ERROR_NOTFOUND;
    }
    memmove(payload + off, payload + off + size, gPayload - off - size);
    gPayload -= size;
    gCount--;
    return WH_ERROR_OK;
}

int wh_Am26xx_BlobStoreCommit(void)
{
    uint32_t newSeq;
    uint32_t total;
    uint32_t addr;
    uint32_t crc;
    uint32_t off;
    uint32_t n;
    int      target;

    if (gReady == 0) {
        return WH_ERROR_BADARGS;
    }
    if (gSeq == 0xFFFFFFFFu) {
        return WH_ERROR_NOSPACE;
    }
    newSeq = gSeq + 1u;
    target = (gActive < 0) ? 0 : (1 - gActive);
    addr   = _SectorAddr(target);

    /* Header, then the crc over it and the payload. The bytes after the
     * payload up to a whole page are 0xFF, they are written but not part of
     * the crc. */
    _Put32(&gImage[0], WH_AM26XX_BLOBSTORE_MAGIC);
    _Put16(&gImage[4], (uint16_t)WH_AM26XX_BLOBSTORE_VERSION);
    _Put16(&gImage[6], gCount);
    _Put32(&gImage[8], newSeq);
    _Put32(&gImage[12], gPayload);
    _Put32(&gImage[16], 0);
    crc = wh_Am26xx_BlobStoreCrc32(0, gImage, BS_HDR_SIZE + gPayload);
    _Put32(&gImage[16], crc);
    total = (BS_HDR_SIZE + gPayload + BS_PAGE_SIZE - 1u) & ~(BS_PAGE_SIZE - 1u);
    memset(&gImage[BS_HDR_SIZE + gPayload], 0xFF,
           total - (BS_HDR_SIZE + gPayload));

    if (_FlashErase(addr, total) != SystemP_SUCCESS) {
        return WH_ERROR_ABORTED;
    }
    if (_FlashWrite(addr, gImage, total) != SystemP_SUCCESS) {
        return WH_ERROR_ABORTED;
    }

    /* Read back and compare, page by page */
    for (off = 0; off < total; off += n) {
        n = total - off;
        if (n > BS_PAGE_SIZE) {
            n = BS_PAGE_SIZE;
        }
        if (_FlashRead(addr + off, gPage, BS_PAGE_SIZE) != SystemP_SUCCESS) {
            return WH_ERROR_ABORTED;
        }
        if (memcmp(gPage, &gImage[off], n) != 0) {
            return WH_ERROR_NOTVERIFIED;
        }
    }

    gActive = target;
    gSeq    = newSeq;
    return WH_ERROR_OK;
}

#if defined(WOLFHSM_CFG_ENABLE_CLIENT)

/* Sealed keyring image of the last export, not on the stack */
static uint8_t gKeyring[WH_AM26XX_KEYRING_MAX] __attribute__((aligned(32)));

int wh_Am26xx_KeyringPersist(whClientContext* c, int force, uint32_t* outSeq)
{
    whAm26xxSvcKeyringStatus st;
    whAm26xxSvcKeyringInfo   info;
    const uint8_t*           blob;
    uint16_t                 keyId;
    uint16_t                 blobLen;
    int32_t                  svcErr = WH_AM26XX_SVC_ERR_NONE;
    int                      n;
    int                      i;
    int                      rc;

    if ((c == NULL) || (outSeq == NULL) || (gReady == 0)) {
        return WH_ERROR_BADARGS;
    }
    *outSeq = 0;

    rc = wh_Am26xx_SvcKeyringStatus(c, &st, &svcErr);
    if ((rc == WH_ERROR_OK) && (svcErr != WH_AM26XX_SVC_ERR_NONE)) {
        rc = WH_ERROR_ABORTED;
    }
    if ((rc != WH_ERROR_OK) ||
        ((force == 0) && (st.generation == st.exportedGeneration))) {
        return rc;
    }

    rc = wh_Am26xx_SvcKeyringExport(c, gKeyring, (uint32_t)sizeof(gKeyring),
                                    &info, &svcErr);
    if ((rc == WH_ERROR_OK) && (svcErr != WH_AM26XX_SVC_ERR_NONE)) {
        rc = WH_ERROR_ABORTED;
    }
    if (rc == WH_ERROR_OK) {
        rc = wh_Am26xx_BlobStorePut(WH_AM26XX_KEYRING_ENTRY_ID, gKeyring,
                                    (uint16_t)info.size);
    }
    /* The keyring replaces the per-key blobs: drop every other entry */
    while (rc == WH_ERROR_OK) {
        n = wh_Am26xx_BlobStoreCount();
        for (i = 0; (n > 0) && (i < n); i++) {
            if ((wh_Am26xx_BlobStoreGet((uint32_t)i, &keyId, &blob,
                                        &blobLen) == WH_ERROR_OK) &&
                (keyId != WH_AM26XX_KEYRING_ENTRY_ID)) {
                break;
            }
        }
        if (i >= n) {
            break; /* only the keyring entry is left */
        }
        rc = wh_Am26xx_BlobStoreRemove(keyId);
    }
    if (rc == WH_ERROR_OK) {
        rc = wh_Am26xx_BlobStoreCommit();
    }
    if (rc == WH_ERROR_OK) {
        *outSeq = info.seq;
    }
    return rc;
}

#endif /* WOLFHSM_CFG_ENABLE_CLIENT */

#if defined(WOLFHSM_CFG_ENABLE_CLIENT) && defined(WOLFHSM_CFG_KEYWRAP) && \
    defined(WOLFHSM_CFG_PORTKEY)

/* Older per-key path, not used by the keyring model */
int wh_Am26xx_BlobStoreWrapAndPut(whClientContext* c, const whNvmMetadata* meta,
                                  const uint8_t* key, uint16_t keyLen)
{
    whNvmMetadata metaCopy;
    uint8_t       blob[BS_WRAP_MAX];
    uint16_t      blobLen = (uint16_t)sizeof(blob);
    int           rc;

    if ((c == NULL) || (meta == NULL) || (key == NULL) || (keyLen == 0)) {
        return WH_ERROR_BADARGS;
    }
    if (((uint32_t)WH_KEYWRAP_AES_GCM_HEADER_SIZE + keyLen +
         sizeof(whNvmMetadata)) > sizeof(blob)) {
        return WH_ERROR_BUFFER_SIZE;
    }

    /* The wrap call takes non-const arguments */
    memcpy(&metaCopy, meta, sizeof(metaCopy));
    rc = wh_Client_KeyWrap(c, WC_CIPHER_AES_GCM,
                           WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP),
                           (void*)key, keyLen, &metaCopy, blob, &blobLen);
    if (rc == WH_ERROR_OK) {
        rc = wh_Am26xx_BlobStorePut(meta->id, blob, blobLen);
    }
    return rc;
}

/* Older per-key path, not used by the keyring model */
int wh_Am26xx_BlobStoreRestoreAll(whClientContext* c, uint32_t* restored)
{
    const uint8_t* blob;
    uint32_t       i;
    uint32_t       n     = 0;
    uint16_t       keyId;
    uint16_t       blobLen;
    uint16_t       cachedId;
    int            first = WH_ERROR_OK;
    int            rc;

    if ((c == NULL) || (restored == NULL) || (gReady == 0)) {
        return WH_ERROR_BADARGS;
    }
    for (i = 0; i < gCount; i++) {
        rc = wh_Am26xx_BlobStoreGet(i, &keyId, &blob, &blobLen);
        if (rc == WH_ERROR_OK) {
            cachedId = WH_KEYID_ERASED;
            rc       = wh_Client_KeyUnwrapAndCache(
                c, WC_CIPHER_AES_GCM,
                WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP),
                (void*)blob, blobLen, &cachedId);
        }
        if (rc == WH_ERROR_OK) {
            n++;
        }
        else if (first == WH_ERROR_OK) {
            first = rc;
        }
    }
    *restored = n;
    return first;
}

#endif /* WOLFHSM_CFG_ENABLE_CLIENT && KEYWRAP && PORTKEY */
