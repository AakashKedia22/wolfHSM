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
 * port/ti/am26xx/tifs/wh_am26xx_keyload.c
 *
 * Boot-time key load from the OSPI blob store. See wh_am26xx_keyload.h.
 *
 * The flash is untrusted input that the R5F can change at any time, so each
 * copy is read once into HSM memory and only that copy is checked and parsed.
 * The store's keyring entry (WH_AM26XX_KEYRING_ENTRY_ID) is then verified,
 * decrypted and added to the NVM by wh_Am26xx_KeyringImport().
 */

#include "wolfhsm/wh_settings.h"

/* TI CSL and wolfCrypt both define PRAGMA */
#undef PRAGMA

#include <stdint.h>
#include <string.h>

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_server.h"

#include "port/ti/am26xx/wh_am26xx_svc.h"
#include "port/ti/am26xx/wh_am26xx_blobstore_fmt.h"
#include "wh_am26xx_hsmrt.h"
#include "wh_am26xx_keyload.h"
#include "wh_am26xx_keyring.h"

/* OSPI0 on AM263Px: controller registers and the memory-mapped (DAC) window */
#define OSPI0_CFG_BASE  0x53808000u
#define OSPI0_DATA_BASE 0x60000000u
/* CONFIG_REG (offset 0): controller and direct access controller enable */
#define OSPI_CONFIG_REG          0x0u
#define OSPI_CONFIG_ENB_SPI      0x00000001u
#define OSPI_CONFIG_ENB_DIR_ACC  0x00000080u

/* One store copy: header and the largest payload the writer produces */
#define COPY_MAX (WH_AM26XX_BLOBSTORE_HDR_SIZE + WH_AM26XX_BLOBSTORE_MAX_PAYLOAD)

/* HSM-private copies (extension RAM, firewalled to the HSM) */
static uint8_t g_copy[COPY_MAX] __attribute__((aligned(8))) WH_AM26XX_EXT_RAM;

static uint32_t g_state  = WH_AM26XX_KEYLOAD_NOT_RUN;
static uint32_t g_seq    = 0;
static uint32_t g_loaded = 0;
static uint32_t g_failed = 0;

static int _DacEnabled(void)
{
    uint32_t cfg = *(volatile const uint32_t*)(OSPI0_CFG_BASE + OSPI_CONFIG_REG);
    uint32_t need = OSPI_CONFIG_ENB_SPI | OSPI_CONFIG_ENB_DIR_ACC;

    return (cfg & need) == need;
}

/* Copy sector idx of the store into g_copy and check it. Returns 0 and the
 * sequence number and payload length if the copy is valid. */
static int _ReadCopy(uint32_t idx, uint32_t* seq, uint32_t* payloadLen)
{
    const uint8_t* src = (const uint8_t*)(uintptr_t)(
        OSPI0_DATA_BASE + WH_AM26XX_BLOBSTORE_OFFSET +
        idx * WH_AM26XX_BLOBSTORE_SECTOR_SIZE);

    memcpy(g_copy, src, sizeof(g_copy));
    return wh_Am26xx_BlobStoreCheckSector(g_copy, (uint32_t)sizeof(g_copy),
                                          seq, payloadLen);
}

#ifdef WH_AM26XX_DICE_PROBE
/* test builds: what the boot time load saw (R11c root cause) */
uint32_t wh_am26xx_kl_dbg[28];
#endif

int wh_Am26xx_KeyLoadFromFlash(whServerContext* server)
{
    uint32_t seq[2]  = {0, 0};
    uint32_t plen[2] = {0, 0};
    int      valid[2];
    uint32_t pick;
    uint32_t pos = 0;
    uint16_t keyId;
    uint16_t blobLen;
    const uint8_t* blob;
    uint32_t added = 0;
    int      rc;

    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }
    g_seq    = 0;
    g_loaded = 0;
    g_failed = 0;

    if (!_DacEnabled()) {
        g_state = WH_AM26XX_KEYLOAD_NO_DAC;
        return 0;
    }

#ifdef WH_AM26XX_DICE_PROBE
    {
        static const uint32_t offs[3] = {0xFD0000u, 0xFE0000u, 0xFF0000u};
        static uint32_t calls;
        uint32_t k, base = (calls++ == 0) ? 0u : 10u; /* first load at HSM start, then the retry */
        {
            uint32_t r;
            for (r = 0; r < 4; r++) { /* DEV_INSTR_RD 0x04, DEV_INSTR_WR 0x08, DEV_DELAY 0x0C, RD_DATA_CAPTURE 0x10 */
                wh_am26xx_kl_dbg[20 + (base ? 4 : 0) + r] = *(volatile uint32_t*)(OSPI0_CFG_BASE + 4u + 4u * r);
            }
        }
        wh_am26xx_kl_dbg[base + 0] = *(volatile uint32_t*)(OSPI0_CFG_BASE + OSPI_CONFIG_REG);
        for (k = 0; k < 3; k++) {
            wh_am26xx_kl_dbg[base + 1 + 3 * k] = *(volatile uint32_t*)(OSPI0_DATA_BASE + offs[k]);
            wh_am26xx_kl_dbg[base + 2 + 3 * k] = *(volatile uint32_t*)(OSPI0_DATA_BASE + offs[k] + 4u);
            wh_am26xx_kl_dbg[base + 3 + 3 * k] = *(volatile uint32_t*)(OSPI0_DATA_BASE + offs[k] + 8u);
        }
    }
#endif
    valid[0] = (_ReadCopy(0, &seq[0], &plen[0]) == 0);
    valid[1] = (_ReadCopy(1, &seq[1], &plen[1]) == 0);
    if (!valid[0] && !valid[1]) {
        g_state = WH_AM26XX_KEYLOAD_NO_STORE;
        return 0;
    }
    /* newest valid copy; equal sequence numbers keep copy 0 */
    pick = (valid[1] && (!valid[0] || (seq[1] > seq[0]))) ? 1u : 0u;
    /* g_copy holds copy 1 now; read the chosen one again and recheck it, in
     * case the flash changed in between */
    if ((_ReadCopy(pick, &seq[pick], &plen[pick]) != 0)) {
        g_state = WH_AM26XX_KEYLOAD_NO_STORE;
        return 0;
    }
    g_seq = seq[pick];

    /* The keyring entry goes back into the NVM; any other entry is left
     * alone and counted as refused */
    while (wh_Am26xx_BlobStoreNextEntry(g_copy + WH_AM26XX_BLOBSTORE_HDR_SIZE,
                                        plen[pick], &pos, &keyId, &blob,
                                        &blobLen) == 0) {
        if ((keyId == WH_AM26XX_KEYRING_ENTRY_ID) && (g_loaded == 0)) {
            rc = wh_Am26xx_KeyringImport(server->nvm, blob, blobLen, &added);
            g_loaded += added;
            if (rc != WH_ERROR_OK) {
                g_failed++;
            }
        }
        else {
            g_failed++;
        }
    }

    memset(g_copy, 0, sizeof(g_copy));
    g_state = WH_AM26XX_KEYLOAD_DONE;
    return 0;
}

void wh_Am26xx_KeyLoadGetStatus(uint32_t* state, uint32_t* seq,
                                uint32_t* loaded, uint32_t* failed)
{
    *state  = g_state;
    *seq    = g_seq;
    *loaded = g_loaded;
    *failed = g_failed;
}
