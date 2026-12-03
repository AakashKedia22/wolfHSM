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
 * port/ti/am26xx/mcu/wh_am26xx_client_seed.c
 *
 * Client wolfCrypt seed (CUSTOM_RAND_GENERATE_SEED, see user_settings.h): raw
 * TRNG bytes from the HSM through the baseline TI HsmClient_getRandomNum()
 * service.
 */

#include <stdint.h>
#include <string.h>

/* wolfCrypt types.h and the TI CSL both define PRAGMA, keep the TI one */
#undef PRAGMA
#include <kernel/dpl/DebugP.h>
#include <kernel/dpl/SystemP.h>
#include <kernel/dpl/CacheP.h>
#include <security_common/drivers/hsmclient/hsmclient.h>

#include "wh_am26xx_client.h"

/* The TIFS RNG request length must be a multiple of 16 bytes and at most 128
 * bytes, and the result buffer is cache-line aligned and padded as the driver
 * invalidates it after the HSM wrote it */
#define SEED_BLOCK_SIZE 64u
#define SEED_CACHELINE  32u

/* HsmClient_t of this core, set by wh_Am26xx_ClientSetSeedSource */
static HsmClient_t* gHsmClient = NULL;

void wh_Am26xx_ClientSetSeedSource(HsmClient_t* hsmClient)
{
    gHsmClient = hsmClient;
}

int wh_Am26xx_ClientGenerateSeed(unsigned char* output, unsigned int sz)
{
    /* Result and unused DRBG seed, cache-line aligned and padded */
    static uint8_t block[SEED_BLOCK_SIZE]
        __attribute__((aligned(SEED_CACHELINE)));
    static uint32_t seed[SEED_CACHELINE / 4u]
        __attribute__((aligned(SEED_CACHELINE)));
    RNGReq_t     req;
    unsigned int chunk;
    int          ret = 0;

    if ((gHsmClient == NULL) || ((output == NULL) && (sz != 0u))) {
        return -1;
    }

    while ((ret == 0) && (sz > 0u)) {
        memset(&req, 0, sizeof(req));
        req.resultPtr        = block;
        req.resultLength     = SEED_BLOCK_SIZE;
        req.DRBGMode         = 0xA5u; /* raw TRNG, no DRBG */
        req.seedValue        = seed;  /* not used in TRNG mode */
        req.seedSizeInDWords = 0u;

        /* Make sure no stale cache line is written back over the result */
        CacheP_inv(block, sizeof(block), CacheP_TYPE_ALL);
        if (HsmClient_getRandomNum(gHsmClient, &req) != SystemP_SUCCESS) {
            ret = -1;
        }
        else {
            chunk = (sz < SEED_BLOCK_SIZE) ? sz : SEED_BLOCK_SIZE;
            memcpy(output, block, chunk);
            output += chunk;
            sz -= chunk;
        }
    }

    /* Do not leave seed material behind */
    memset(block, 0, sizeof(block));
    return ret;
}
