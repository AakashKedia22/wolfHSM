/* wolfHSM
 *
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
 * port/ti/am26xx/wh_am26xx_cstore_fmt.c
 *
 * Reader side of the DICE certificate chain storage format, see
 * wh_am26xx_cstore_fmt.h.
 */

#include <string.h>

#include "port/ti/am26xx/wh_am26xx_blobstore_fmt.h"
#include "port/ti/am26xx/wh_am26xx_cstore_fmt.h"

int wh_Am26xx_CStoreCheck(const uint8_t* sector, whAm26xxCStoreHdr* hdr)
{
    whAm26xxCStoreHdr h;
    uint32_t          crc;
    uint8_t           zero[4] = {0, 0, 0, 0};

    if (sector == NULL) {
        return -1;
    }
    memcpy(&h, sector, sizeof(h));
    if ((h.magic != WH_AM26XX_CSTORE_MAGIC) ||
        (h.version != WH_AM26XX_CSTORE_VERSION) ||
        (h.rootLen > WH_AM26XX_CSTORE_MAX_ROOT) ||
        (h.devLen > WH_AM26XX_CSTORE_MAX_DEV) ||
        (h.aliasLen > WH_AM26XX_CSTORE_MAX_ALIAS)) {
        return -1;
    }
    /* CRC over the record with the crc field (offset 0x18) taken as zero */
    crc = wh_Am26xx_BlobStoreCrc32(0, sector, 0x18u);
    crc = wh_Am26xx_BlobStoreCrc32(crc, zero, 4u);
    crc = wh_Am26xx_BlobStoreCrc32(crc, sector + 0x1Cu,
                                   WH_AM26XX_CSTORE_REC_SIZE - 0x1Cu);
    if (crc != h.crc32) {
        return -1;
    }
    if (hdr != NULL) {
        *hdr = h;
    }
    return 0;
}

const uint8_t* wh_Am26xx_CStoreNewest(const uint8_t* base,
                                      whAm26xxCStoreHdr* hdr)
{
    whAm26xxCStoreHdr a, b;
    int               va, vb;

    if (base == NULL) {
        return NULL;
    }
    va = (wh_Am26xx_CStoreCheck(base, &a) == 0);
    vb = (wh_Am26xx_CStoreCheck(base + WH_AM26XX_CSTORE_SECTOR, &b) == 0);
    if (va && (!vb || ((int32_t)(a.seq - b.seq) >= 0))) {
        if (hdr != NULL) {
            *hdr = a;
        }
        return base;
    }
    if (vb) {
        if (hdr != NULL) {
            *hdr = b;
        }
        return base + WH_AM26XX_CSTORE_SECTOR;
    }
    return NULL;
}
