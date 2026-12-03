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
 * port/ti/am26xx/wh_am26xx_blobstore_fmt.c
 *
 * CRC-32, sector check and entry iterator of the key-blob store format, see
 * wh_am26xx_blobstore_fmt.h. Shared by the R5F and the HSM, no TI headers.
 */

#include <stdint.h>
#include <string.h>

#include "wolfhsm/wh_error.h"

#include "wh_am26xx_blobstore_fmt.h"

static uint16_t _Get16(const uint8_t* p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t _Get32(const uint8_t* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

uint32_t wh_Am26xx_BlobStoreCrc32(uint32_t crc, const uint8_t* data,
                                  uint32_t len)
{
    uint32_t i;
    int      b;

    crc = ~crc;
    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

int wh_Am26xx_BlobStoreNextEntry(const uint8_t* payload, uint32_t payloadLen,
                                 uint32_t* pos, uint16_t* keyId,
                                 const uint8_t** blob, uint16_t* blobLen)
{
    uint32_t left;
    uint32_t size;
    uint16_t len;

    if ((payload == NULL) || (pos == NULL) || (keyId == NULL) ||
        (blob == NULL) || (blobLen == NULL) || (*pos > payloadLen)) {
        return WH_ERROR_BADARGS;
    }
    left = payloadLen - *pos;
    if (left == 0u) {
        return WH_ERROR_NOTFOUND;
    }
    if (left < WH_AM26XX_BLOBSTORE_ENTRY_HDR_SIZE) {
        return WH_ERROR_BADARGS;
    }
    len = _Get16(payload + *pos + 2u);
    if (len == 0u) {
        return WH_ERROR_BADARGS;
    }
    /* The padded size must fit as well, no overflow in 32 bits */
    size = WH_AM26XX_BLOBSTORE_ENTRY_SIZE(len);
    if (size > left) {
        return WH_ERROR_BADARGS;
    }
    *keyId   = _Get16(payload + *pos);
    *blobLen = len;
    *blob    = payload + *pos + WH_AM26XX_BLOBSTORE_ENTRY_HDR_SIZE;
    *pos += size;
    return WH_ERROR_OK;
}

int wh_Am26xx_BlobStoreCheckSector(const uint8_t* sector, uint32_t len,
                                   uint32_t* seq, uint32_t* payloadLen)
{
    uint8_t         hdr[WH_AM26XX_BLOBSTORE_HDR_SIZE];
    const uint8_t*  payload;
    const uint8_t*  blob;
    uint32_t        plen;
    uint32_t        pos = 0;
    uint32_t        crc;
    uint16_t        count;
    uint16_t        n = 0;
    uint16_t        keyId;
    uint16_t        blobLen;
    int             rc;

    if ((sector == NULL) || (seq == NULL) || (payloadLen == NULL)) {
        return WH_ERROR_BADARGS;
    }
    if (len < WH_AM26XX_BLOBSTORE_HDR_SIZE) {
        return WH_ERROR_BADARGS;
    }
    memcpy(hdr, sector, sizeof(hdr));
    if ((_Get32(&hdr[0]) != WH_AM26XX_BLOBSTORE_MAGIC) ||
        (_Get16(&hdr[4]) != WH_AM26XX_BLOBSTORE_VERSION)) {
        return WH_ERROR_NOTFOUND;
    }
    count = _Get16(&hdr[6]);
    plen  = _Get32(&hdr[12]);
    if ((plen > WH_AM26XX_BLOBSTORE_MAX_PAYLOAD) ||
        (plen > (len - WH_AM26XX_BLOBSTORE_HDR_SIZE))) {
        return WH_ERROR_BADARGS;
    }
    payload = sector + WH_AM26XX_BLOBSTORE_HDR_SIZE;

    /* crc over the header with the crc field zeroed, then the payload */
    hdr[16] = 0;
    hdr[17] = 0;
    hdr[18] = 0;
    hdr[19] = 0;
    crc = wh_Am26xx_BlobStoreCrc32(0, hdr, sizeof(hdr));
    crc = wh_Am26xx_BlobStoreCrc32(crc, payload, plen);
    if (crc != _Get32(&sector[16])) {
        return WH_ERROR_NOTVERIFIED;
    }

    /* count entries fill the payload exactly */
    while ((rc = wh_Am26xx_BlobStoreNextEntry(payload, plen, &pos, &keyId,
                                              &blob, &blobLen)) ==
           WH_ERROR_OK) {
        if (n == 0xFFFFu) {
            return WH_ERROR_BADARGS;
        }
        n++;
    }
    if ((rc != WH_ERROR_NOTFOUND) || (n != count)) {
        return WH_ERROR_BADARGS;
    }

    *seq        = _Get32(&hdr[8]);
    *payloadLen = plen;
    return WH_ERROR_OK;
}
