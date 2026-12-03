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
 * port/ti/am26xx/wh_am26xx_blobstore_fmt.h
 *
 * On-flash format of the persistent key-blob store, shared by the R5F writer
 * (mcu/wh_am26xx_blobstore.c) and the HSM boot reader. No TI or OSPI headers.
 *
 * The store is two 64 KB sectors of the OSPI NOR flash, each with a complete
 * copy, see mcu/wh_am26xx_blobstore.c for the A/B commit scheme and its
 * limits. Little endian, as both cores.
 *
 *   header   u32 magic 'WHBS' (0x53424857), u16 version (1), u16 count,
 *            u32 seq, u32 payloadLen, u32 crc32
 *   payload  count entries of u16 keyId, u16 blobLen, blob bytes, padded to 4
 *
 * crc32 is the standard reflected CRC-32 (poly 0xEDB88320) over the header
 * with the crc field zeroed, then the payload.
 *
 * The flash content is untrusted: every function here checks all lengths and
 * reads nothing outside the buffers it is given.
 */

#ifndef PORT_TI_AM26XX_WH_AM26XX_BLOBSTORE_FMT_H_
#define PORT_TI_AM26XX_WH_AM26XX_BLOBSTORE_FMT_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WH_AM26XX_BLOBSTORE_MAGIC   0x53424857u /* 'WHBS' */
#define WH_AM26XX_BLOBSTORE_VERSION 1u

#define WH_AM26XX_BLOBSTORE_SECTOR_SIZE 0x10000u

/* Flash offset of the first of the two sectors, 64 KB aligned and, as the
 * store uses 3-byte addressing, inside the first 16 MB. The second sector
 * follows at +WH_AM26XX_BLOBSTORE_SECTOR_SIZE. Memory-mapped (DAC) the first
 * one is at 0x60000000 + this offset. */
#ifndef WH_AM26XX_BLOBSTORE_OFFSET
#define WH_AM26XX_BLOBSTORE_OFFSET 0xFE0000u
#endif
#define WH_AM26XX_BLOBSTORE_OFFSET1 \
    (WH_AM26XX_BLOBSTORE_OFFSET + WH_AM26XX_BLOBSTORE_SECTOR_SIZE)

/* Most bytes of entries the store holds: room for one sealed keyring
 * (WH_AM26XX_KEYRING_MAX, wh_am26xx_svc.h) and its entry header. Only the
 * start of each 64 KB flash sector is used. */
#ifndef WH_AM26XX_BLOBSTORE_MAX_PAYLOAD
#define WH_AM26XX_BLOBSTORE_MAX_PAYLOAD 8448u
#endif

#define WH_AM26XX_BLOBSTORE_HDR_SIZE 20u

/* Entry header: keyId and blobLen */
#define WH_AM26XX_BLOBSTORE_ENTRY_HDR_SIZE 4u

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t count;
    uint32_t seq;
    uint32_t payloadLen;
    uint32_t crc32;
} whAm26xxBlobStoreHdr;

typedef char
    whAm26xxBlobStoreHdr_size_check[(sizeof(whAm26xxBlobStoreHdr) ==
                                     WH_AM26XX_BLOBSTORE_HDR_SIZE)
                                        ? 1
                                        : -1];

/* Size of an entry with a blob of blobLen bytes: header, blob, padding to 4 */
#define WH_AM26XX_BLOBSTORE_ENTRY_SIZE(blobLen)        \
    (WH_AM26XX_BLOBSTORE_ENTRY_HDR_SIZE +              \
     (((uint32_t)(blobLen) + 3u) & ~3u))

/* Standard reflected CRC-32, table free. Continue a CRC by passing the previous
 * result as crc, start with 0. */
uint32_t wh_Am26xx_BlobStoreCrc32(uint32_t crc, const uint8_t* data,
                                  uint32_t len);

/* Check the copy in sector, len bytes of it are readable (at least the header
 * and its payload, the whole 64 KB sector is fine). Valid means: magic and
 * version match, payloadLen is at most WH_AM26XX_BLOBSTORE_MAX_PAYLOAD and
 * fits in len, the crc matches and count well formed entries fill the payload
 * exactly. Returns 0 when valid and fills seq and payloadLen, otherwise a
 * negative WH_ERROR_* code. The payload is at
 * sector + WH_AM26XX_BLOBSTORE_HDR_SIZE. */
int wh_Am26xx_BlobStoreCheckSector(const uint8_t* sector, uint32_t len,
                                   uint32_t* seq, uint32_t* payloadLen);

/* Next entry of a payload. pos is the byte position in the payload, start with
 * 0, it is advanced past the entry. Returns 0 with the entry (blob points into
 * payload), WH_ERROR_NOTFOUND at the end of the payload and WH_ERROR_BADARGS
 * for a malformed entry (no output is valid then). */
int wh_Am26xx_BlobStoreNextEntry(const uint8_t* payload, uint32_t payloadLen,
                                 uint32_t* pos, uint16_t* keyId,
                                 const uint8_t** blob, uint16_t* blobLen);

#ifdef __cplusplus
}
#endif

#endif /* PORT_TI_AM26XX_WH_AM26XX_BLOBSTORE_FMT_H_ */
