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
 * port/ti/am26xx/wh_am26xx_cstore_fmt.h
 *
 * On-flash format of the DICE certificate chain storage (P6, DICE-P6-SPEC.md
 * 3.3), shared by the R5F (the only writer), the HSM (reads the alias cert at
 * SEAL through the OSPI DAC window) and the host tools. No TI or OSPI headers.
 *
 * Two 4 KB sectors A/B at WH_AM26XX_CSTORE_OFFSET and +0x1000; the valid copy
 * with the highest seq wins, so a power cut during a write keeps the old one.
 * Little endian. Record, all offsets fixed:
 *
 *   0x000 u32 magic 'DCS1' (0x31534344)
 *   0x004 u16 version (1), u16 reserved
 *   0x008 u32 seq
 *   0x00C u32 rootLen   (0 .. 0x200)
 *   0x010 u32 devLen    (0 .. 0x240)
 *   0x014 u32 aliasLen  (0 .. 0x280)
 *   0x018 u32 crc32     standard CRC-32 over the 0x6E0 byte record, this field zero
 *   0x01C u32 reserved
 *   0x020 root cert DER      (room 0x200)
 *   0x220 DeviceID cert DER  (room 0x240)
 *   0x460 alias cert DER     (room 0x280)
 *
 * The content is untrusted (not secret, authenticity comes from the
 * signatures): every reader checks the bounds and the CRC and reads nothing
 * else.
 */

#ifndef PORT_TI_AM26XX_WH_AM26XX_CSTORE_FMT_H_
#define PORT_TI_AM26XX_WH_AM26XX_CSTORE_FMT_H_

#include <stdint.h>

#define WH_AM26XX_CSTORE_MAGIC     0x31534344u /* 'DCS1' */
#define WH_AM26XX_CSTORE_VERSION   1u
#ifndef WH_AM26XX_CSTORE_OFFSET
#define WH_AM26XX_CSTORE_OFFSET    0xFD0000u
#endif
#define WH_AM26XX_CSTORE_SECTOR    0x1000u
#define WH_AM26XX_CSTORE_REGION    0x10000u /* the approved write region */
#define WH_AM26XX_CSTORE_REC_SIZE  0x6E0u
#define WH_AM26XX_CSTORE_OFF_ROOT  0x020u
#define WH_AM26XX_CSTORE_OFF_DEV   0x220u
#define WH_AM26XX_CSTORE_OFF_ALIAS 0x460u
#define WH_AM26XX_CSTORE_MAX_ROOT  0x200u
#define WH_AM26XX_CSTORE_MAX_DEV   0x240u
#define WH_AM26XX_CSTORE_MAX_ALIAS 0x280u

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved0;
    uint32_t seq;
    uint32_t rootLen;
    uint32_t devLen;
    uint32_t aliasLen;
    uint32_t crc32;
    uint32_t reserved1;
} whAm26xxCStoreHdr;

typedef char whAm26xxCStoreHdr_size_check[(sizeof(whAm26xxCStoreHdr) == 0x20) ? 1 : -1];

/* Check one sector (at least WH_AM26XX_CSTORE_REC_SIZE bytes readable): magic,
 * version, length bounds and CRC. Returns 0 and fills the header when valid. */
int wh_Am26xx_CStoreCheck(const uint8_t* sector, whAm26xxCStoreHdr* hdr);

/* The newest valid record of the two sectors at base (8 KB readable), or NULL */
const uint8_t* wh_Am26xx_CStoreNewest(const uint8_t* base,
                                      whAm26xxCStoreHdr* hdr);

#endif /* !PORT_TI_AM26XX_WH_AM26XX_CSTORE_FMT_H_ */
