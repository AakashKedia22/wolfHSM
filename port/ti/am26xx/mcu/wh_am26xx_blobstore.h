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
 * port/ti/am26xx/mcu/wh_am26xx_blobstore.h
 *
 * Persistent store of the AM263Px R5F wolfHSM client (the sealed keyring of the
 * HSM, or key blobs), on the OSPI NOR flash. See wh_am26xx_blobstore.c for the on-flash format and the limits.
 *
 * All functions return wolfHSM error codes (WH_ERROR_*), none prints.
 */

#ifndef PORT_TI_AM26XX_MCU_WH_AM26XX_BLOBSTORE_H_
#define PORT_TI_AM26XX_MCU_WH_AM26XX_BLOBSTORE_H_

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#include <stdint.h>

#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_client.h"

#include "port/ti/am26xx/wh_am26xx_blobstore_fmt.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Flash location, sector size and payload limit: see the shared format header
 * wh_am26xx_blobstore_fmt.h. Nothing outside the two sectors is touched. */

/* OSPI init, flash ID check and load of the newest valid copy into RAM (an
 * empty store when there is none). Returns WH_ERROR_ABORTED when the flash
 * does not answer and WH_ERROR_NOTIMPL when its ID is not a 16 MB or larger
 * part. Nothing is written to the flash. */
int wh_Am26xx_BlobStoreInit(void);

/* Number of entries in the RAM image, or a negative error code before init */
int wh_Am26xx_BlobStoreCount(void);

/* Sequence number of the active flash copy, 0 when there is none */
uint32_t wh_Am26xx_BlobStoreSeq(void);

/* Replace the entry of keyId or add a new one, in RAM only */
int wh_Am26xx_BlobStorePut(uint16_t keyId, const uint8_t* blob,
                           uint16_t blobLen);

/* Entry number index of the RAM image. blob points into the store. */
int wh_Am26xx_BlobStoreGet(uint32_t index, uint16_t* keyId,
                           const uint8_t** blob, uint16_t* blobLen);

/* Remove the entry of keyId from the RAM image */
int wh_Am26xx_BlobStoreRemove(uint16_t keyId);

/* Write the RAM image to the inactive sector with seq + 1: erase, program, read
 * back and compare. Only then it becomes the active copy. On an error the
 * previous copy is untouched. */
int wh_Am26xx_BlobStoreCommit(void);

#if defined(WOLFHSM_CFG_ENABLE_CLIENT)

#include "port/ti/am26xx/wh_am26xx_svc.h"

/* Keyring persistence. Reads the keyring status from the HSM and, when force
 * is set or the NVM generation differs from the exported one, exports the
 * sealed keyring, stores it as the only entry WH_AM26XX_KEYRING_ENTRY_ID
 * (every other entry is removed) and commits the flash.
 * Returns WH_ERROR_OK with *outSeq the sequence number of the keyring image
 * written, or 0 when there was nothing to do (nothing exported, flash not
 * written). Needs wh_Am26xx_BlobStoreInit() first. */
int wh_Am26xx_KeyringPersist(whClientContext* c, int force, uint32_t* outSeq);

#endif /* WOLFHSM_CFG_ENABLE_CLIENT */

#if defined(WOLFHSM_CFG_ENABLE_CLIENT) && defined(WOLFHSM_CFG_KEYWRAP) && \
    defined(WOLFHSM_CFG_PORTKEY)

/* Older per-key path, not used by the keyring model.
 * Wrap key with the device wrap key (AES-GCM, metadata meta) and Put the blob
 * under meta->id, in RAM only */
int wh_Am26xx_BlobStoreWrapAndPut(whClientContext* c, const whNvmMetadata* meta,
                                  const uint8_t* key, uint16_t keyLen);

/* Older per-key path, not used by the keyring model.
 * Optional fallback, the HSM caches the stored keys itself at boot: unwrap and
 * cache every blob of the RAM image with the device wrap key.
 * restored is the number of keys cached. Returns the first error, after trying
 * all entries. */
int wh_Am26xx_BlobStoreRestoreAll(whClientContext* c, uint32_t* restored);

#endif /* WOLFHSM_CFG_ENABLE_CLIENT && KEYWRAP && PORTKEY */

#ifdef __cplusplus
}
#endif

#endif /* PORT_TI_AM26XX_MCU_WH_AM26XX_BLOBSTORE_H_ */
