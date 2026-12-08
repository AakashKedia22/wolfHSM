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
 * port/ti/am26xx/tifs/wh_am26xx_keyring.h
 *
 * The keyring: a sealed snapshot of every object in the HSM's wolfHSM NVM
 * (committed keys, SHE key slots and counters, other NVM objects), so it can
 * persist in OSPI although AM263Px has no HSM-internal flash.
 *
 * - Clients change the NVM through wolfHSM as usual (KeyCache + KeyCommit,
 *   KeyErase, SHE LoadKey, NVM objects). The NVM callbacks below count every
 *   change (the generation).
 * - The R5F asks for an export when the generation moved (KEYRING service):
 *   the HSM seals all objects as one AES-GCM image under the device storage
 *   key and the R5F stores it in the OSPI blob store.
 * - At HSMRt init the HSM reads the image from memory-mapped OSPI
 *   (wh_am26xx_keyload.c), verifies and decrypts it and adds the objects back
 *   to its NVM.
 *
 * Image (little endian):
 *   magic 'WHKR', version (u16), reserved (u16), seq (u32), objects (u32),
 *   ctLen (u32), iv[12], tag[16], ciphertext[ctLen]
 *   The first 32 bytes (magic..iv) are the AES-GCM AAD. Plaintext is a list
 *   of {whNvmMetadata, data[meta.len], padding to 4}.
 * Not protected against rollback: an older image still loads.
 */

#ifndef PORT_TI_AM26XX_TIFS_WH_AM26XX_KEYRING_H_
#define PORT_TI_AM26XX_TIFS_WH_AM26XX_KEYRING_H_

#include <stdint.h>

#include "wolfhsm/wh_settings.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_server.h"

/* NVM callbacks for wh_am26xx_hsmrt.c: the NVM flash backend's, with
 * AddObject and DestroyObjects counted */
int wh_Am26xx_KeyringNvmAddObject(void* context, whNvmMetadata* meta,
                                  whNvmSize data_len, const uint8_t* data);
int wh_Am26xx_KeyringNvmDestroyObjects(void* context, whNvmId list_count,
                                       const whNvmId* id_list);

/* The HSM's own writes of the DICE certificate objects set this around the NVM
 * call; otherwise the callbacks above refuse those ids (WH_ERROR_ACCESS) */
void wh_Am26xx_KeyringNvmInternal(int on);

/* Seal every object of server's NVM into the export buffer. Returns 0 and the
 * image size, its sequence number and the object count. */
int wh_Am26xx_KeyringExport(whServerContext* server, uint32_t* size,
                            uint32_t* seq, uint32_t* objects,
                            uint32_t* generation);

/* Copy len bytes at offset of the last exported image */
int wh_Am26xx_KeyringRead(uint32_t offset, uint8_t* out, uint32_t len);

/* Verify and decrypt a sealed image and add its objects to the NVM. Returns 0
 * and the number of objects added. Call before any client runs. */
int wh_Am26xx_KeyringImport(whNvmContext* nvm, const uint8_t* image,
                            uint32_t len, uint32_t* added);

/* NVM generation, generation at the last export, last sequence number */
void wh_Am26xx_KeyringGetStatus(uint32_t* generation,
                                uint32_t* exportedGeneration, uint32_t* seq);

#endif /* !PORT_TI_AM26XX_TIFS_WH_AM26XX_KEYRING_H_ */
