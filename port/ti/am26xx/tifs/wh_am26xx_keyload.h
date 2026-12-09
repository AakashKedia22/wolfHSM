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
 * port/ti/am26xx/tifs/wh_am26xx_keyload.h
 *
 * Boot-time key load from OSPI flash, as TIFS keyringInit does on devices
 * with HSM-internal flash (F29H85x). The R5F application stores key blobs,
 * wrapped by the HSM with the device wrap key, in an A/B blob store in OSPI
 * (mcu/wh_am26xx_blobstore.c, format in wh_am26xx_blobstore_fmt.h). The SBL
 * leaves OSPI in direct access (DAC) mode, so at HSMRt init the HSM reads the
 * store from the memory-mapped window, copies it into its own memory, checks
 * it and unwraps and caches every key. The HSM never writes the flash.
 *
 * The blobs are authenticated (AES-GCM, device wrap key). The store is not
 * protected against rollback: an older copy written back still loads.
 */

#ifndef PORT_TI_AM26XX_TIFS_WH_AM26XX_KEYLOAD_H_
#define PORT_TI_AM26XX_TIFS_WH_AM26XX_KEYLOAD_H_

#include <stdint.h>

#include "wolfhsm/wh_settings.h"
#include "wolfhsm/wh_server.h"

/* WH_AM26XX_KEYLOAD_* states are shared with clients */
#include "port/ti/am26xx/wh_am26xx_svc.h"

/* Load the keyring of the newest valid blob store copy into server's NVM
 * (shared by all channels, so call once, before any client runs). Returns 0
 * if the load was attempted, also when the store is absent or OSPI is not in
 * DAC mode (see the status). */
int wh_Am26xx_KeyLoadFromFlash(whServerContext* server);

/* Status of the last load: WH_AM26XX_KEYLOAD_*, the store copy's sequence
 * number, the NVM objects loaded and the entries refused */
void wh_Am26xx_KeyLoadGetStatus(uint32_t* state, uint32_t* seq,
                                uint32_t* loaded, uint32_t* failed);

/* Policy of the late retry of the key load (the import assumes an empty NVM):
 * allowed only while nothing was loaded and no client added or destroyed an NVM
 * object since boot (keyring generation counter == 0). */
static inline int wh_Am26xx_KeyLoadRetryAllowed(uint32_t loadState,
                                                uint32_t nvmGeneration)
{
    return (loadState != WH_AM26XX_KEYLOAD_DONE) && (nvmGeneration == 0u);
}

#endif /* !PORT_TI_AM26XX_TIFS_WH_AM26XX_KEYLOAD_H_ */
