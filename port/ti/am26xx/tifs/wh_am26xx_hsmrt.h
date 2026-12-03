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
 * port/ti/am26xx/tifs/wh_am26xx_hsmrt.h
 *
 * Internal definitions shared by the wolfHSM server sources built into the
 * TIFS HSM runtime.
 */

#ifndef PORT_TI_AM26XX_TIFS_WH_AM26XX_HSMRT_H_
#define PORT_TI_AM26XX_TIFS_WH_AM26XX_HSMRT_H_

#include <stddef.h>
#include <stdint.h>

/* HSM extension RAM (WH_AM26XX_HSM_EXT_RAM, set by wolfhsm_hsmrt.mak): a
 * NOLOAD OCRAM section outside the HSM for large server data (wolfHSM
 * contexts, RAM-sim NVM, wolfCrypt heap). It is not zero-initialized and is
 * cleared by wh_Am26xx_ExtRamInit().
 *
 * TEST ONLY: unless the OCRAM firewall restricts it to the HSM, other cores
 * can read and write this memory, keys and NVM contents included. */
#ifdef WH_AM26XX_HSM_EXT_RAM
#define WH_AM26XX_EXT_RAM __attribute__((section(".hsm_ext_ram")))
#else
#define WH_AM26XX_EXT_RAM
#endif

/* Clears the extension RAM. Call first, before anything placed there is
 * used. */
void wh_Am26xx_ExtRamInit(void);

/* Returns nonzero if [addr, addr + len) overlaps the extension RAM */
int wh_Am26xx_ExtRamOverlaps(uintptr_t addr, size_t len);

/* wolfCrypt heap (XMALLOC_USER) in the extension RAM. Returns 0 on
 * success. */
int wh_Am26xx_HeapInit(void);

#endif /* !PORT_TI_AM26XX_TIFS_WH_AM26XX_HSMRT_H_ */
