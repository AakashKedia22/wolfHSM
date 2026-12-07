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
 * port/ti/am26xx/tifs/wh_am26xx_devkey.h
 *
 * Device key hierarchy of the wolfHSM server in the TIFS HSM runtime.
 *
 * Root: the device KEK on the DTHE key bus. It is only used through the TIFS
 * SP 800-108 CMAC KDF (KDF_deriveCMACCBC, KEK mode), with labels in the
 * wolfHSM domain:
 *
 *   label   = HSM_WOLFHSM_KDF_DOMAIN || "wolfHSM" || purpose || version
 *   context = first WH_AM26XX_DEVKEY_CONTEXT_LEN bytes of the device UID
 *
 * The TIFS DKEK service refuses client labels in that domain, so no client
 * can derive these keys. Derived keys stay in HSM private RAM.
 *
 * Purposes:
 *   WH_AM26XX_DEVKEY_STORE       seals the keyring (wh_am26xx_keyring.h)
 *   WH_AM26XX_DEVKEY_WRAP        wolfHSM keywrap server key, a fixed
 *                                by-value port key (WH_AM26XX_PORTKEY_DEVWRAP)
 *   WH_AM26XX_DEVKEY_SHE_SECRET  SHE SECRET_KEY (reserved, unused)
 *   WH_AM26XX_DEVKEY_DICE_UDS    DICE unique device secret (wh_am26xx_dice.h).
 *                                Derived on demand into the caller's buffer,
 *                                never kept here
 *
 * Changing WH_AM26XX_DEVKEY_VERSION changes every derived key, so everything
 * protected with the old keys becomes unusable.
 */

#ifndef PORT_TI_AM26XX_TIFS_WH_AM26XX_DEVKEY_H_
#define PORT_TI_AM26XX_TIFS_WH_AM26XX_DEVKEY_H_

#include <stdint.h>

#include "wolfhsm/wh_settings.h"

#define WH_AM26XX_DEVKEY_STORE      0x01u
#define WH_AM26XX_DEVKEY_WRAP       0x02u
#define WH_AM26XX_DEVKEY_SHE_SECRET 0x03u
#define WH_AM26XX_DEVKEY_DICE_UDS   0x04u

#define WH_AM26XX_DEVKEY_VERSION     0x01u
#define WH_AM26XX_DEVKEY_LEN         32u
#define WH_AM26XX_DEVKEY_CONTEXT_LEN 32u

/* WH_AM26XX_PORTKEY_DEVWRAP and the status flags WH_AM26XX_DEVKEY_FLAG_* are
 * shared with clients */
#include "port/ti/am26xx/wh_am26xx_svc.h"

/* Restrict the HSM extension RAM to the HSM with its OCRAM firewall region
 * and read the region back. Call before anything is written there. Returns 0
 * on success. */
int wh_Am26xx_ExtRamLock(void);

/* Derive the device keys and check them. Returns 0 on success. */
int wh_Am26xx_DevKeyInit(void);

/* Derive the DICE UDS (purpose WH_AM26XX_DEVKEY_DICE_UDS) into out,
 * WH_AM26XX_DEVKEY_LEN bytes. For the DICE service only: the caller zeroizes
 * it. Returns 0 on success. */
int wh_Am26xx_DevKeyDeriveDiceUds(uint8_t* out);

/* The device wrap key, WH_AM26XX_DEVKEY_LEN bytes, or NULL before
 * wh_Am26xx_DevKeyInit() succeeded. Never to be sent to a client. */
const uint8_t* wh_Am26xx_DevKeyWrap(void);

/* The device storage key, WH_AM26XX_DEVKEY_LEN bytes, or NULL before
 * wh_Am26xx_DevKeyInit() succeeded. Never leaves the HSM. */
const uint8_t* wh_Am26xx_DevKeyStore(void);

/* Record that the wrap key is registered as port key */
void wh_Am26xx_DevKeySetPortKeyReady(void);

/* Status for the DEVKEY service: WH_AM26XX_DEVKEY_FLAG_* and the firewall
 * region as read back (AID mask, permission bits) */
void wh_Am26xx_DevKeyGetStatus(uint32_t* flags, uint32_t* fwAid,
                               uint32_t* fwPerm);

#endif /* !PORT_TI_AM26XX_TIFS_WH_AM26XX_DEVKEY_H_ */
