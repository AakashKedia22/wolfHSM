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
 * port/ti/am26xx/autosar/src/Crypto_Wh.h
 *
 * wolfHSM binding of the Crypto Driver: client context hook, error map,
 * byte-order converters and the key-ID scheme.
 */

#ifndef CRYPTO_WH_H_
#define CRYPTO_WH_H_

#include "Std_Types.h"
#include "wolfhsm/wh_client.h"

/* Set the wolfHSM client the driver uses. Must be called before Crypto_Init;
 * the board demo and the host harness pass their client. */
void Crypto_Wh_SetClient(whClientContext* client);

whClientContext* Crypto_Wh_Client(void);

/* wolfHSM (WH_ERROR_*) or wolfCrypt error to Std_ReturnType. Verify failures
 * (WH_ERROR_NOTVERIFIED, SIG_VERIFY_E, MAC_CMP_FAILED_E, AES_GCM_AUTH_E) map
 * to E_NOT_OK here; callers that turn them into a verify result test for them
 * first with Crypto_Wh_IsVerifyFail(). */
Std_ReturnType Crypto_Wh_MapError(int whOrWcRet);
boolean        Crypto_Wh_IsVerifyFail(int whOrWcRet);

/* In-place byte reversal (little/big-endian conversion) */
void Crypto_Wh_Reverse(uint8* buf, uint32 len);

/* Client-view wolfHSM key ID for key element slot of a Crypto Driver key:
 * 0x40 + 3 * cryptoKeyId + slot (slot 0 = element 1, 1 = element 9, 2 =
 * element 7); cryptoKeyId < 64. The server maps it to the (type crypto,
 * client user) key ID, WH_MAKE_KEYID(WH_KEYTYPE_CRYPTO, user, id). */
#define CRYPTO_WH_KEYID_BASE      0x40u
#define CRYPTO_WH_MAX_HSM_KEYS    64u
whKeyId Crypto_Wh_KeyId(uint32 cryptoKeyId, uint8 slot);

/* Client-view key ID of the device wrap key (port key
 * WH_AM26XX_PORTKEY_DEVWRAP), the KEK for RA/WA_ENCRYPTED elements */
whKeyId Crypto_Wh_WrapKeyId(void);

/* ECC P-256 key material, little-endian (SWS_Crypto_00190/00191): 64 bytes
 * = public X|Y, 96 bytes = X|Y|d. Each 32-byte field is byte-reversed to the
 * big-endian form wolfCrypt uses. Import caches the key in the HSM under id
 * (client view) with the given wolfHSM flags. */
Std_ReturnType Crypto_Wh_EccImportLe(const uint8* le, uint32 len, whKeyId id,
                                     uint32 flags);

/* Export an HSM ECC P-256 key as little-endian X|Y (withPrivate FALSE, 64
 * bytes) or X|Y|d (TRUE, 96 bytes); out must hold 96 bytes */
Std_ReturnType Crypto_Wh_EccExportLe(whKeyId id, boolean withPrivate,
                                     uint8* out, uint32* outLen);

#endif /* !CRYPTO_WH_H_ */
