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
 * port/ti/am26xx/autosar/src/Crypto_Wh.c
 */

#include "Crypto_Wh.h"
#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_keyid.h"
#include "port/ti/am26xx/wh_am26xx_svc.h"

#include "Crypto.h"

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

static whClientContext* gClient;

void Crypto_Wh_SetClient(whClientContext* client)
{
    gClient = client;
}

whClientContext* Crypto_Wh_Client(void)
{
    return gClient;
}

boolean Crypto_Wh_IsVerifyFail(int rc)
{
    return (boolean)((rc == WH_ERROR_NOTVERIFIED) || (rc == SIG_VERIFY_E) ||
                     (rc == MAC_CMP_FAILED_E) || (rc == AES_GCM_AUTH_E));
}

Std_ReturnType Crypto_Wh_MapError(int rc)
{
    switch (rc) {
        case WH_ERROR_OK:
            return E_OK;
        case WH_ERROR_NOTFOUND:
            return CRYPTO_E_KEY_NOT_AVAILABLE;
        case WH_ERROR_BUFFER_SIZE:
        case BUFFER_E:
            return CRYPTO_E_SMALL_BUFFER;
        case WH_ERROR_ACCESS:
        case WH_ERROR_USAGE:
            return CRYPTO_E_KEY_READ_FAIL;
        default:
            return E_NOT_OK;
    }
}

void Crypto_Wh_Reverse(uint8* buf, uint32 len)
{
    uint32 i;
    uint8  t;

    if ((buf == NULL) || (len < 2u)) {
        return;
    }
    for (i = 0; i < (len / 2u); i++) {
        t                 = buf[i];
        buf[i]            = buf[len - 1u - i];
        buf[len - 1u - i] = t;
    }
}

whKeyId Crypto_Wh_KeyId(uint32 cryptoKeyId, uint8 slot)
{
    return (whKeyId)(CRYPTO_WH_KEYID_BASE + (3u * cryptoKeyId) + slot);
}

whKeyId Crypto_Wh_WrapKeyId(void)
{
    return WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP);
}
