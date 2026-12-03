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

#include "Crypto_Int.h"

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include "wolfhsm/wh_client_crypto.h"
#include <string.h>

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

Std_ReturnType Crypto_Wh_EccImportLe(const uint8* le, uint32 len, whKeyId id,
                                     uint32 flags)
{
    uint8    x[32];
    uint8    y[32];
    uint8    d[32];
    ecc_key  key;
    whKeyId  keyId = id;
    int      rc;
    Std_ReturnType ret = E_NOT_OK;

    if ((le == NULL) || ((len != 64u) && (len != 96u)) || (gClient == NULL)) {
        return E_NOT_OK;
    }
    memcpy(x, le, 32);
    memcpy(y, &le[32], 32);
    Crypto_Wh_Reverse(x, 32);
    Crypto_Wh_Reverse(y, 32);
    if (len == 96u) {
        memcpy(d, &le[64], 32);
        Crypto_Wh_Reverse(d, 32);
    }

    rc = wc_ecc_init_ex(&key, NULL, INVALID_DEVID);
    if (rc == 0) {
        rc = wc_ecc_import_unsigned(&key, x, y, (len == 96u) ? d : NULL,
                                    ECC_SECP256R1);
        if (rc == 0) {
            rc = wh_Client_EccImportKey(gClient, &key, &keyId,
                                        (whNvmFlags)flags, 0, NULL);
        }
        wc_ecc_free(&key);
    }
    if (rc == 0) {
        ret = E_OK;
    }
    Crypto_Wipe(d, sizeof(d));
    return ret;
}

Std_ReturnType Crypto_Wh_EccExportLe(whKeyId id, boolean withPrivate,
                                     uint8* out, uint32* outLen)
{
    ecc_key  key;
    uint8    x[32];
    uint8    y[32];
    uint8    d[32];
    word32   xl = 32;
    word32   yl = 32;
    word32   dl = 32;
    int      rc;
    Std_ReturnType ret = E_NOT_OK;

    if ((out == NULL) || (outLen == NULL) || (gClient == NULL)) {
        return E_NOT_OK;
    }
    rc = wc_ecc_init_ex(&key, NULL, INVALID_DEVID);
    if (rc != 0) {
        return E_NOT_OK;
    }
    rc = wh_Client_EccExportKey(gClient, id, &key, 0, NULL);
    if (rc == 0) {
        rc = wc_ecc_export_public_raw(&key, x, &xl, y, &yl);
    }
    if ((rc == 0) && withPrivate) {
        rc = wc_ecc_export_private_only(&key, d, &dl);
    }
    wc_ecc_free(&key);
    if ((rc == 0) && (xl == 32u) && (yl == 32u) && (!withPrivate || (dl == 32u))) {
        Crypto_Wh_Reverse(x, 32);
        Crypto_Wh_Reverse(y, 32);
        memcpy(out, x, 32);
        memcpy(&out[32], y, 32);
        *outLen = 64u;
        if (withPrivate) {
            Crypto_Wh_Reverse(d, 32);
            memcpy(&out[64], d, 32);
            *outLen = 96u;
        }
        ret = E_OK;
    }
    else if (rc != 0) {
        ret = Crypto_Wh_MapError(rc);
    }
    Crypto_Wipe(d, sizeof(d));
    return ret;
}
