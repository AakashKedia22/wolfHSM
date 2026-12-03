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
 * port/ti/am26xx/autosar/src/Crypto_Prim_Mac.c
 *
 * MACGENERATE / MACVERIFY: AES-CMAC (streaming, key referenced by wolfHSM key
 * ID) and HMAC-SHA2 (one-shot on the HSM, input buffered up to
 * CRYPTO_WH_ONESHOT_MAX). MAC truncation keeps the first resultLength bytes
 * (SWS_Crypto_00065).
 */

#include "Crypto_Int.h"
#include "Crypto_Wh.h"

#include "wolfhsm/wh_client_crypto.h"
#include "wolfhsm/wh_client_she.h"
#include "wolfhsm/wh_error.h"

#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hmac.h>

#define CRYPTO_MODE_START  0x01u
#define CRYPTO_MODE_UPDATE 0x02u
#define CRYPTO_MODE_FINISH 0x04u

#define CRYPTO_MAC_MAX 64u

static int hmacHashType(Crypto_AlgorithmFamilyType fam)
{
    switch (fam) {
        case CRYPTO_ALGOFAM_SHA2_256:
            return WC_SHA256;
        case CRYPTO_ALGOFAM_SHA2_384:
            return WC_SHA384;
        case CRYPTO_ALGOFAM_SHA2_512:
            return WC_SHA512;
        default:
            return -1;
    }
}

/* Constant-time compare */
static boolean ctEqual(const uint8* a, const uint8* b, uint32 len)
{
    uint8  d = 0u;
    uint32 i;

    for (i = 0; i < len; i++) {
        d |= (uint8)(a[i] ^ b[i]);
    }
    return (boolean)(d == 0u);
}

/* Run the MAC steps selected by the job mode. On FINISH the full MAC is left
 * in mac[0..*macLen). */
static Std_ReturnType macRun(Crypto_ObjCtxType* ctx, Crypto_JobType* job,
                             uint8* mac, uint32* macLen)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    const Crypto_AlgorithmInfoType*     al =
        &job->jobPrimitiveInfo->primitiveInfo->algorithm;
    const uint32  mode   = (uint32)io->mode;
    const boolean isCmac = (boolean)(al->mode == CRYPTO_ALGOMODE_CMAC);
    Std_ReturnType ret;
    int            rc;

    if ((mode & CRYPTO_MODE_START) != 0u) {
        boolean isShe;

        ret = Crypto_Key_UseShe(job->cryptoKeyId, &isShe, &ctx->sheSlot);
        if (ret != E_OK) {
            return ret;
        }
        ctx->useShe = isShe;
        if (isShe) {
            /* SHE key: AES-CMAC through the SHE command set, one-shot */
            if (!isCmac) {
                return E_NOT_OK;
            }
            ctx->bufLen = 0u;
        }
        else {
            ret = Crypto_Key_Use(job->cryptoKeyId, CRYPTO_KE_MAC_KEY,
                                 &ctx->hsmKeyId);
            if (ret != E_OK) {
                return ret;
            }
        }
        if (isShe) {
            /* nothing more to set up */
        }
        else if (isCmac) {
            rc = wc_InitCmac_ex(&ctx->u.cmac, NULL, 0, WC_CMAC_AES, NULL, NULL,
                                WH_DEV_ID);
            if (rc != 0) {
                return E_NOT_OK;
            }
            ctx->wcKind = CRYPTO_WCKIND_CMAC;
            rc = wh_Client_CmacSetKeyId(&ctx->u.cmac, ctx->hsmKeyId);
            if (rc != 0) {
                return E_NOT_OK;
            }
        }
        else {
            rc = hmacHashType(al->family);
            if (rc < 0) {
                return E_NOT_OK;
            }
            ctx->hashType = (uint8)rc;
            ctx->bufLen   = 0u;
        }
    }

    if (((mode & CRYPTO_MODE_UPDATE) != 0u) && (io->inputLength > 0u)) {
        if (isCmac && !ctx->useShe) {
            rc = wc_CmacUpdate(&ctx->u.cmac, io->inputPtr, io->inputLength);
            if (rc != 0) {
                return Crypto_Wh_MapError(rc);
            }
        }
        else {
            if ((io->inputLength > CRYPTO_WH_ONESHOT_MAX) ||
                ((ctx->bufLen + io->inputLength) > CRYPTO_WH_ONESHOT_MAX)) {
                return E_NOT_OK; /* vendor limit: one-shot HMAC */
            }
            memcpy(&ctx->buf[ctx->bufLen], io->inputPtr, io->inputLength);
            ctx->bufLen += io->inputLength;
        }
    }

    if ((mode & CRYPTO_MODE_FINISH) != 0u) {
        if (ctx->useShe) {
            rc = wh_Client_SheGenerateMac(Crypto_Wh_Client(), ctx->sheSlot,
                                          ctx->buf, ctx->bufLen, mac, 16u);
            if (rc != WH_ERROR_OK) {
                return Crypto_Wh_MapError(rc);
            }
            *macLen = 16u;
        }
        else if (isCmac) {
            word32 sz = 16u;

            rc = wc_CmacFinal(&ctx->u.cmac, mac, &sz);
            if (rc != 0) {
                return Crypto_Wh_MapError(rc);
            }
            *macLen = sz;
        }
        else {
            uint32 sz = CRYPTO_MAC_MAX;

            rc = wh_Client_HmacGenerate(Crypto_Wh_Client(), ctx->hashType,
                                        ctx->hsmKeyId, NULL, 0u, ctx->buf,
                                        ctx->bufLen, mac, &sz);
            if (rc != WH_ERROR_OK) {
                return Crypto_Wh_MapError(rc);
            }
            *macLen = sz;
        }
    }
    return E_OK;
}

Std_ReturnType Crypto_Prim_MacGenerate(Crypto_ObjCtxType* ctx,
                                       Crypto_JobType*    job)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    const Crypto_PrimitiveInfoType*     pi = job->jobPrimitiveInfo->primitiveInfo;
    uint8                               mac[CRYPTO_MAC_MAX];
    uint32                              macLen = 0u;
    uint32                              outLen;
    Std_ReturnType                      ret;

    /* The buffer is checked before the MAC is made, so nothing is written
     * when it is too small */
    if ((((uint32)io->mode & CRYPTO_MODE_FINISH) != 0u) &&
        (pi->resultLength != 0u) && (*io->outputLengthPtr < pi->resultLength) &&
        (pi->resultLength <= (uint32)((pi->algorithm.mode == CRYPTO_ALGOMODE_CMAC)
                                           ? 16u : CRYPTO_MAC_MAX))) {
        Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB, CRYPTO_E_RE_SMALL_BUFFER);
        return CRYPTO_E_SMALL_BUFFER;
    }

    ret = macRun(ctx, job, mac, &macLen);
    if (ret != E_OK) {
        Crypto_Wipe(mac, (uint32)sizeof(mac));
        return ret;
    }
    if (((uint32)io->mode & CRYPTO_MODE_FINISH) != 0u) {
        outLen = macLen;
        if ((pi->resultLength != 0u) && (pi->resultLength < macLen)) {
            outLen = pi->resultLength;
        }
        if (*io->outputLengthPtr < outLen) {
            Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB, CRYPTO_E_RE_SMALL_BUFFER);
            Crypto_Wipe(mac, (uint32)sizeof(mac));
            return CRYPTO_E_SMALL_BUFFER;
        }
        memcpy(io->outputPtr, mac, outLen);
        *io->outputLengthPtr = outLen;
    }
    Crypto_Wipe(mac, (uint32)sizeof(mac));
    return E_OK;
}

Std_ReturnType Crypto_Prim_MacVerify(Crypto_ObjCtxType* ctx,
                                     Crypto_JobType*    job)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    uint8                               mac[CRYPTO_MAC_MAX];
    uint32                              macLen = 0u;
    Std_ReturnType                      ret;

    ret = macRun(ctx, job, mac, &macLen);
    if ((ret == E_OK) && (((uint32)io->mode & CRYPTO_MODE_FINISH) != 0u)) {
        /* compare the first secondaryInputLength bytes of the MAC */
        if ((io->secondaryInputLength == 0u) || (io->secondaryInputLength > macLen) ||
            !ctEqual(mac, io->secondaryInputPtr, io->secondaryInputLength)) {
            *io->verifyPtr = CRYPTO_E_VER_NOT_OK;
        }
        else {
            *io->verifyPtr = CRYPTO_E_VER_OK;
        }
    }
    Crypto_Wipe(mac, (uint32)sizeof(mac));
    return ret;
}
