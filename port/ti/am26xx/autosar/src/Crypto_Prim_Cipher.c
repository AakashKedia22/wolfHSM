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
 * port/ti/am26xx/autosar/src/Crypto_Prim_Cipher.c
 *
 * ENCRYPT / DECRYPT (AES ECB, CBC, CTR) and AEADENCRYPT / AEADDECRYPT
 * (AES-GCM) through wolfCrypt with devId WH_DEV_ID and the key referenced by
 * its wolfHSM key ID (the secret never reaches the R5F).
 *
 * ECB/CBC process whole 16-byte blocks per UPDATE and keep the remainder in
 * ctx->buf (no padding: the total must be a multiple of 16 at FINISH). CTR
 * processes every byte (the wolfHSM client keeps the partial-block state).
 * GCM is one-shot on the HSM: data and associated data are buffered (together
 * at most CRYPTO_WH_ONESHOT_MAX bytes) and run at FINISH. The IV comes from
 * key element 5.
 */

#include "Crypto_Int.h"
#include "Crypto_Wh.h"

#include "wolfhsm/wh_client_crypto.h"
#include "wolfhsm/wh_client_she.h"
#include "wolfhsm/wh_error.h"

#include <wolfssl/wolfcrypt/error-crypt.h>

#define CRYPTO_MODE_START  0x01u
#define CRYPTO_MODE_UPDATE 0x02u
#define CRYPTO_MODE_FINISH 0x04u

#define CRYPTO_AES_BLOCK 16u
#define CRYPTO_GCM_TAG   16u

/* START: bind the key and load the IV */
static Std_ReturnType cipherStart(Crypto_ObjCtxType* ctx, Crypto_JobType* job,
                                  boolean needIv)
{
    Std_ReturnType ret;
    uint8*         iv    = NULL;
    uint32         ivLen = 0u;

    ret = Crypto_Key_Use(job->cryptoKeyId, CRYPTO_KE_CIPHER_KEY,
                         &ctx->hsmKeyId);
    if (ret != E_OK) {
        return ret;
    }
    if (needIv) {
        ret = Crypto_Key_Ram(job->cryptoKeyId, CRYPTO_KE_CIPHER_IV, &iv, &ivLen);
        if (ret != E_OK) {
            return (ret == CRYPTO_E_KEY_NOT_AVAILABLE) ? ret : E_NOT_OK;
        }
    }
    if (wc_AesInit(&ctx->u.aes, NULL, WH_DEV_ID) != 0) {
        return E_NOT_OK;
    }
    ctx->wcKind = CRYPTO_WCKIND_AES;
    if (wh_Client_AesSetKeyId(&ctx->u.aes, ctx->hsmKeyId) != 0) {
        return E_NOT_OK;
    }
    if (needIv && (ivLen == CRYPTO_AES_BLOCK) &&
        (job->jobPrimitiveInfo->primitiveInfo->algorithm.mode !=
         CRYPTO_ALGOMODE_GCM)) {
        if (wc_AesSetIV(&ctx->u.aes, iv) != 0) {
            return E_NOT_OK;
        }
    }
    else if (needIv && (job->jobPrimitiveInfo->primitiveInfo->algorithm.mode !=
                        CRYPTO_ALGOMODE_GCM)) {
        return CRYPTO_E_KEY_SIZE_MISMATCH; /* CBC/CTR IV is one block */
    }
    ctx->bufLen = 0u;
    ctx->aadLen = 0u;
    return E_OK;
}

static int blockCrypt(Crypto_ObjCtxType* ctx, Crypto_AlgorithmModeType mode,
                      boolean enc, uint8* out, const uint8* in, uint32 len)
{
    switch (mode) {
        case CRYPTO_ALGOMODE_ECB:
            return enc ? wc_AesEcbEncrypt(&ctx->u.aes, out, in, len)
                       : wc_AesEcbDecrypt(&ctx->u.aes, out, in, len);
        case CRYPTO_ALGOMODE_CBC:
            return enc ? wc_AesCbcEncrypt(&ctx->u.aes, out, in, len)
                       : wc_AesCbcDecrypt(&ctx->u.aes, out, in, len);
        case CRYPTO_ALGOMODE_CTR:
            return wc_AesCtrEncrypt(&ctx->u.aes, out, in, len);
        default:
            return BAD_FUNC_ARG;
    }
}

/* SHE key: one-shot SHE ECB/CBC. UPDATE buffers the input (up to
 * CRYPTO_WH_ONESHOT_MAX), FINISH runs the command and returns everything. */
static Std_ReturnType sheCipherRun(Crypto_ObjCtxType* ctx, Crypto_JobType* job,
                                   boolean enc)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    const Crypto_AlgorithmModeType      md =
        job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
    const uint32 mode = (uint32)io->mode;
    uint8        iv[CRYPTO_AES_BLOCK];
    uint8*       ivp;
    uint32       ivLen = 0u;
    int          rc;

    if ((md != CRYPTO_ALGOMODE_ECB) && (md != CRYPTO_ALGOMODE_CBC)) {
        return E_NOT_OK;
    }
    if ((mode & CRYPTO_MODE_START) != 0u) {
        ctx->bufLen = 0u;
    }
    if (((mode & CRYPTO_MODE_UPDATE) != 0u) && (io->inputLength > 0u)) {
        if ((ctx->bufLen + io->inputLength) > CRYPTO_WH_ONESHOT_MAX) {
            return E_NOT_OK;
        }
        memcpy(&ctx->buf[ctx->bufLen], io->inputPtr, io->inputLength);
        ctx->bufLen += io->inputLength;
    }
    if ((mode & CRYPTO_MODE_FINISH) == 0u) {
        if (io->outputLengthPtr != NULL) {
            *io->outputLengthPtr = 0u; /* output comes at FINISH */
        }
        return E_OK;
    }

    if ((io->outputPtr == NULL) || (io->outputLengthPtr == NULL)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    if ((ctx->bufLen == 0u) || ((ctx->bufLen % CRYPTO_AES_BLOCK) != 0u)) {
        return E_NOT_OK;
    }
    if (*io->outputLengthPtr < ctx->bufLen) {
        Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB, CRYPTO_E_RE_SMALL_BUFFER);
        return CRYPTO_E_SMALL_BUFFER;
    }
    if (md == CRYPTO_ALGOMODE_CBC) {
        if ((Crypto_Key_Ram(job->cryptoKeyId, CRYPTO_KE_CIPHER_IV, &ivp, &ivLen) !=
             E_OK) ||
            (ivLen != CRYPTO_AES_BLOCK)) {
            return CRYPTO_E_KEY_NOT_AVAILABLE;
        }
        memcpy(iv, ivp, sizeof(iv));
        rc = enc ? wh_Client_SheEncCbc(Crypto_Wh_Client(), ctx->sheSlot, iv,
                                       sizeof(iv), ctx->buf, io->outputPtr,
                                       ctx->bufLen)
                 : wh_Client_SheDecCbc(Crypto_Wh_Client(), ctx->sheSlot, iv,
                                       sizeof(iv), ctx->buf, io->outputPtr,
                                       ctx->bufLen);
    }
    else {
        rc = enc ? wh_Client_SheEncEcb(Crypto_Wh_Client(), ctx->sheSlot, ctx->buf,
                                       io->outputPtr, ctx->bufLen)
                 : wh_Client_SheDecEcb(Crypto_Wh_Client(), ctx->sheSlot, ctx->buf,
                                       io->outputPtr, ctx->bufLen);
    }
    if (rc != WH_ERROR_OK) {
        return Crypto_Wh_MapError(rc);
    }
    *io->outputLengthPtr = ctx->bufLen;
    return E_OK;
}

static Std_ReturnType cipherRun(Crypto_ObjCtxType* ctx, Crypto_JobType* job,
                                boolean enc)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    const Crypto_AlgorithmModeType      md =
        job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
    const uint32  mode = (uint32)io->mode;
    const boolean ctr  = (boolean)(md == CRYPTO_ALGOMODE_CTR);
    Std_ReturnType ret;
    uint32         produced = 0u;
    int            rc;

    if ((md != CRYPTO_ALGOMODE_ECB) && (md != CRYPTO_ALGOMODE_CBC) &&
        (md != CRYPTO_ALGOMODE_CTR)) {
        return E_NOT_OK;
    }

    if ((mode & CRYPTO_MODE_START) != 0u) {
        boolean isShe;

        ret = Crypto_Key_UseShe(job->cryptoKeyId, &isShe, &ctx->sheSlot);
        if (ret != E_OK) {
            return ret;
        }
        ctx->useShe = isShe;
        if (!isShe) {
            ret = cipherStart(ctx, job, (boolean)(md != CRYPTO_ALGOMODE_ECB));
            if (ret != E_OK) {
                return ret;
            }
        }
    }
    if (ctx->useShe) {
        return sheCipherRun(ctx, job, enc);
    }

    if ((mode & CRYPTO_MODE_UPDATE) != 0u) {
        const uint8* in     = io->inputPtr;
        uint32       inLen  = io->inputLength;
        uint32       inPos  = 0u;
        uint32       outPos = 0u;
        uint32       total;

        total = ctr ? inLen : (((ctx->bufLen + inLen) / CRYPTO_AES_BLOCK) *
                               CRYPTO_AES_BLOCK);
        if (*io->outputLengthPtr < total) {
            Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB, CRYPTO_E_RE_SMALL_BUFFER);
            return CRYPTO_E_SMALL_BUFFER;
        }
        if (ctr) {
            if (inLen > 0u) {
                rc = blockCrypt(ctx, md, enc, io->outputPtr, in, inLen);
                if (rc != 0) {
                    return Crypto_Wh_MapError(rc);
                }
            }
            produced = inLen;
        }
        else {
            uint32 full;

            if (ctx->bufLen > 0u) {
                uint32 take = CRYPTO_AES_BLOCK - ctx->bufLen;

                if (take > inLen) {
                    take = inLen;
                }
                memcpy(&ctx->buf[ctx->bufLen], in, take);
                ctx->bufLen += take;
                inPos = take;
                if (ctx->bufLen == CRYPTO_AES_BLOCK) {
                    rc = blockCrypt(ctx, md, enc, io->outputPtr, ctx->buf,
                                    CRYPTO_AES_BLOCK);
                    if (rc != 0) {
                        return Crypto_Wh_MapError(rc);
                    }
                    outPos      = CRYPTO_AES_BLOCK;
                    ctx->bufLen = 0u;
                }
            }
            if (ctx->bufLen == 0u) {
                full = ((inLen - inPos) / CRYPTO_AES_BLOCK) * CRYPTO_AES_BLOCK;
                if (full > 0u) {
                    rc = blockCrypt(ctx, md, enc, &io->outputPtr[outPos],
                                    &in[inPos], full);
                    if (rc != 0) {
                        return Crypto_Wh_MapError(rc);
                    }
                    inPos += full;
                    outPos += full;
                }
                if (inLen > inPos) {
                    memcpy(ctx->buf, &in[inPos], inLen - inPos);
                    ctx->bufLen = inLen - inPos;
                }
            }
            produced = outPos;
        }
        *io->outputLengthPtr = produced;
    }
    else if (io->outputLengthPtr != NULL) {
        *io->outputLengthPtr = 0u; /* START / FINISH alone produce nothing */
    }

    if ((mode & CRYPTO_MODE_FINISH) != 0u) {
        if (!ctr && (ctx->bufLen != 0u)) {
            return E_NOT_OK; /* no padding: input must be whole blocks */
        }
    }
    return E_OK;
}

Std_ReturnType Crypto_Prim_Encrypt(Crypto_ObjCtxType* ctx, Crypto_JobType* job)
{
    return cipherRun(ctx, job, TRUE);
}

Std_ReturnType Crypto_Prim_Decrypt(Crypto_ObjCtxType* ctx, Crypto_JobType* job)
{
    return cipherRun(ctx, job, FALSE);
}

/* ---- AES-GCM ---- */

static Std_ReturnType gcmRun(Crypto_ObjCtxType* ctx, Crypto_JobType* job,
                             boolean enc)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    const uint32 mode = (uint32)io->mode;
    Std_ReturnType ret;
    uint32         n;

    if (job->jobPrimitiveInfo->primitiveInfo->algorithm.mode !=
        CRYPTO_ALGOMODE_GCM) {
        return E_NOT_OK;
    }

    if ((mode & CRYPTO_MODE_START) != 0u) {
        uint8*  iv;
        uint32  ivLen;

        ret = cipherStart(ctx, job, TRUE);
        if (ret != E_OK) {
            return ret;
        }
        ret = Crypto_Key_Ram(job->cryptoKeyId, CRYPTO_KE_CIPHER_IV, &iv, &ivLen);
        if ((ret != E_OK) || (ivLen < 12u) || (ivLen > CRYPTO_AES_BLOCK)) {
            return E_NOT_OK;
        }
    }

    if ((mode & (CRYPTO_MODE_START | CRYPTO_MODE_UPDATE)) != 0u) {
        /* associated data: kept at the end of buf, chunks in order */
        n = io->secondaryInputLength;
        if (n > 0u) {
            if ((ctx->bufLen + ctx->aadLen + n) > CRYPTO_WH_ONESHOT_MAX) {
                return E_NOT_OK;
            }
            memmove(&ctx->buf[CRYPTO_WH_ONESHOT_MAX - ctx->aadLen - n],
                    &ctx->buf[CRYPTO_WH_ONESHOT_MAX - ctx->aadLen], ctx->aadLen);
            memcpy(&ctx->buf[CRYPTO_WH_ONESHOT_MAX - n], io->secondaryInputPtr, n);
            ctx->aadLen += n;
        }
    }
    if (((mode & CRYPTO_MODE_UPDATE) != 0u) && (io->inputLength > 0u)) {
        n = io->inputLength;
        if ((ctx->bufLen + ctx->aadLen + n) > CRYPTO_WH_ONESHOT_MAX) {
            return E_NOT_OK;
        }
        memcpy(&ctx->buf[ctx->bufLen], io->inputPtr, n);
        ctx->bufLen += n;
    }

    if ((mode & CRYPTO_MODE_FINISH) != 0u) {
        uint8* iv;
        uint32 ivLen;
        uint32 dataLen = ctx->bufLen;
        uint8  tag[CRYPTO_GCM_TAG];
        int    rc;

        ret = Crypto_Key_Ram(job->cryptoKeyId, CRYPTO_KE_CIPHER_IV, &iv, &ivLen);
        if (ret != E_OK) {
            return E_NOT_OK;
        }
        if (*io->outputLengthPtr < dataLen) {
            Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB, CRYPTO_E_RE_SMALL_BUFFER);
            return CRYPTO_E_SMALL_BUFFER;
        }
        if (enc) {
            if (*io->secondaryOutputLengthPtr < CRYPTO_GCM_TAG) {
                Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB,
                                  CRYPTO_E_RE_SMALL_BUFFER);
                return CRYPTO_E_SMALL_BUFFER;
            }
            rc = wc_AesGcmEncrypt(&ctx->u.aes, io->outputPtr, ctx->buf, dataLen,
                                  iv, ivLen, tag, CRYPTO_GCM_TAG,
                                  &ctx->buf[CRYPTO_WH_ONESHOT_MAX - ctx->aadLen],
                                  ctx->aadLen);
            if (rc != 0) {
                return Crypto_Wh_MapError(rc);
            }
            memcpy(io->secondaryOutputPtr, tag, CRYPTO_GCM_TAG);
            *io->secondaryOutputLengthPtr = CRYPTO_GCM_TAG;
            *io->outputLengthPtr          = dataLen;
        }
        else {
            if ((io->tertiaryInputLength < 12u) ||
                (io->tertiaryInputLength > CRYPTO_GCM_TAG)) {
                return E_NOT_OK;
            }
            rc = wc_AesGcmDecrypt(&ctx->u.aes, io->outputPtr, ctx->buf, dataLen,
                                  iv, ivLen, io->tertiaryInputPtr,
                                  io->tertiaryInputLength,
                                  &ctx->buf[CRYPTO_WH_ONESHOT_MAX - ctx->aadLen],
                                  ctx->aadLen);
            if (rc == 0) {
                *io->verifyPtr       = CRYPTO_E_VER_OK;
                *io->outputLengthPtr = dataLen;
            }
            else if (Crypto_Wh_IsVerifyFail(rc)) {
                /* the plaintext is not released */
                Crypto_Wipe(io->outputPtr, dataLen);
                *io->outputLengthPtr = 0u;
                *io->verifyPtr       = CRYPTO_E_VER_NOT_OK;
            }
            else {
                return Crypto_Wh_MapError(rc);
            }
        }
        Crypto_Wipe(tag, (uint32)sizeof(tag));
    }
    return E_OK;
}

Std_ReturnType Crypto_Prim_AeadEncrypt(Crypto_ObjCtxType* ctx,
                                       Crypto_JobType*    job)
{
    return gcmRun(ctx, job, TRUE);
}

Std_ReturnType Crypto_Prim_AeadDecrypt(Crypto_ObjCtxType* ctx,
                                       Crypto_JobType*    job)
{
    return gcmRun(ctx, job, FALSE);
}
